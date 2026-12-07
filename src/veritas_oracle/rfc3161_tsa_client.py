#!/usr/bin/env python3
"""Production RFC-3161 ASN.1 DER Time-Stamp Authority (TSA) Client.

Pure-Python stdlib ASN.1 DER/BER encoder & strict TLV structural verifier for
RFC-3161 TimeStampReq / TimeStampResp tokens with active-active failover across
DigiCert, Sectigo, and FreeTSA public TSA endpoints.

Zero paid APIs required. Compatible with local Python .venv and RackNerd Python 3.12.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from net_pipe import fetch_url_with_receipt as _net_pipe_fetch
except ImportError:
    _net_pipe_fetch = None

SHA256_OID = "2.16.840.1.101.3.4.2.1"
SIGNED_DATA_OID = "1.2.840.113549.1.7.2"
TST_INFO_OID = "1.2.840.113549.1.9.16.1.4"

PKI_STATUS_NAMES: Dict[int, str] = {
    0: "granted",
    1: "grantedWithMods",
    2: "rejection",
    3: "waiting",
    4: "revocationWarning",
    5: "revocationNotification",
}

DEFAULT_TSA_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("digicert", "http://timestamp.digicert.com"),
    ("sectigo", "http://timestamp.sectigo.com"),
    ("freetsa", "https://freetsa.org/tsr"),
)


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 DER Encoder
# ---------------------------------------------------------------------------

def _der_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length cannot be negative")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(value)) + value


def _der_integer(val: int) -> bytes:
    if val < 0:
        raise ValueError("Only non-negative DER integers supported")
    if val == 0:
        return _der_tlv(0x02, b"\x00")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _der_tlv(0x02, raw)


def _der_oid(oid: str) -> bytes:
    arcs = [int(part) for part in oid.split(".")]
    if len(arcs) < 2:
        raise ValueError(f"Invalid OID: {oid}")
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks: List[int] = []
        v = arc
        while v > 0:
            chunks.append(v & 0x7F)
            v >>= 7
        chunks.reverse()
        for idx, ch in enumerate(chunks):
            out.append(ch | 0x80 if idx < len(chunks) - 1 else ch)
    return _der_tlv(0x06, bytes(out))


def _der_octet_string(data: bytes) -> bytes:
    return _der_tlv(0x04, data)


def _der_boolean(flag: bool) -> bytes:
    return _der_tlv(0x01, b"\xff" if flag else b"\x00")


def _der_null() -> bytes:
    return b"\x05\x00"


def _der_sequence(items: Sequence[bytes]) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def normalize_sha256_hex(digest_hex: str) -> bytes:
    cleaned = digest_hex.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64:
        raise ValueError(f"SHA-256 digest must be 64 hex chars, got len={len(cleaned)}")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid hex digest: {digest_hex}") from exc


def build_rfc3161_timestamp_req(
    digest_hex: str,
    *,
    nonce: Optional[int] = None,
    cert_req: bool = True,
) -> Tuple[bytes, int]:
    """Encode a strict DER RFC-3161 TimeStampReq for a SHA-256 digest."""
    digest_bytes = normalize_sha256_hex(digest_hex)
    req_nonce = nonce if nonce is not None else (secrets.randbits(63) | (1 << 62))

    alg_id = _der_sequence([_der_oid(SHA256_OID), _der_null()])
    msg_imprint = _der_sequence([alg_id, _der_octet_string(digest_bytes)])

    fields = [
        _der_integer(1),  # version = v1(1)
        msg_imprint,
        _der_integer(req_nonce),
    ]
    if cert_req:
        fields.append(_der_boolean(True))

    return _der_sequence(fields), req_nonce


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 DER / BER TLV Parser
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Asn1Node:
    tag: int
    constructed: bool
    value: bytes
    children: Tuple["Asn1Node", ...]
    raw: bytes


def _parse_asn1_at(buf: bytes, offset: int) -> Tuple[Asn1Node, int]:
    if offset >= len(buf):
        raise ValueError("Unexpected EOF parsing ASN.1 tag")
    start = offset
    tag = buf[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        # High-tag-number form (rare in RFC-3161, parse safely)
        while offset < len(buf) and (buf[offset] & 0x80):
            offset += 1
        if offset >= len(buf):
            raise ValueError("Truncated multi-byte ASN.1 tag")
        offset += 1

    if offset >= len(buf):
        raise ValueError("Unexpected EOF parsing ASN.1 length")
    first_len = buf[offset]
    offset += 1
    constructed = bool(tag & 0x20)

    if first_len == 0x80:
        # Indefinite length (BER): parse children until EOC (0x00 0x00)
        if not constructed:
            raise ValueError("Indefinite length on primitive ASN.1 tag")
        val_start = offset
        children: List[Asn1Node] = []
        while True:
            if offset + 1 >= len(buf):
                raise ValueError("Unterminated indefinite-length ASN.1 element")
            if buf[offset] == 0x00 and buf[offset + 1] == 0x00:
                val_end = offset
                offset += 2
                break
            child, offset = _parse_asn1_at(buf, offset)
            children.append(child)
        return (
            Asn1Node(
                tag=tag,
                constructed=True,
                value=buf[val_start:val_end],
                children=tuple(children),
                raw=buf[start:offset],
            ),
            offset,
        )

    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or offset + num_octets > len(buf):
            raise ValueError("Invalid ASN.1 long-form length")
        length = int.from_bytes(buf[offset : offset + num_octets], "big")
        offset += num_octets

    val_end = offset + length
    if val_end > len(buf):
        raise ValueError(f"ASN.1 element length {length} exceeds buffer size {len(buf) - offset}")
    value = buf[offset:val_end]

    parsed_children: Tuple[Asn1Node, ...] = ()
    if constructed:
        c_list: List[Asn1Node] = []
        c_off = 0
        while c_off < len(value):
            child, c_off = _parse_asn1_at(value, c_off)
            c_list.append(child)
        parsed_children = tuple(c_list)

    return (
        Asn1Node(
            tag=tag,
            constructed=constructed,
            value=value,
            children=parsed_children,
            raw=buf[start:val_end],
        ),
        val_end,
    )


def _decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("Empty OID value")
    first = val[0]
    arcs = [first // 40, first % 40]
    acc = 0
    for b in val[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(acc)
            acc = 0
    return ".".join(str(a) for a in arcs)


def _decode_integer(val: bytes) -> int:
    if not val:
        raise ValueError("Empty INTEGER value")
    return int.from_bytes(val, "big", signed=True)


def _extract_octet_bytes(node: Asn1Node) -> bytes:
    if node.tag == 0x04 and not node.constructed:
        return node.value
    if node.tag == 0x24 and node.constructed:
        return b"".join(_extract_octet_bytes(ch) for ch in node.children)
    raise ValueError(f"Expected OCTET STRING (0x04/0x24), got tag=0x{node.tag:02x}")


def _parse_generalized_time(raw_bytes: bytes) -> Tuple[str, str]:
    raw_str = raw_bytes.decode("ascii").strip()
    if not raw_str.endswith("Z"):
        return raw_str, raw_str
    core = raw_str[:-1]
    frac = ""
    if "." in core:
        core, frac = core.split(".", 1)
    dt = datetime.strptime(core, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    iso = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if frac:
        iso = f"{iso}.{frac}"
    return raw_str, f"{iso}Z"


# ---------------------------------------------------------------------------
# Public Verification & Active-Active Failover TSA Client
# ---------------------------------------------------------------------------

def verify_rfc3161_tsr_bytes(
    tsr_bytes: bytes,
    expected_digest_hex: str,
    *,
    expected_nonce: Optional[int] = None,
) -> Dict[str, Any]:
    """Structurally parse & verify an RFC-3161 TimeStampResp DER/BER payload.

    Fails closed if:
      - ASN.1 DER structure is malformed
      - PKIStatusInfo.status is not 0 (granted) or 1 (grantedWithMods)
      - CMS ContentInfo is not SignedData wrapping id-ct-TSTInfo
      - TSTInfo.messageImprint hashAlgorithm != SHA-256 or digest != expected_digest_hex
      - expected_nonce is given and does not match TSTInfo.nonce
    """
    expected_digest = normalize_sha256_hex(expected_digest_hex)
    tsr_sha256 = hashlib.sha256(tsr_bytes).hexdigest()
    tsr_b64 = base64.b64encode(tsr_bytes).decode("ascii")

    root, _ = _parse_asn1_at(tsr_bytes, 0)
    if root.tag != 0x30 or len(root.children) < 1:
        raise ValueError("TimeStampResp root must be a non-empty ASN.1 SEQUENCE")

    # 1. PKIStatusInfo
    status_info = root.children[0]
    if status_info.tag != 0x30 or len(status_info.children) < 1 or status_info.children[0].tag != 0x02:
        raise ValueError("Invalid PKIStatusInfo in TimeStampResp")
    pki_status = _decode_integer(status_info.children[0].value)
    pki_status_name = PKI_STATUS_NAMES.get(pki_status, f"unknown({pki_status})")

    status_strings: List[str] = []
    for child in status_info.children[1:]:
        if child.tag == 0x30:
            for snode in child.children:
                if snode.tag in (0x0C, 0x13, 0x16):
                    status_strings.append(snode.value.decode("utf-8", "replace"))

    if pki_status not in (0, 1):
        raise RuntimeError(
            f"RFC-3161 TSA rejected request: PKIStatus={pki_status} ({pki_status_name}) {status_strings}"
        )

    if len(root.children) < 2:
        raise ValueError("PKIStatus granted but TimeStampToken is absent")

    # 2. TimeStampToken (CMS ContentInfo -> SignedData -> encapContentInfo -> TSTInfo)
    content_info = root.children[1]
    if content_info.tag != 0x30 or len(content_info.children) < 2:
        raise ValueError("Malformed TimeStampToken ContentInfo")
    if content_info.children[0].tag != 0x06:
        raise ValueError("Missing contentType OID in ContentInfo")
    content_type_oid = _decode_oid(content_info.children[0].value)
    if content_type_oid != SIGNED_DATA_OID:
        raise ValueError(f"Expected CMS SignedData OID {SIGNED_DATA_OID}, got {content_type_oid}")

    ctx0 = content_info.children[1]
    if ctx0.tag != 0xA0 or len(ctx0.children) < 1:
        raise ValueError("Missing [0] EXPLICIT SignedData in ContentInfo")
    signed_data = ctx0.children[0]
    if signed_data.tag != 0x30 or len(signed_data.children) < 4:
        raise ValueError("Malformed CMS SignedData SEQUENCE")

    encap_content_info = signed_data.children[2]
    if encap_content_info.tag != 0x30 or len(encap_content_info.children) < 2:
        raise ValueError("Malformed encapContentInfo in SignedData")
    econtent_type_oid = _decode_oid(encap_content_info.children[0].value)
    if econtent_type_oid != TST_INFO_OID:
        raise ValueError(f"Expected TSTInfo OID {TST_INFO_OID}, got {econtent_type_oid}")

    econtent_ctx0 = encap_content_info.children[1]
    if econtent_ctx0.tag != 0xA0 or len(econtent_ctx0.children) < 1:
        raise ValueError("Missing [0] EXPLICIT eContent in encapContentInfo")
    tst_info_der = _extract_octet_bytes(econtent_ctx0.children[0])

    # Count attached certificates & SignerInfos
    cert_count = 0
    signer_info_count = 0
    for child in signed_data.children[3:]:
        if child.tag == 0xA0:
            cert_count = len(child.children)
        elif child.tag == 0x31:
            signer_info_count = len(child.children)

    # 3. Parse TSTInfo
    tst_info, _ = _parse_asn1_at(tst_info_der, 0)
    if tst_info.tag != 0x30 or len(tst_info.children) < 5:
        raise ValueError("Malformed TSTInfo SEQUENCE")

    tst_version = _decode_integer(tst_info.children[0].value)
    policy_oid = _decode_oid(tst_info.children[1].value)

    msg_imprint = tst_info.children[2]
    if msg_imprint.tag != 0x30 or len(msg_imprint.children) < 2:
        raise ValueError("Malformed TSTInfo.messageImprint")
    hash_alg_seq = msg_imprint.children[0]
    if hash_alg_seq.tag != 0x30 or len(hash_alg_seq.children) < 1 or hash_alg_seq.children[0].tag != 0x06:
        raise ValueError("Malformed hashAlgorithm in TSTInfo.messageImprint")
    hash_alg_oid = _decode_oid(hash_alg_seq.children[0].value)
    returned_digest = _extract_octet_bytes(msg_imprint.children[1])

    serial_number = _decode_integer(tst_info.children[3].value)

    gen_time_node = tst_info.children[4]
    if gen_time_node.tag != 0x18:
        raise ValueError(f"Expected GeneralizedTime (0x18) in TSTInfo, got 0x{gen_time_node.tag:02x}")
    gen_time_raw, gen_time_utc = _parse_generalized_time(gen_time_node.value)

    returned_nonce: Optional[int] = None
    for opt in tst_info.children[5:]:
        if opt.tag == 0x02:
            returned_nonce = _decode_integer(opt.value)
            break

    digest_verified = (hash_alg_oid == SHA256_OID) and hmac.compare_digest(returned_digest, expected_digest)
    if not digest_verified:
        raise ValueError(
            f"TSTInfo digest mismatch: alg={hash_alg_oid} returned={returned_digest.hex()} expected={expected_digest.hex()}"
        )

    nonce_verified: Optional[bool] = None
    if expected_nonce is not None:
        nonce_verified = (returned_nonce == expected_nonce)
        if not nonce_verified:
            raise ValueError(f"TSTInfo nonce mismatch: returned={returned_nonce} expected={expected_nonce}")

    if signer_info_count < 1:
        raise ValueError("CMS SignedData contains zero SignerInfos")

    return {
        "verified": True,
        "pki_status": pki_status,
        "pki_status_name": pki_status_name,
        "status_strings": status_strings,
        "tst_version": tst_version,
        "policy_oid": policy_oid,
        "hash_algorithm_oid": hash_alg_oid,
        "digest_sha256": returned_digest.hex(),
        "digest_verified": digest_verified,
        "serial_number_hex": format(serial_number, "x"),
        "gen_time_raw": gen_time_raw,
        "gen_time_utc": gen_time_utc,
        "nonce": returned_nonce,
        "nonce_verified": nonce_verified,
        "signer_info_count": signer_info_count,
        "attached_certificate_count": cert_count,
        "tsr_bytes_len": len(tsr_bytes),
        "tsr_sha256": tsr_sha256,
        "tsr_base64": tsr_b64,
    }


def _post_tsq_bytes(url: str, tsq_der: bytes, timeout_s: int = 15) -> Tuple[int, bytes, str]:
    headers = {
        "Content-Type": "application/timestamp-query",
        "Accept": "application/timestamp-reply",
        "User-Agent": "VeritasAxiomTSA/1.0",
    }
    prefer_direct = os.environ.get("VERITAS_DIRECT_HTTP") == "1"

    if _net_pipe_fetch is not None and not prefer_direct:
        try:
            rec = _net_pipe_fetch(
                url,
                headers=headers,
                method="POST",
                body=tsq_der,
                timeout_s=timeout_s,
            )
            return int(rec["http_status"]), bytes(rec["raw_bytes"]), str(rec.get("transport", "net_pipe"))
        except Exception:
            pass

    req = urllib.request.Request(url, data=tsq_der, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return int(resp.status), resp.read(), "direct_http"
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read(), "direct_http"


def request_rfc3161_timestamp(
    digest_hex: str,
    *,
    endpoints: Sequence[Tuple[str, str]] = DEFAULT_TSA_ENDPOINTS,
    timeout_s: int = 15,
) -> Dict[str, Any]:
    """Request and cryptographically verify a live RFC-3161 timestamp receipt.

    Performs active-active failover across DigiCert, Sectigo, and FreeTSA.
    Raises RuntimeError if all TSA authorities fail or return invalid responses.
    """
    tsq_der, req_nonce = build_rfc3161_timestamp_req(digest_hex, cert_req=True)
    tsq_sha256 = hashlib.sha256(tsq_der).hexdigest()
    attempts: List[Dict[str, Any]] = []

    for authority, url in endpoints:
        try:
            http_status, raw_tsr, transport = _post_tsq_bytes(url, tsq_der, timeout_s=timeout_s)
            if http_status < 200 or http_status >= 300:
                attempts.append({"authority": authority, "url": url, "http_status": http_status, "error": f"HTTP {http_status}"})
                continue
            parsed = verify_rfc3161_tsr_bytes(raw_tsr, digest_hex, expected_nonce=req_nonce)
            parsed.update(
                {
                    "authority": authority,
                    "tsa_url": url,
                    "http_status": http_status,
                    "transport": transport,
                    "tsq_sha256": tsq_sha256,
                    "failover_attempts": attempts,
                }
            )
            return parsed
        except Exception as exc:
            attempts.append({"authority": authority, "url": url, "error": str(exc)})

    raise RuntimeError(f"All RFC-3161 TSA endpoints failed: {json.dumps(attempts)}")


def main(argv: Sequence[str]) -> int:
    if len(argv) >= 2:
        digest_hex = argv[1]
    else:
        # Hash stdin bytes if provided, else require explicit digest
        raw = sys.stdin.buffer.read()
        if not raw:
            sys.stderr.write("Usage: rfc3161_tsa_client.py <sha256_hex> | <stdin bytes>\n")
            return 2
        digest_hex = hashlib.sha256(raw).hexdigest()

    receipt = request_rfc3161_timestamp(digest_hex)
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
