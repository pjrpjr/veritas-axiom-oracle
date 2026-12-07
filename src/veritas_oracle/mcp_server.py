"""Zero-dependency stdio JSON-RPC 2.0 MCP Server for Veritas Axiom Oracle."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from typing import Any

from . import __version__
from .core import (
    build_commit_reveal_capsule,
    check_gaap_conservation,
    evaluate_oracle_ambiguity,
    find_zk_twin_witness,
    score_cross_venue_divergence,
    synthesize_polytope_arb,
    verify_mutex_arbitrage,
)

TOOLS = [
    {
        "name": "verify_polytope_arb",
        "description": "Compute exact rational Farkas Simplex arbitrage basket over outcome polytope vertices with fee-adjusted guarantee.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "valid_vertices": {"type": "array", "items": {"type": "array", "items": {"type": "integer"}}},
                "ask_prices": {"type": "array", "items": {"type": ["number", "string"]}},
                "bid_prices": {"type": "array", "items": {"type": ["number", "string"]}},
                "taker_fee_bps": {"type": "integer", "default": 20},
                "max_gross_notional": {"type": ["number", "string"], "default": 100},
            },
            "required": ["valid_vertices", "ask_prices", "bid_prices"],
        },
    },
    {
        "name": "verify_sec_gaap_conservation",
        "description": "Verify GAAP Balance Sheet identity (including TemporaryEquity & MI), Sloan accrual divergence, YoY AR-vs-Revenue gap, and debt leverage covenant.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "facts": {"type": "object"},
                "tolerance_usd": {"type": ["number", "string"], "default": 1.0},
            },
            "required": ["facts"],
        },
    },
    {
        "name": "find_zk_twin_witness",
        "description": "Verify determinism or discover dual distinct satisfying witnesses (underconstraint bug) over finite-field R1CS constraints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prime_p": {"type": "integer"},
                "public_vars": {"type": "array", "items": {"type": "string"}},
                "private_vars": {"type": "array", "items": {"type": "string"}},
                "public_inputs": {"type": "object"},
                "constraints": {"type": "array", "items": {"type": "object"}},
                "target_vars": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["prime_p", "public_vars", "private_vars", "public_inputs", "constraints"],
        },
    },
    {
        "name": "score_oracle_dispute_risk",
        "description": "Score prediction market resolution clause ambiguity (UMA / CFTC / UTC vs ET / close vs intraday divergence).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "question": {"type": "string"},
                "description": {"type": "string"},
                "compare_venue": {"type": "object"},
            },
            "required": ["question", "description"],
        },
    },
    {
        "name": "seal_blind_proof_capsule",
        "description": "Seal sensitive arbitrage/audit findings into a zero-leakage SHA-256 Commit-Reveal Merkle Blind Proof Capsule with VCG escrow clearing terms.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "claim_type": {"type": "string"},
                "target_id": {"type": "string"},
                "payload": {"type": "object"},
                "salt_hex": {"type": "string"},
            },
            "required": ["claim_type", "target_id", "payload", "salt_hex"],
        },
    },
    {
        "name": "probe_bazaar_x402_endpoint",
        "description": "Inspect live Base USDC x402 payment descriptor or MCP endpoint metadata for Veritas curated cards on Causal Bazaar.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "card_id": {
                    "type": "string",
                    "enum": [
                        "veritas_polytope_oracle_arb_shield_pro",
                        "veritas_sec_gaap_smt_falsifier_pro",
                    ],
                }
            },
            "required": ["card_id"],
        },
    },
]


def _handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "verify_polytope_arb":
        res = synthesize_polytope_arb(
            args["valid_vertices"],
            args["ask_prices"],
            args["bid_prices"],
            taker_fee_bps=int(args.get("taker_fee_bps", 20)),
            max_gross_notional=args.get("max_gross_notional", 100),
        )
        if args.get("exhaustive_mutex"):
            res["mutex_check"] = verify_mutex_arbitrage(
                args["ask_prices"],
                args["bid_prices"],
                exhaustive_partition=True,
                taker_fee_bps=int(args.get("taker_fee_bps", 20)),
            )
        return res
    if name == "verify_sec_gaap_conservation":
        return check_gaap_conservation(args["facts"], tolerance_usd=args.get("tolerance_usd", 1.0))
    if name == "find_zk_twin_witness":
        return find_zk_twin_witness(
            prime_p=int(args["prime_p"]),
            public_vars=args["public_vars"],
            private_vars=args["private_vars"],
            public_inputs=args["public_inputs"],
            constraints=args["constraints"],
            target_vars=args.get("target_vars"),
        )
    if name == "score_oracle_dispute_risk":
        out = evaluate_oracle_ambiguity(args["question"], args["description"])
        cmp_v = args.get("compare_venue")
        if isinstance(cmp_v, dict):
            out["cross_venue"] = score_cross_venue_divergence(
                str(cmp_v.get("venue_a_name", "VenueA")),
                args["description"],
                float(cmp_v.get("venue_a_yes_price", 0.5)),
                str(cmp_v.get("venue_b_name", "VenueB")),
                str(cmp_v.get("venue_b_text", "")),
                float(cmp_v.get("venue_b_yes_price", 0.5)),
            )
        return out
    if name == "seal_blind_proof_capsule":
        return build_commit_reveal_capsule(
            claim_type=str(args["claim_type"]),
            target_id=str(args["target_id"]),
            payload=dict(args["payload"]),
            salt_hex=str(args["salt_hex"]),
        )
    if name == "probe_bazaar_x402_endpoint":
        cid = str(args["card_id"])
        url = f"https://bazaar.fastmesh.dev/x402/cards/{cid}/mcp"
        req = urllib.request.Request(
            url,
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode(),
            headers={"Content-Type": "application/json", "User-Agent": f"veritas-axiom-oracle/{__version__}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return {"ok": True, "url": url, "status": resp.status, "body": json.loads(resp.read().decode())}
        except urllib.error.HTTPError as exc:
            body_txt = exc.read().decode("utf-8", "replace")
            return {"ok": exc.code == 402, "url": url, "status": exc.code, "x402_challenge": body_txt[:1000]}
    raise ValueError(f"Unknown tool: {name}")


def dispatch_jsonrpc(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "veritas-axiom-oracle", "version": __version__},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            res = _handle_tool_call(str(params.get("name", "")), dict(params.get("arguments") or {}))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=True)}]},
            }
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        resp = dispatch_jsonrpc(json.loads(raw))
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
