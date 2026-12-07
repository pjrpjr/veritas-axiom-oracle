"""Zero-dependency CLI for Veritas Axiom Oracle."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import (
    build_commit_reveal_capsule,
    check_gaap_conservation,
    evaluate_oracle_ambiguity,
    find_zk_twin_witness,
    synthesize_polytope_arb,
)
from .mcp_server import main as mcp_main


def _load_json_input(raw: str) -> dict:
    p = Path(raw)
    if p.exists() and p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    return json.loads(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="veritas-oracle", description="Formal polytope arbitrage, GAAP conservation, ZK twin-witness & blind capsule CLI.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_poly = sub.add_parser("verify-polytope", help="Run exact rational Farkas Simplex LP over outcome polytope.")
    p_poly.add_argument("input_json", help="JSON string or path containing valid_vertices, ask_prices, bid_prices.")

    p_gaap = sub.add_parser("verify-gaap", help="Verify GAAP balance sheet + Sloan accrual + covenant constraints.")
    p_gaap.add_argument("input_json", help="JSON string or path containing financial facts.")

    p_zk = sub.add_parser("verify-zk", help="Check finite-field R1CS determinism / underconstraint witness pair.")
    p_zk.add_argument("input_json", help="JSON string or path containing R1CS specification.")

    p_amb = sub.add_parser("score-ambiguity", help="Score prediction market resolution wording ambiguity.")
    p_amb.add_argument("--question", required=True)
    p_amb.add_argument("--description", default="")

    p_cap = sub.add_parser("seal-capsule", help="Seal a SHA-256 Commit-Reveal Merkle Blind Proof Capsule.")
    p_cap.add_argument("input_json", help="JSON string or path containing claim_type, target_id, payload, salt_hex.")

    sub.add_parser("serve-mcp", help="Run JSON-RPC 2.0 MCP server over stdio.")

    args = parser.parse_args(argv)
    if args.cmd == "serve-mcp":
        mcp_main()
        return 0
    if args.cmd == "score-ambiguity":
        out = evaluate_oracle_ambiguity(args.question, args.description)
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return 0

    data = _load_json_input(args.input_json)
    if args.cmd == "verify-polytope":
        out = synthesize_polytope_arb(
            data["valid_vertices"],
            data["ask_prices"],
            data["bid_prices"],
            taker_fee_bps=int(data.get("taker_fee_bps", 20)),
            max_gross_notional=data.get("max_gross_notional", 100),
        )
    elif args.cmd == "verify-gaap":
        out = check_gaap_conservation(data.get("facts", data), tolerance_usd=data.get("tolerance_usd", 1.0))
    elif args.cmd == "verify-zk":
        out = find_zk_twin_witness(
            prime_p=int(data["prime_p"]),
            public_vars=data["public_vars"],
            private_vars=data["private_vars"],
            public_inputs=data["public_inputs"],
            constraints=data["constraints"],
            target_vars=data.get("target_vars"),
        )
    elif args.cmd == "seal-capsule":
        out = build_commit_reveal_capsule(
            claim_type=str(data["claim_type"]),
            target_id=str(data["target_id"]),
            payload=dict(data["payload"]),
            salt_hex=str(data["salt_hex"]),
        )
    else:
        return 2
    sys.stdout.write(json.dumps(out, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
