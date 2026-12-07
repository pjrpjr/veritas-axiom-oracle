"""Zero-dependency tests including zero-leak compliance checks for Veritas Axiom Oracle."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from veritas_oracle.core import (
    build_commit_reveal_capsule,
    check_gaap_conservation,
    evaluate_oracle_ambiguity,
    find_zk_twin_witness,
    frank_wolfe_bregman_projection,
    score_cross_venue_divergence,
    synthesize_polytope_arb,
    verify_mutex_arbitrage,
)
from veritas_oracle.mcp_server import dispatch_jsonrpc


class VeritasOracleTest(unittest.TestCase):
    def test_farkas_polytope_and_bregman(self) -> None:
        res = synthesize_polytope_arb(
            valid_vertices=[[1, 0], [0, 1]],
            ask_prices=[0.41, 0.42],
            bid_prices=[0.39, 0.40],
            taker_fee_bps=20,
            max_gross_notional=100,
        )
        self.assertTrue(res["arbitrage_proven"])
        self.assertEqual(res["guaranteed_min_profit_exact"], "8417/415")
        proj = frank_wolfe_bregman_projection([[1, 0], [0, 1]], [0.41, 0.42])
        self.assertTrue(proj["ok"])
        self.assertGreater(proj["bregman_kl_divergence"], 0.01)

    def test_mutex_leakage_guard(self) -> None:
        res = verify_mutex_arbitrage([0.30, 0.30], [0.28, 0.28], exhaustive_partition=False)
        self.assertFalse(res["arbitrage_proven"])
        self.assertEqual(res["reason"], "non_exhaustive_universe_allows_all_no_leak")

    def test_gaap_balance_sheet_temporary_equity_and_violation(self) -> None:
        sat = check_gaap_conservation(
            {
                "assets": 500_000,
                "liabilities": 200_000,
                "temporary_equity": 50_000,
                "stockholders_equity": 240_000,
                "noncontrolling_interest": 10_000,
            }
        )
        self.assertEqual(sat["verdict"], "SAT_CONSERVED")

        unsat = check_gaap_conservation(
            {
                "assets": 1_000_000,
                "liabilities": 400_000,
                "stockholders_equity": 500_000,
                "net_income": 200_000,
                "operating_cash_flow": -50_000,
                "ebitda": 100_000,
                "total_debt": 450_000,
                "max_leverage_ratio": 3.5,
            }
        )
        self.assertEqual(unsat["verdict"], "UNSAT_FALSIFIED")
        self.assertEqual(unsat["violation_count"], 3)

    def test_zk_twin_witness_broken_vs_sound(self) -> None:
        # Broken circuit: only enforces inv * in = out without asserting out == 0 or inv constraint
        broken = find_zk_twin_witness(
            prime_p=7,
            public_vars=["x"],
            private_vars=["out", "inv"],
            public_inputs={"x": 0},
            constraints=[
                {"a": [[-1, "x"]], "b": [[1, "inv"]], "c": [[1, "out"], [-1, "ONE"]]},
            ],
            target_vars=["out"],
        )
        # x=0 => 0 * inv = out - 1 => out uniquely 1 here; drop constraint -> twin witness
        under = find_zk_twin_witness(
            prime_p=7,
            public_vars=["x"],
            private_vars=["b0", "b1"],
            public_inputs={"x": 2},
            constraints=[
                {"a": [[1, "b0"], [2, "b1"]], "b": [[1, "ONE"]], "c": [[1, "x"]]},
            ],
            target_vars=["b0", "b1"],
        )
        self.assertEqual(under["determinism"], "UNDERCONSTRAINED_SOUNDNESS_BREAK")
        self.assertNotEqual(under["witness_1"], under["witness_2"])

        sound = find_zk_twin_witness(
            prime_p=7,
            public_vars=["x"],
            private_vars=["b0", "b1"],
            public_inputs={"x": 2},
            constraints=[
                {"a": [[1, "b0"]], "b": [[1, "b0"], [-1, "ONE"]], "c": []},
                {"a": [[1, "b1"]], "b": [[1, "b1"], [-1, "ONE"]], "c": []},
                {"a": [[1, "b0"], [2, "b1"]], "b": [[1, "ONE"]], "c": [[1, "x"]]},
            ],
            target_vars=["b0", "b1"],
        )
        self.assertEqual(sound["determinism"], "UNIQUE_WITHIN_FIELD_CHECK")
        self.assertTrue(broken["ok"])

    def test_oracle_ambiguity_and_capsule_and_mcp(self) -> None:
        amb = evaluate_oracle_ambiguity(
            "Will X hit target?",
            "Resolves via official release consensus; if alternate source unavailable by 11:59 ET.",
        )
        self.assertEqual(amb["dispute_risk_tier"], "HIGH")
        cap = build_commit_reveal_capsule(
            claim_type="POLYTOPE_ARB",
            target_id="evt_1",
            payload={"edge": "8417/415"},
            salt_hex="deadbeef",
        )
        self.assertEqual(len(cap["merkle_root"]), 64)
        resp = dispatch_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "score_oracle_dispute_risk", "arguments": {"question": "Q", "description": "official release close price"}},
            }
        )
        body = json.loads(resp["result"]["content"][0]["text"])
        self.assertTrue(body["ok"])

    def test_zero_secret_and_internal_path_leak(self) -> None:
        root = Path(__file__).resolve().parent.parent
        forbidden = [
            re.compile("/" + "Users/"),
            re.compile("/" + "root/"),
            re.compile(r"sslip" + r"\.io"),
            re.compile("sk2" + r"_[A-Za-z0-9_]+"),
            re.compile("ghp" + r"_[A-Za-z0-9_]+"),
            re.compile("206" + r"\.189\.67\.53"),
        ]
        for path in root.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            txt = path.read_text(encoding="utf-8", errors="ignore")
            for pat in forbidden:
                self.assertIsNone(pat.search(txt), f"Forbidden leak pattern {pat.pattern} in {path}")


if __name__ == "__main__":
    unittest.main()
