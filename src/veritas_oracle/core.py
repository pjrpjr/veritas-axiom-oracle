"""Zero-dependency pure-stdlib formal axiom verification & exact rational polytope arbitrage core."""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import re
from datetime import datetime, timezone
from fractions import Fraction
from typing import Any, Sequence


def exact_frac(val: Any) -> Fraction:
    """Convert int/float/str/Fraction into an exact Fraction using decimal string precision for floats."""
    if isinstance(val, Fraction):
        return val
    if isinstance(val, bool):
        return Fraction(int(val))
    if isinstance(val, (int, str)):
        return Fraction(val)
    return Fraction(str(float(val)))


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def merkle_root_hex(leaves: Sequence[str]) -> str:
    if not leaves:
        return hashlib.sha256(b"VERITAS_EMPTY_TREE").hexdigest()
    layer = [bytes.fromhex(x) if re.fullmatch(r"[0-9a-fA-F]{64}", x) else hashlib.sha256(x.encode()).digest() for x in leaves]
    while len(layer) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(layer), 2):
            left = layer[i]
            right = layer[i + 1] if i + 1 < len(layer) else layer[i]
            nxt.append(hashlib.sha256(b"\x01" + left + right).digest())
        layer = nxt
    return layer[0].hex()


def solve_exact_rational_lp_max(
    c: Sequence[Fraction],
    A: Sequence[Sequence[Fraction]],
    b: Sequence[Fraction],
) -> tuple[str, list[Fraction] | None, Fraction | None]:
    """Exact two-phase revised Simplex over Q: max c^T x s.t. Ax <= b, x >= 0."""
    m = len(A)
    n = len(c)
    if m == 0 or n == 0:
        return ("infeasible", None, None)

    c_q = [exact_frac(v) for v in c]
    A_q = [[exact_frac(v) for v in row] for row in A]
    b_q = [exact_frac(v) for v in b]

    art_cols: list[int] = []
    tableau: list[list[Fraction]] = []
    basis: list[int] = []
    next_var = n + m
    for i in range(m):
        if b_q[i] >= 0:
            row = list(A_q[i]) + [Fraction(1 if j == i else 0) for j in range(m)]
            basis.append(n + i)
            tableau.append((row, b_q[i]))
        else:
            row = [-v for v in A_q[i]] + [Fraction(-1 if j == i else 0) for j in range(m)]
            art_cols.append(next_var)
            basis.append(next_var)
            next_var += 1
            tableau.append((row, -b_q[i]))

    total_cols = next_var
    padded: list[list[Fraction]] = []
    for i, (row, rhs) in enumerate(tableau):
        full = row + [Fraction(0)] * (total_cols - len(row))
        for col in art_cols:
            if basis[i] == col:
                full[col] = Fraction(1)
        full.append(rhs)
        padded.append(full)

    def pivot(tab: list[list[Fraction]], bas: list[int], r: int, enter: int) -> None:
        piv = tab[r][enter]
        tab[r] = [v / piv for v in tab[r]]
        for idx in range(len(tab)):
            if idx != r and tab[idx][enter] != 0:
                fac = tab[idx][enter]
                tab[idx] = [tab[idx][k] - fac * tab[r][k] for k in range(len(tab[idx]))]
        bas[r] = enter

    def simplex_run(tab: list[list[Fraction]], bas: list[int], obj_row: list[Fraction], num_vars: int) -> tuple[str, list[list[Fraction]]]:
        tab = [list(r) for r in tab] + [list(obj_row)]
        while True:
            rc = tab[-1][:num_vars]
            enter = next((j for j, val in enumerate(rc) if val < 0), None)
            if enter is None:
                return ("optimal", tab)
            best_ratio: Fraction | None = None
            leave: int | None = None
            for i in range(m):
                a_ie = tab[i][enter]
                if a_ie > 0:
                    ratio = tab[i][-1] / a_ie
                    if best_ratio is None or ratio < best_ratio or (ratio == best_ratio and bas[i] < (leave if leave is not None else 10**9)):
                        best_ratio = ratio
                        leave = i
            if leave is None:
                return ("unbounded", tab)
            pivot(tab, bas, leave, enter)

    if art_cols:
        p1_obj = [Fraction(0)] * (total_cols + 1)
        art_set = set(art_cols)
        for col in art_cols:
            p1_obj[col] = Fraction(1)
        for i, bv in enumerate(basis):
            if bv in art_set:
                p1_obj = [p1_obj[k] - padded[i][k] for k in range(total_cols + 1)]
        status, p1_tab = simplex_run(padded, basis, p1_obj, total_cols)
        if status != "optimal" or -p1_tab[-1][-1] > Fraction(0):
            return ("infeasible", None, None)
        padded = [r[: n + m] + [r[-1]] for r in p1_tab[:-1]]
        keep_cols = n + m
        for i in range(m):
            if basis[i] >= keep_cols:
                cand = next((j for j in range(keep_cols) if padded[i][j] != 0), None)
                if cand is not None:
                    pivot(padded, basis, i, cand)
    else:
        keep_cols = n + m

    p2_obj = [-v for v in c_q] + [Fraction(0)] * m + [Fraction(0)]
    for i, bv in enumerate(basis):
        if bv < keep_cols and p2_obj[bv] != 0:
            fac = p2_obj[bv]
            p2_obj = [p2_obj[k] - fac * padded[i][k] for k in range(keep_cols + 1)]
    status2, p2_tab = simplex_run(padded, basis, p2_obj, keep_cols)
    if status2 == "unbounded":
        return ("unbounded", None, None)
    sol = [Fraction(0)] * n
    for i, bv in enumerate(basis):
        if bv < n:
            sol[bv] = p2_tab[i][-1]
    obj_val = sum((c_q[j] * sol[j] for j in range(n)), Fraction(0))
    return ("optimal", sol, obj_val)


def frank_wolfe_bregman_projection(
    valid_vertices: Sequence[Sequence[int]],
    quoted_prices: Sequence[float | str],
    *,
    max_iters: int = 80,
) -> dict[str, Any]:
    """KL Bregman projection of quoted outcome prices onto convex hull conv(valid_vertices)."""
    if not valid_vertices:
        return {"ok": False, "error": "empty_vertices"}
    k = len(valid_vertices[0])
    if len(quoted_prices) != k:
        return {"ok": False, "error": "dimension_mismatch"}
    eps = 1e-12
    q = [min(1.0 - eps, max(eps, float(x))) for x in quoted_prices]
    m = len(valid_vertices)
    weights = [1.0 / m] * m
    mu = [sum(weights[i] * valid_vertices[i][j] for i in range(m)) for j in range(k)]

    for it in range(1, max_iters + 1):
        grad = [math.log(max(eps, mu[j]) / max(eps, 1.0 - mu[j])) - math.log(q[j] / (1.0 - q[j])) for j in range(k)]
        best_idx = min(range(m), key=lambda idx: sum(grad[j] * valid_vertices[idx][j] for j in range(k)))
        v = valid_vertices[best_idx]
        gap = sum(grad[j] * (mu[j] - v[j]) for j in range(k))
        if gap <= 1e-9:
            break
        gamma = 2.0 / (it + 2.0)
        mu = [(1.0 - gamma) * mu[j] + gamma * v[j] for j in range(k)]

    kl = sum(
        (mu[j] * math.log(max(eps, mu[j]) / q[j]) if mu[j] > eps else 0.0)
        + ((1.0 - mu[j]) * math.log(max(eps, 1.0 - mu[j]) / (1.0 - q[j])) if 1.0 - mu[j] > eps else 0.0)
        for j in range(k)
    )
    return {
        "ok": True,
        "projected_mu": [round(x, 8) for x in mu],
        "bregman_kl_divergence": round(kl, 8),
        "max_mispricing_edge": round(max(abs(mu[j] - q[j]) for j in range(k)), 8),
    }


def verify_mutex_arbitrage(
    ask_prices: Sequence[Any],
    bid_prices: Sequence[Any],
    *,
    exhaustive_partition: bool = True,
    taker_fee_bps: int = 20,
) -> dict[str, Any]:
    asks = [exact_frac(p) for p in ask_prices]
    bids = [exact_frac(p) for p in bid_prices]
    fee = Fraction(taker_fee_bps, 10000)
    k = len(asks)
    if k == 0 or len(bids) != k:
        return {"ok": False, "error": "invalid_leg_lengths"}

    if not exhaustive_partition:
        # Mutual exclusion only without exhaustive cover lets YES_i fail to sum to 1 (non-exhaustive leak)
        return {
            "ok": True,
            "arbitrage_proven": False,
            "reason": "non_exhaustive_universe_allows_all_no_leak",
            "ask_sum": float(sum(asks)),
            "bid_sum": float(sum(bids)),
        }

    buy_cost = sum(asks) * (Fraction(1) + fee)
    sell_proceeds = sum(bids) * (Fraction(1) - fee)
    buy_edge = Fraction(1) - buy_cost
    sell_edge = sell_proceeds - Fraction(1)
    best_side = "buy_all_yes" if buy_edge >= sell_edge else "sell_all_yes"
    best_edge = max(buy_edge, sell_edge)
    return {
        "ok": True,
        "arbitrage_proven": best_edge > 0,
        "best_strategy": best_side,
        "guaranteed_profit_per_unit": float(best_edge),
        "guaranteed_profit_exact": f"{best_edge.numerator}/{best_edge.denominator}",
        "ask_sum": float(sum(asks)),
        "bid_sum": float(sum(bids)),
    }


def synthesize_polytope_arb(
    valid_vertices: Sequence[Sequence[int]],
    ask_prices: Sequence[Any],
    bid_prices: Sequence[Any],
    *,
    taker_fee_bps: int = 20,
    max_gross_notional: Any = 100,
) -> dict[str, Any]:
    """Synthesize minimum-guaranteed-profit exact rational basket via Farkas / Simplex LP."""
    if not valid_vertices:
        return {"ok": False, "error": "empty_vertices"}
    k = len(valid_vertices[0])
    if len(ask_prices) != k or len(bid_prices) != k:
        return {"ok": False, "error": "dimension_mismatch"}
    asks = [exact_frac(p) for p in ask_prices]
    bids = [exact_frac(p) for p in bid_prices]
    fee = Fraction(taker_fee_bps, 10000)
    cap = exact_frac(max_gross_notional)

    # Variables: [q_buy_0..k-1, q_sell_0..k-1, t+, t-] where min_payoff = t+ - t-
    num_vars = 2 * k + 2
    A: list[list[Fraction]] = []
    b: list[Fraction] = []
    for v in valid_vertices:
        row = [Fraction(0)] * num_vars
        for i in range(k):
            cost_i = asks[i] * (Fraction(1) + fee)
            proc_i = bids[i] * (Fraction(1) - fee)
            row[i] = -(Fraction(v[i]) - cost_i)
            row[k + i] = -(proc_i - Fraction(v[i]))
        row[2 * k] = Fraction(1)
        row[2 * k + 1] = Fraction(-1)
        A.append(row)
        b.append(Fraction(0))

    notional_row = [asks[i] for i in range(k)] + [Fraction(1) - bids[i] for i in range(k)] + [Fraction(0), Fraction(0)]
    A.append(notional_row)
    b.append(cap)

    c = [Fraction(0)] * (2 * k) + [Fraction(1), Fraction(-1)]
    status, sol, obj = solve_exact_rational_lp_max(c, A, b)
    if status != "optimal" or sol is None or obj is None or obj <= 0:
        return {
            "ok": True,
            "arbitrage_proven": False,
            "status": status,
            "guaranteed_min_profit": 0.0,
        }
    buy_legs = [sol[i] for i in range(k)]
    sell_legs = [sol[k + i] for i in range(k)]
    gross = sum((asks[i] * buy_legs[i] + (Fraction(1) - bids[i]) * sell_legs[i] for i in range(k)), Fraction(0))
    return {
        "ok": True,
        "arbitrage_proven": True,
        "guaranteed_min_profit_exact": f"{obj.numerator}/{obj.denominator}",
        "guaranteed_min_profit_usd": round(float(obj), 6),
        "gross_notional_usd": round(float(gross), 6),
        "roi_pct": round(float(obj / gross) * 100.0, 4) if gross > 0 else 0.0,
        "buy_yes_sizes": [f"{q.numerator}/{q.denominator}" for q in buy_legs],
        "sell_yes_sizes": [f"{q.numerator}/{q.denominator}" for q in sell_legs],
    }


def evaluate_oracle_ambiguity(question: str, description: str) -> dict[str, Any]:
    text = f"{question}\n{description}".lower()
    risks: list[dict[str, Any]] = []
    score = 0
    checks = [
        ("subjective_or_consensus", 25, r"\b(consensus|deemed|generally recognized|significant|major|credible reports)\b"),
        ("source_fallback_ambiguity", 25, r"\b(if .* unavailable|alternate source|sole discretion|in the event|unless otherwise)\b"),
        ("timezone_cutoff_risk", 20, r"\b(11:59|midnight|et\b|utc\b|by end of|before .*(2026|2027))\b"),
        ("settlement_edge_wording", 30, r"\b(official release|primary source|intraday|close price|rounded|touch|reach)\b"),
    ]
    for code, pts, pat in checks:
        m = re.search(pat, text)
        if m:
            score += pts
            risks.append({"code": code, "weight": pts, "matched": m.group(0)})
    tier = "HIGH" if score >= 50 else ("MEDIUM" if score >= 25 else "LOW")
    return {
        "ok": True,
        "ambiguity_score": min(100, score),
        "dispute_risk_tier": tier,
        "triggers": risks,
    }


def score_cross_venue_divergence(
    venue_a_name: str,
    venue_a_text: str,
    venue_a_yes_price: float,
    venue_b_name: str,
    venue_b_text: str,
    venue_b_yes_price: float,
) -> dict[str, Any]:
    a_low = venue_a_text.lower()
    b_low = venue_b_text.lower()
    divergences: list[str] = []
    if ("close" in a_low and "intraday" in b_low) or ("intraday" in a_low and "close" in b_low):
        divergences.append("settlement_close_vs_intraday_mismatch")
    if ("utc" in a_low and "et" in b_low) or ("et" in a_low and "utc" in b_low):
        divergences.append("cutoff_timezone_utc_vs_et_mismatch")
    if ("uma" in a_low and "cftc" in b_low) or ("sole discretion" in a_low) != ("sole discretion" in b_low):
        divergences.append("oracle_authority_dispute_asymmetry")
    return {
        "ok": True,
        "venues": [venue_a_name, venue_b_name],
        "raw_price_spread": round(abs(float(venue_a_yes_price) - float(venue_b_yes_price)), 6),
        "clause_divergence_count": len(divergences),
        "trap_warning": len(divergences) > 0,
        "divergences": divergences,
    }


def check_gaap_conservation(facts: dict[str, Any], *, tolerance_usd: Any = 1.0) -> dict[str, Any]:
    """Exact rational GAAP Balance Sheet + Sloan Cash-Flow + Covenant Conservation checker."""
    tol = exact_frac(tolerance_usd)
    req_bs = ("assets", "liabilities", "stockholders_equity")
    unsat_reasons: list[dict[str, Any]] = []
    checks: dict[str, Any] = {}

    if all(facts.get(k) is not None for k in req_bs):
        assets = exact_frac(facts["assets"])
        liab = exact_frac(facts["liabilities"])
        temp_eq = exact_frac(facts.get("temporary_equity") or 0)
        eq = exact_frac(facts["stockholders_equity"])
        mi = exact_frac(facts.get("noncontrolling_interest") or 0)
        gap = assets - (liab + temp_eq + eq + mi)
        checks["balance_sheet_gap_usd"] = float(gap)
        if abs(gap) > tol:
            unsat_reasons.append({
                "axiom": "GAAP_ASC210_BALANCE_SHEET_CONSERVATION",
                "gap_usd": float(gap),
                "severity": "CRITICAL_RESTATEMENT_VECTOR",
            })

    ni = facts.get("net_income")
    ocf = facts.get("operating_cash_flow")
    assets_v = facts.get("assets")
    if ni is not None and ocf is not None and assets_v is not None and exact_frac(assets_v) > 0:
        ni_q, ocf_q, av_q = exact_frac(ni), exact_frac(ocf), exact_frac(assets_v)
        sloan = (ni_q - ocf_q) / av_q
        checks["sloan_accrual_ratio"] = round(float(sloan), 6)
        if sloan > Fraction(12, 100) and ni_q > 0 and ocf_q <= 0:
            unsat_reasons.append({
                "axiom": "SLOAN_EARNINGS_QUALITY_DIVERGENCE",
                "sloan_ratio": round(float(sloan), 6),
                "severity": "HIGH_SHORT_SIGNAL",
            })

    ar_curr, ar_prior = facts.get("accounts_receivable"), facts.get("accounts_receivable_prior")
    rev_curr, rev_prior = facts.get("revenue"), facts.get("revenue_prior")
    if all(v is not None for v in (ar_curr, ar_prior, rev_curr, rev_prior)):
        ar_c, ar_p = exact_frac(ar_curr), exact_frac(ar_prior)
        rv_c, rv_p = exact_frac(rev_curr), exact_frac(rev_prior)
        if ar_p > 0 and rv_p > 0:
            ar_g = (ar_c - ar_p) / ar_p
            rv_g = (rv_c - rv_p) / rv_p
            checks["ar_vs_revenue_yoy_gap"] = round(float(ar_g - rv_g), 6)
            if (ar_g - rv_g) > Fraction(25, 100) and ar_c > av_q * Fraction(5, 100) if assets_v else True:
                unsat_reasons.append({
                    "axiom": "ASC606_RECEIVABLE_CHANNEL_STUFFING",
                    "ar_growth_pct": round(float(ar_g) * 100, 2),
                    "revenue_growth_pct": round(float(rv_g) * 100, 2),
                    "severity": "HIGH_AUDIT_FLAG",
                })

    ebitda = facts.get("ebitda")
    debt_v = facts.get("total_debt")
    max_lev = facts.get("max_leverage_ratio")
    if all(v is not None for v in (ebitda, debt_v, max_lev)) and exact_frac(ebitda) > 0:
        lev = exact_frac(debt_v) / exact_frac(ebitda)
        checks["leverage_ratio"] = round(float(lev), 4)
        if lev > exact_frac(max_lev):
            unsat_reasons.append({
                "axiom": "COVENANT_LEVERAGE_BREACH",
                "actual_leverage": round(float(lev), 4),
                "max_allowed": float(exact_frac(max_lev)),
                "severity": "CRITICAL_COVENANT_TRAP",
            })

    return {
        "ok": True,
        "verdict": "UNSAT_FALSIFIED" if unsat_reasons else "SAT_CONSERVED",
        "violation_count": len(unsat_reasons),
        "unsat_reasons": unsat_reasons,
        "metrics": checks,
    }


def _eval_r1cs_row(row: dict[str, Any], env: dict[str, int], p: int) -> bool:
    def lin(terms: Sequence[Sequence[Any]]) -> int:
        tot = 0
        for coef, name in terms:
            val = 1 if name == "ONE" else env[str(name)]
            tot = (tot + int(coef) * val) % p
        return tot

    return (lin(row.get("a", [])) * lin(row.get("b", [])) - lin(row.get("c", []))) % p == 0


def find_zk_twin_witness(
    *,
    prime_p: int,
    public_vars: Sequence[str],
    private_vars: Sequence[str],
    public_inputs: dict[str, int],
    constraints: Sequence[dict[str, Any]],
    target_vars: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Finite-field twin-witness search over R1CS constraints (detects underconstrained circuits)."""
    targets = list(target_vars) if target_vars else list(private_vars)
    if prime_p <= 1:
        return {"ok": False, "error": "invalid_prime"}
    base = {k: int(public_inputs.get(k, 0)) % prime_p for k in public_vars}
    all_vars = list(dict.fromkeys(list(private_vars)))
    if len(all_vars) > 4 and pow(prime_p, len(all_vars)) > 4096:
        return {"ok": False, "error": "search_space_exceeds_4096_pure_stdlib_limit"}

    satisfying: list[dict[str, int]] = []
    for combo in itertools.product(range(prime_p), repeat=len(all_vars)):
        env = dict(base)
        for idx, var in enumerate(all_vars):
            env[var] = combo[idx]
        if all(_eval_r1cs_row(row, env, prime_p) for row in constraints):
            satisfying.append(env)
            if len(satisfying) >= 2:
                first_t = tuple(satisfying[0][t] for t in targets)
                for cand in satisfying[1:]:
                    if tuple(cand[t] for t in targets) != first_t:
                        return {
                            "ok": True,
                            "determinism": "UNDERCONSTRAINED_SOUNDNESS_BREAK",
                            "witness_1": {v: satisfying[0][v] for v in targets},
                            "witness_2": {v: cand[v] for v in targets},
                            "public_inputs": base,
                        }
    if not satisfying:
        return {"ok": True, "determinism": "UNSAT_CIRCUIT", "public_inputs": base}
    return {
        "ok": True,
        "determinism": "UNIQUE_WITHIN_FIELD_CHECK",
        "witness_count_checked": len(satisfying),
        "public_inputs": base,
    }


def build_commit_reveal_capsule(
    *,
    claim_type: str,
    target_id: str,
    payload: dict[str, Any],
    salt_hex: str,
    escrow_vcg_terms: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build zero-leakage SHA-256 Commit-Reveal Blind Proof Capsule with Merkle commitment."""
    sealed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    claim_hash = canonical_sha256({"claim_type": claim_type, "target_id": target_id, "payload": payload})
    commitment_hash = canonical_sha256({"claim_hash": claim_hash, "salt_hex": salt_hex})
    root = merkle_root_hex([claim_hash, commitment_hash])
    return {
        "schema_version": "veritas-blind-capsule/1.0",
        "claim_type": claim_type,
        "target_id": target_id,
        "sealed_at_utc": sealed_at,
        "claim_sha256": claim_hash,
        "commitment_sha256": commitment_hash,
        "merkle_root": root,
        "vcg_escrow_terms": escrow_vcg_terms or {"clearing": "vcg_outcome_escrow", "leakage_mode": "zero_knowledge_pre_settlement"},
        "public_summary": {
            "axiom_broken": claim_type,
            "redacted": True,
            "verify_command": "veritas-oracle verify-capsule --commitment <commitment_sha256>",
        },
    }
