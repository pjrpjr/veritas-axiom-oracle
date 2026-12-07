# Veritas Axiom Oracle

**Zero-Dependency Exact Rational Polytope Arbitrage, SEC GAAP Conservation Solver, ZK R1CS Twin-Witness Prover, and Commit-Reveal Blind Proof MCP Server**

## Architecture
- **Exact Rational Farkas Polytope Arb (`Q`)**: Two-phase revised Simplex over exact Python `Fraction` plus Frank-Wolfe KL-Bregman projection, eliminating floating-point rounding ghosts across multi-leg prediction market books.
- **SEC XBRL & Covenant GAAP Conservation Falsifier**: Verifies Assets = Liabilities + Temporary Equity + Stockholders Equity + Noncontrolling Interest, Sloan cash-flow accrual divergence (`>12%`), YoY AR-vs-Revenue divergence (`>25%`), and EBITDA leverage covenants.
- **Finite-Field ZK R1CS Twin-Witness Finder**: Enumerates satisfying witnesses over `Z_p` to expose underconstrained circuits with distinct private witnesses for identical public inputs.
- **Zero-Leakage Commit-Reveal Blind Proof Capsules**: Seals proprietary edge proofs into deterministic SHA-256 Merkle roots before VCG/x402 settlement.

## Quickstart (CLI & MCP)

```bash
pip install -e .
veritas-oracle score-ambiguity --question "Will Fed cut rates by Dec 2026?" --description "Resolves via official FOMC close release"
veritas-mcp
```

## Live Causal Bazaar x402 Endpoints (Base Mainnet USDC)
- `https://bazaar.fastmesh.dev/x402/cards/veritas_polytope_oracle_arb_shield_pro/mcp`
- `https://bazaar.fastmesh.dev/x402/cards/veritas_sec_gaap_smt_falsifier_pro/mcp`

## Verification

```bash
PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover -s tests -v
```
