# Veritas Axiom Oracle (v2.1.0)

**Four-Pillar Formal Verification & Exact Rational Clearing Engine — Flash-Loan Polytopes, Lean 4.36.0 Clearinghouse, Circom 2.2.3 Groth16 + RFC-3161 Blind-Proof Auctions, and Defensive ZK Gröbner/Z3 Verification**

## Four-Pillar Architecture
- **P1 · Flash-Loan Polytope & UMA Reactor**: Exact rational (`Q`) two-phase Simplex + Frank-Wolfe KL-Bregman projection, live Base/Arbitrum Uniswap V3 + Aerodrome CL pool scanner, Base Aave V3 health-factor watcher, Polygon UMA OO V2 decoder, and `contracts/src/VeritasFlashPredator.sol` (Morpho Blue / Balancer V2 0-bps flash callbacks with atomic profit tail-guard).
- **P2 · Lean 4.36.0 Spear × Shield Clearinghouse**: Zero-sorry `lean/VeritasAxiomCompiler.lean` verified independently by `leanchecker` (`0` custom axioms, `0 native_decide`), paired with live SEC EDGAR XBRL GAAP balance-sheet, Sloan accrual, receivables, and covenant conservation verification.
- **P3 · Circom 2.2.3 Groth16 + RFC-3161 Commit-Reveal Blind-Proof Auction**: `circuits/BlindWitnessExistence.circom` (BN254 MultiMiMC7 + Num2Bits, 2,313 R1CS constraints), `contracts/src/Groth16Verifier.sol`, `contracts/src/VeritasBlindProofAuction.sol` (Base USDC escrow & pull-over-push outbid refunds), and 100% fail-closed `PKIStatus=0` RFC-3161 TSA receipts (`src/veritas_oracle/rfc3161_tsa_client.py`).
- **P4 · Strictly Defensive Verified-Source Block Listener & Production ZK Auditor**: Multi-chain Ethereum/Base/Arbitrum verified-source deployment listener + SymPy `GF(257)` Lex Gröbner-basis & Z3 symbolic uniqueness verification across production open-source Circom repositories (defensive constraint hardening recommendations only).

## Live 4-Pillar Web Terminal & CORS Telemetry API
- Live Web Terminal: `https://pjrpjr.github.io/veritas-axiom-oracle/`
- Machine Discovery (`llms.txt`): `https://pjrpjr.github.io/veritas-axiom-oracle/llms.txt`
- Public CORS JSON API (`https://veritas.fastmesh.dev`):
  - `/health` · `/pillars` · `/signals` · `/capsules` · `/certificates` · `/auctions` · `/zk-audit` · `/blocks`

## Quickstart (CLI & Stdio MCP)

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
