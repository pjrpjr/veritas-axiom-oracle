"""Veritas Axiom Oracle: exact rational formal arbitrage, GAAP conservation, ZK R1CS, and blind proof verification."""

from .core import (
    build_commit_reveal_capsule,
    canonical_sha256,
    check_gaap_conservation,
    evaluate_oracle_ambiguity,
    find_zk_twin_witness,
    frank_wolfe_bregman_projection,
    merkle_root_hex,
    score_cross_venue_divergence,
    synthesize_polytope_arb,
    verify_mutex_arbitrage,
)

__all__ = [
    "__version__",
    "build_commit_reveal_capsule",
    "canonical_sha256",
    "check_gaap_conservation",
    "evaluate_oracle_ambiguity",
    "find_zk_twin_witness",
    "frank_wolfe_bregman_projection",
    "merkle_root_hex",
    "score_cross_venue_divergence",
    "synthesize_polytope_arb",
    "verify_mutex_arbitrage",
]

__version__ = "1.0.0"
