"""
pq_tls_eval: Reproducible Framework for Post-Quantum Authentication in TLS 1.3.

Reference:
    Dimitrios Sikeridis, Panos Kampanakis, and Michael Devetsikiotis.
    "Post-Quantum Authentication in TLS 1.3: A Performance Study."
    Network and Distributed Systems Security (NDSS) Symposium 2020,
    San Diego, CA, USA, February 23-26, 2020.
    DOI: 10.14722/ndss.2020.24203 | IACR ePrint 2020/071
"""

__version__ = "2.0.0"

from pq_tls_eval.algorithms import (
    MODERN_ALGORITHMS,
    NDSS_2020_ALGORITHMS,
    SignatureAlgorithmSpec,
    benchmark_live_algorithms,
)
from pq_tls_eval.cert_chains import (
    ChainSpec,
    GeneratedChainArtifact,
    compute_analytical_chain_metrics,
    generate_real_x509_chain,
)

__all__ = [
    "__version__",
    "SignatureAlgorithmSpec",
    "NDSS_2020_ALGORITHMS",
    "MODERN_ALGORITHMS",
    "benchmark_live_algorithms",
    "ChainSpec",
    "GeneratedChainArtifact",
    "compute_analytical_chain_metrics",
    "generate_real_x509_chain",
]
