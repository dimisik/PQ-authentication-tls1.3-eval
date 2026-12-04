#!/usr/bin/env python3
"""
Standalone Mixed & Homogeneous PQ X.509v3 Certificate Chain Generator.

Examples:
    # Real verifiable mixed FIPS 204 chain (writes PEM/Key files for OpenSSL 3.5 / Nginx):
    python scripts/generate_mixed_chain.py --root ml-dsa-87 --icas ml-dsa-65 --leaf ml-dsa-44 --output-dir results/certs/mixed_mldsa

    # Real 2-ICA mixed PQ-Root + Classical-Leaf transition chain:
    python scripts/generate_mixed_chain.py --root ml-dsa-87 --icas ml-dsa-65,ml-dsa-44 --leaf ecdsa-p256 --output-dir results/certs/mixed_2ica

    # Analytical evaluation of NDSS 2020 Falcon 1024 + Dilithium IV mixed chain:
    python scripts/generate_mixed_chain.py --root falcon1024 --icas falcon1024 --leaf dilithium4
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from pq_tls_eval.cli import main

if __name__ == "__main__":
    main(["generate-chain", *sys.argv[1:]])
