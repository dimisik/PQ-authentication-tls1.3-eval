#!/usr/bin/env python3
"""
Cross-platform Python replacement for the legacy bash OpenSSL TLS 1.3 benchmark scripts
(``server_pq_oneICA``, ``server_pq_twoICAs``, ``loop_s_client``, ``tshark_config_run``).

Examples:
    # Mixed 1-ICA FIPS 204 chain (ML-DSA-87 Root -> ML-DSA-65 ICA -> ML-DSA-44 Leaf):
    python scripts/run_openssl_tls_bench.py --root ml-dsa-87 --icas ml-dsa-65 --leaf ml-dsa-44 --iterations 100

    # 2-ICA mixed chain with optional tshark capture:
    python scripts/run_openssl_tls_bench.py --root ml-dsa-87 --icas ml-dsa-65,ml-dsa-44 --leaf ecdsa-p256 --tshark
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from pq_tls_eval.cli import main

if __name__ == "__main__":
    main(["run-bench", *sys.argv[1:]])
