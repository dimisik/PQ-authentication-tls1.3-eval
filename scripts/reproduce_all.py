#!/usr/bin/env python3
"""
One-command reproduction script for Sikeridis, Kampanakis, and Devetsikiotis (NDSS 2020):
"Post-Quantum Authentication in TLS 1.3: A Performance Study" (ePrint 2020/071)

Usage:
    python scripts/reproduce_all.py [--output-dir results] [--seed 42]
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from pq_tls_eval.cli import main

if __name__ == "__main__":
    main(["reproduce", *sys.argv[1:]])
