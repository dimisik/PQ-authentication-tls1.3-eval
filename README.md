# Post-Quantum Authentication in TLS 1.3 (`PQ-authentication-tls1.3-eval`)

Reproducible evaluation framework, real X.509v3 mixed certificate chain generator, and OpenSSL 3.5+ live TLS 1.3 benchmark harness for the NDSS 2020 paper:

> **Post-Quantum Authentication in TLS 1.3: A Performance Study**  
> Dimitrios Sikeridis, Panos Kampanakis, and Michael Devetsikiotis  
> *NDSS Symposium 2020*, Feb 23–26, 2020, San Diego, CA · DOI: [10.14722/ndss.2020.24203](https://dx.doi.org/10.14722/ndss.2020.24203) · [ePrint 2020/071](https://eprint.iacr.org/2020/071)

---

## PQ TLS 1.3 Authentication & Mixed Certificate Chains

Post-quantum signatures enlarge X.509 chains and `CertificateVerify` payloads, triggering extra TCP slow-start round trips when exceeding `initcwnd` (`10 MSS ≈ 14.5 KB`). Mixing algorithms across chain tiers pairs a compact offline-signed CA scheme with a fast online-signing leaf scheme:

```mermaid
flowchart LR
    subgraph MixedChain["Mixed X.509v3 Certificate Chain (Section V-D)"]
        Root["Root CA<br/>(e.g., Falcon 1024 / ML-DSA-87)<br/>Offline Self-Signed"] -->|Signs| ICA["Intermediate CA<br/>(e.g., Falcon 1024 / ML-DSA-65)"]
        ICA -->|Signs| Leaf["Server Leaf Cert<br/>(e.g., Dilithium IV / ML-DSA-44)<br/>Fast Online Signing"]
    end

    subgraph Handshake["PQ TLS 1.3 1-RTT Handshake (Figure 2)"]
        C["Client"] -->|"ClientHello (+ signature_algorithms)"| S["Server"]
        S -->|"ServerHello + {PQ Certificate Chain}<br/>+ {PQ CertificateVerify} + {Finished}"| C
        C -->|"PQ Verify Chain & Transcript<br/>-> {ClientFinished}"| S
    end

    Leaf -.->|"Used in TLS ServerFlight"| S
```

### Combining Algorithms Across Certificate Chains (Section V-D)

Each tier in a TLS X.509 chain has a different performance bottleneck:
- **Root CA & Intermediate CAs** sign certificates **offline** (once per months/years), so their signing speed barely matters—only **signature + public key size** and **client verification speed** affect the handshake.
- **Server Leaf Certificates** perform **online signing** (`CertificateVerify`) on **every new TLS 1.3 handshake**, which directly governs server saturation throughput (Transactions/sec).

Mixing algorithms across tiers exploits these complementary strengths:
- **NDSS 2020 Proof-of-Concept (`Falcon 1024` Root/ICA + `Dilithium IV` Leaf)**: Reduces server signing time by **~30×** vs. pure Falcon 1024, shrinks the 1-ICA chain to **6.52 KB** (smaller than both pure Falcon 1024 at `6.56 KB` and pure Dilithium IV at `10.70 KB`, avoiding Dilithium IV's extra RTT), cuts handshake latency by **25.2%** vs. Dilithium IV and **33.3%** vs. Falcon 1024 (Table IV), and increases post-saturation server throughput by **+4–10%** over both Dilithium IV and RSA-3072 (Fig. 12).
- **Modern NIST PQC Mixed Patterns**: Pair a high-assurance offline CA (**ML-DSA-87** or hash-based **SLH-DSA**) with a compact ICA (**FN-DSA** or **ML-DSA-65**) and a fast online-signing leaf (**ML-DSA-44** or transitional **ECDSA P-256**). The sole trade-off is that TLS clients must support verifying multiple signature algorithms within the same chain.

---

## Status of NDSS 2020 Algorithms Today (2026)

The original 2020 artifact used custom forks of `open-quantum-safe/openssl` (OpenSSL 1.1.1c) and `liboqs`. Several NIST Round 2 candidates have since been standardized, while others were eliminated or broken:

| NDSS 2020 Algorithm | Family | PK / Sig (B) | 2026 Standardization Status | Where to Run Today |
| :--- | :--- | :---: | :--- | :--- |
| **Dilithium II / IV** | Module-LWE | 1184 / 2044 · 1760 / 3366 | Standardized as **FIPS 204 ML-DSA-44 / 65 / 87** | **OpenSSL 3.5+ native**, Python `cryptography >= 48`, `oqs-provider`, Go `circl` |
| **Falcon 512 / 1024** | NTRU Lattice | 897 / 690 · 1793 / 1330 | Draft Standard (**FIPS 206 FN-DSA**) | `liboqs` / `oqs-provider`, `pqcrypto` |
| **SPHINCS+ 128f** | Hash-Based | 32 / 16976 | Standardized as **FIPS 205 SLH-DSA-SHA2-128f** | **OpenSSL 3.5+ native**, `oqs-provider`, `pqcrypto` |
| **Picnic L1FS** | Zero-Knowledge | 33 / 34036 | Eliminated after Round 3 | Archived in `liboqs <= 0.7.2` / `open-quantum-safe/openssl` |
| **MQDSS 48** | Multivariate | 46 / 20854 | Eliminated after Round 2 (attacked) | Archived in `liboqs <= 0.4.0` / `open-quantum-safe/openssl` |
| **Rainbow Ia** | Multivariate | 58144 / 64 | **BROKEN** (Beullens, EUROCRYPT 2022) | Removed; archived only in `liboqs <= 0.7.1` |
| **qTESLA** | Ring-LWE | ~15 KB / 2.5 KB | Eliminated after Round 2 | Archived in `liboqs <= 0.4.0` |

---

## Repository Structure

```text
PQ-authentication-tls1.3-eval/
├── pyproject.toml                       # Package metadata, CLI & pytest configuration
├── src/pq_tls_eval/
│   ├── algorithms.py                    # NDSS 2020 Tables I–III + FIPS 204/205/206 + live benchmarks
│   ├── cert_chains.py                   # Real X.509v3 mixed/homogeneous chain generator & verifier
│   ├── tls_simulator.py                 # Global 6-region latency (Fig. 9/Tab. V) & server throughput (Figs. 11–12)
│   ├── pcap_analyzer.py                 # Modernized Python 3 tshark TLS 1.3 pcap parser
│   ├── plotting.py                      # Matplotlib figure generators
│   └── cli.py                           # Unified CLI (`pq-tls-eval`)
├── scripts/
│   ├── reproduce_all.py                 # One-command reproduction (live certs, benchmarks, sims, plots)
│   ├── generate_mixed_chain.py          # Standalone mixed X.509v3 certificate chain generator
│   └── run_openssl35_tls_bench.sh       # Live OpenSSL 3.5+ native PQ TLS 1.3 s_server/s_client harness
├── docker/Dockerfile                    # Ubuntu 24.04 + OpenSSL 3.5 LTS + Python 3.12 + tshark
├── legacy/                              # Archived original 2020 OQS-OpenSSL 1.1.1 / Nginx / Siege scripts
└── tests/                               # Automated pytest suite
```

---

## Quickstart & Reproduction

Requires **Python 3.11+** (`cryptography >= 48.0` provides native Rust/OpenSSL ML-DSA-44/65/87 X.509 signing and verification):

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1               # Linux/macOS: source .venv/bin/activate
pip install numpy scipy matplotlib cryptography pytest

# 1. Full reproduction: live FIPS 204 benchmarks, real mixed X.509 chains, simulations & figures
python scripts/reproduce_all.py --output-dir results --seed 42

# 2. Generate & verify a custom mixed X.509v3 certificate chain (PEM + DER + Key)
python scripts/generate_mixed_chain.py \
  --root ml-dsa-87 --icas ml-dsa-65 --leaf ml-dsa-44 \
  --output-dir results/certs/mixed_mldsa

# 3. Analytical sizing for legacy/NDSS 2020 mixed chains (e.g., Falcon 1024 + Dilithium IV)
python scripts/generate_mixed_chain.py \
  --root falcon1024 --icas falcon1024 --leaf dilithium4

# 4. Run verification tests
pytest -v
```

### Live OpenSSL 3.5+ TLS 1.3 Handshakes (Docker / Linux)

To run real wire-level `s_server` / `s_client` PQ TLS 1.3 handshakes (including mixed `mldsa87 -> mldsa65 -> mldsa44` or `SLH-DSA-SHA2-128f` chains) and parse captures with the Python 3 `tshark` analyzer:

```bash
docker build -t pq-tls-eval -f docker/Dockerfile .
docker run --rm -it pq-tls-eval \
  ./scripts/run_openssl35_tls_bench.sh mldsa87 mldsa65 mldsa44 100 12121
```

---

## Citation

```bibtex
@inproceedings{sikeridis2020pq_tls_auth,
  author    = {Sikeridis, Dimitrios and Kampanakis, Panos and Devetsikiotis, Michael},
  title     = {Post-Quantum Authentication in TLS 1.3: A Performance Study},
  booktitle = {Network and Distributed Systems Security (NDSS) Symposium},
  year      = {2020},
  publisher = {Internet Society},
  doi       = {10.14722/ndss.2020.24203}
}
```
