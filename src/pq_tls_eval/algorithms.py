"""
Post-Quantum & Classical Signature Algorithm Catalogs (Tables I, II, III of NDSS 2020)
plus Modern NIST Standardized Algorithms (FIPS 204 ML-DSA, FIPS 205 SLH-DSA, FIPS 206 FN-DSA)
and Live Rust-Backed Benchmarks via ``cryptography`` (>= 48.0).

Also documents the 2026 ecosystem availability and standardization status of every
NIST Round 2 scheme evaluated in Sikeridis, Kampanakis, and Devetsikiotis (NDSS 2020).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SignatureAlgorithmSpec:
    """Complete cryptographic, timing, and standardization profile of a signature scheme."""

    key: str
    display_name: str
    family: str
    nist_level: str
    public_key_bytes: int
    private_key_bytes: int
    signature_bytes: int
    claimed_classical_bits: int
    claimed_pq_bits: int
    # Paper Table II timings (ms) — unoptimized liboqs Round 2 / OpenSSL 1.1.1c
    local_sign_ms: float
    local_verify_ms: float
    cloud_sign_ms: float
    cloud_verify_ms: float
    # Paper Table III observed DER chain sizes (KB, excluding root)
    paper_one_ica_kb: float | None = None
    paper_two_icas_kb: float | None = None
    paper_cert_verify_kb: float | None = None
    # Modern status & where to find implementations today
    status_2026: str = ""
    modern_successor: str = ""
    availability: str = ""


# ---------------------------------------------------------------------------
# Exact NDSS 2020 Paper Catalog (Tables I, II, III — NIST Round 2 + Baselines)
# ---------------------------------------------------------------------------
NDSS_2020_ALGORITHMS: dict[str, SignatureAlgorithmSpec] = {
    "rsa3072": SignatureAlgorithmSpec(
        key="rsa3072",
        display_name="RSA 3072",
        family="Integer Factorization",
        nist_level="Classical (128b)",
        public_key_bytes=387,
        private_key_bytes=384,
        signature_bytes=384,
        claimed_classical_bits=128,
        claimed_pq_bits=0,
        local_sign_ms=3.19,
        local_verify_ms=0.06,
        cloud_sign_ms=2.39,
        cloud_verify_ms=0.04,
        paper_one_ica_kb=1.63,
        paper_two_icas_kb=2.44,
        paper_cert_verify_kb=0.38,
        status_2026="Classical baseline (quantum-vulnerable)",
        modern_successor="ML-DSA-44 / ML-DSA-65",
        availability="Native OpenSSL 3.x, Python cryptography, Go crypto/rsa",
    ),
    "ecdsa384": SignatureAlgorithmSpec(
        key="ecdsa384",
        display_name="ECDSA 384",
        family="EC Discrete Logarithm",
        nist_level="Classical (192b)",
        public_key_bytes=48,
        private_key_bytes=48,
        signature_bytes=48,
        claimed_classical_bits=192,
        claimed_pq_bits=0,
        local_sign_ms=1.32,
        local_verify_ms=1.05,
        cloud_sign_ms=1.28,
        cloud_verify_ms=0.93,
        paper_one_ica_kb=1.34,
        paper_two_icas_kb=2.15,
        paper_cert_verify_kb=0.05,
        status_2026="Classical baseline (quantum-vulnerable)",
        modern_successor="ML-DSA-65 / FN-DSA-512",
        availability="Native OpenSSL 3.x, Python cryptography, Go crypto/ecdsa",
    ),
    "dilithium2": SignatureAlgorithmSpec(
        key="dilithium2",
        display_name="Dilithium II",
        family="Module-LWE (Lattice)",
        nist_level="Level 1 (R2)",
        public_key_bytes=1184,
        private_key_bytes=2800,
        signature_bytes=2044,
        claimed_classical_bits=100,
        claimed_pq_bits=91,
        local_sign_ms=0.82,
        local_verify_ms=0.16,
        cloud_sign_ms=0.41,
        cloud_verify_ms=0.12,
        paper_one_ica_kb=6.90,
        paper_two_icas_kb=10.42,
        paper_cert_verify_kb=2.04,
        status_2026="Standardized (evolved into FIPS 204 ML-DSA-44)",
        modern_successor="ML-DSA-44 (FIPS 204)",
        availability="OpenSSL 3.5+ native, Python cryptography>=48, oqs-provider, Go circl",
    ),
    "falcon512": SignatureAlgorithmSpec(
        key="falcon512",
        display_name="Falcon 512",
        family="NTRU (Lattice)",
        nist_level="Level 1",
        public_key_bytes=897,
        private_key_bytes=1281,
        signature_bytes=690,
        claimed_classical_bits=114,
        claimed_pq_bits=103,
        local_sign_ms=5.22,
        local_verify_ms=0.05,
        cloud_sign_ms=6.50,
        cloud_verify_ms=0.07,
        paper_one_ica_kb=3.54,
        paper_two_icas_kb=5.37,
        paper_cert_verify_kb=0.69,
        status_2026="Draft Standard (FIPS 206 FN-DSA-512)",
        modern_successor="FN-DSA-512 (FIPS 206 Draft)",
        availability="liboqs / oqs-provider, pqcrypto",
    ),
    "mqdss48": SignatureAlgorithmSpec(
        key="mqdss48",
        display_name="MQDSS 48",
        family="Multivariate",
        nist_level="Level 1",
        public_key_bytes=46,
        private_key_bytes=13,
        signature_bytes=20854,
        claimed_classical_bits=160,
        claimed_pq_bits=99,
        local_sign_ms=10.30,
        local_verify_ms=7.25,
        cloud_sign_ms=10.25,
        cloud_verify_ms=7.40,
        paper_one_ica_kb=42.24,
        paper_two_icas_kb=63.42,
        paper_cert_verify_kb=20.85,
        status_2026="Eliminated (NIST Round 2; Kales-Zaverucha attack)",
        modern_successor="None (deprecated)",
        availability="Archived only in liboqs <= 0.4.0 / open-quantum-safe/openssl (OQS-OpenSSL 1.1.1)",
    ),
    "picnic_l1fs": SignatureAlgorithmSpec(
        key="picnic_l1fs",
        display_name="Picnic L1FS",
        family="Zero-Knowledge Proofs",
        nist_level="Level 1",
        public_key_bytes=33,
        private_key_bytes=49,
        signature_bytes=34036,
        claimed_classical_bits=128,
        claimed_pq_bits=64,
        local_sign_ms=4.09,
        local_verify_ms=3.25,
        cloud_sign_ms=3.17,
        cloud_verify_ms=2.39,
        paper_one_ica_kb=66.20,
        paper_two_icas_kb=99.57,
        paper_cert_verify_kb=30.03,
        status_2026="Eliminated (NIST Round 3 alternate; removed from liboqs)",
        modern_successor="None (superseded by FAEST / SDitH in R1 additional sigs)",
        availability="Archived only in liboqs <= 0.7.2 / open-quantum-safe/openssl (OQS-OpenSSL 1.1.1)",
    ),
    "sphincs_128f": SignatureAlgorithmSpec(
        key="sphincs_128f",
        display_name="SPHINCS+ SHA256-128f-simple",
        family="Hash-Based",
        nist_level="Level 1",
        public_key_bytes=32,
        private_key_bytes=64,
        signature_bytes=16976,
        claimed_classical_bits=128,
        claimed_pq_bits=64,
        local_sign_ms=93.37,
        local_verify_ms=3.92,
        cloud_sign_ms=62.70,
        cloud_verify_ms=2.50,
        paper_one_ica_kb=34.46,
        paper_two_icas_kb=51.74,
        paper_cert_verify_kb=16.98,
        status_2026="Standardized as FIPS 205 SLH-DSA-SHA2-128f",
        modern_successor="SLH-DSA-SHA2-128f (FIPS 205)",
        availability="OpenSSL 3.5+ native, liboqs / oqs-provider, pqcrypto, Go circl",
    ),
    "rainbow_ia": SignatureAlgorithmSpec(
        key="rainbow_ia",
        display_name="Rainbow Ia - Cyclic",
        family="Multivariate",
        nist_level="Level 1",
        public_key_bytes=58144,
        private_key_bytes=92960,
        signature_bytes=64,
        claimed_classical_bits=143,
        claimed_pq_bits=106,
        local_sign_ms=0.34,
        local_verify_ms=0.83,
        cloud_sign_ms=0.25,
        cloud_verify_ms=0.48,
        paper_one_ica_kb=116.86,
        paper_two_icas_kb=175.35,
        paper_cert_verify_kb=0.06,
        status_2026="BROKEN (Beullens key-recovery attack, EUROCRYPT 2022)",
        modern_successor="None (insecure; do not use)",
        availability="Removed from liboqs; archived only in liboqs <= 0.7.1 / OQS-OpenSSL 1.1.1",
    ),
    "dilithium4": SignatureAlgorithmSpec(
        key="dilithium4",
        display_name="Dilithium IV",
        family="Module-LWE (Lattice)",
        nist_level="Level 3 (R2)",
        public_key_bytes=1760,
        private_key_bytes=3856,
        signature_bytes=3366,
        claimed_classical_bits=174,
        claimed_pq_bits=158,
        local_sign_ms=1.25,
        local_verify_ms=0.30,
        cloud_sign_ms=0.46,
        cloud_verify_ms=0.23,
        paper_one_ica_kb=10.70,
        paper_two_icas_kb=16.11,
        paper_cert_verify_kb=3.37,
        status_2026="Standardized (evolved into FIPS 204 ML-DSA-65 / ML-DSA-87)",
        modern_successor="ML-DSA-65 (Level 3) / ML-DSA-87 (Level 5)",
        availability="OpenSSL 3.5+ native, Python cryptography>=48, oqs-provider, Go circl",
    ),
    "falcon1024": SignatureAlgorithmSpec(
        key="falcon1024",
        display_name="Falcon 1024",
        family="NTRU (Lattice)",
        nist_level="Level 5",
        public_key_bytes=1793,
        private_key_bytes=2305,
        signature_bytes=1330,
        claimed_classical_bits=263,
        claimed_pq_bits=230,
        local_sign_ms=11.37,
        local_verify_ms=0.11,
        cloud_sign_ms=14.20,
        cloud_verify_ms=0.14,
        paper_one_ica_kb=6.56,
        paper_two_icas_kb=9.89,
        paper_cert_verify_kb=1.33,
        status_2026="Draft Standard (FIPS 206 FN-DSA-1024)",
        modern_successor="FN-DSA-1024 (FIPS 206 Draft)",
        availability="liboqs / oqs-provider, pqcrypto",
    ),
}

# ---------------------------------------------------------------------------
# Modern NIST Standardized Schemes (FIPS 204 ML-DSA, FIPS 205 SLH-DSA, FN-DSA)
# ---------------------------------------------------------------------------
MODERN_ALGORITHMS: dict[str, SignatureAlgorithmSpec] = {
    "ecdsa-p256": SignatureAlgorithmSpec(
        key="ecdsa-p256",
        display_name="ECDSA P-256",
        family="EC Discrete Logarithm",
        nist_level="Classical (128b)",
        public_key_bytes=65,
        private_key_bytes=32,
        signature_bytes=71,
        claimed_classical_bits=128,
        claimed_pq_bits=0,
        local_sign_ms=0.10,
        local_verify_ms=0.09,
        cloud_sign_ms=0.08,
        cloud_verify_ms=0.07,
        status_2026="FIPS 186-5 (Classical)",
        modern_successor="ML-DSA-44",
        availability="Native everywhere",
    ),
    "ecdsa-p384": SignatureAlgorithmSpec(
        key="ecdsa-p384",
        display_name="ECDSA P-384",
        family="EC Discrete Logarithm",
        nist_level="Classical (192b)",
        public_key_bytes=97,
        private_key_bytes=48,
        signature_bytes=103,
        claimed_classical_bits=192,
        claimed_pq_bits=0,
        local_sign_ms=0.45,
        local_verify_ms=0.35,
        cloud_sign_ms=0.40,
        cloud_verify_ms=0.30,
        status_2026="FIPS 186-5 (Classical)",
        modern_successor="ML-DSA-65",
        availability="Native everywhere",
    ),
    "rsa-3072": SignatureAlgorithmSpec(
        key="rsa-3072",
        display_name="RSA-3072",
        family="Integer Factorization",
        nist_level="Classical (128b)",
        public_key_bytes=398,
        private_key_bytes=384,
        signature_bytes=384,
        claimed_classical_bits=128,
        claimed_pq_bits=0,
        local_sign_ms=1.60,
        local_verify_ms=0.05,
        cloud_sign_ms=1.40,
        cloud_verify_ms=0.04,
        status_2026="FIPS 186-5 (Classical)",
        modern_successor="ML-DSA-44",
        availability="Native everywhere",
    ),
    "ml-dsa-44": SignatureAlgorithmSpec(
        key="ml-dsa-44",
        display_name="ML-DSA-44 (FIPS 204)",
        family="Module-LWE (Lattice)",
        nist_level="Level 2",
        public_key_bytes=1312,
        private_key_bytes=2560,
        signature_bytes=2420,
        claimed_classical_bits=128,
        claimed_pq_bits=128,
        local_sign_ms=0.20,
        local_verify_ms=0.05,
        cloud_sign_ms=0.18,
        cloud_verify_ms=0.04,
        status_2026="NIST Final Standard (FIPS 204, Aug 2024)",
        modern_successor="ML-DSA-44",
        availability="OpenSSL 3.5+ native, Python cryptography>=48, oqs-provider, Go circl",
    ),
    "ml-dsa-65": SignatureAlgorithmSpec(
        key="ml-dsa-65",
        display_name="ML-DSA-65 (FIPS 204)",
        family="Module-LWE (Lattice)",
        nist_level="Level 3",
        public_key_bytes=1952,
        private_key_bytes=4032,
        signature_bytes=3309,
        claimed_classical_bits=192,
        claimed_pq_bits=192,
        local_sign_ms=0.34,
        local_verify_ms=0.07,
        cloud_sign_ms=0.30,
        cloud_verify_ms=0.06,
        status_2026="NIST Final Standard (FIPS 204, Aug 2024)",
        modern_successor="ML-DSA-65",
        availability="OpenSSL 3.5+ native, Python cryptography>=48, oqs-provider, Go circl",
    ),
    "ml-dsa-87": SignatureAlgorithmSpec(
        key="ml-dsa-87",
        display_name="ML-DSA-87 (FIPS 204)",
        family="Module-LWE (Lattice)",
        nist_level="Level 5",
        public_key_bytes=2592,
        private_key_bytes=4896,
        signature_bytes=4627,
        claimed_classical_bits=256,
        claimed_pq_bits=256,
        local_sign_ms=0.37,
        local_verify_ms=0.17,
        cloud_sign_ms=0.34,
        cloud_verify_ms=0.14,
        status_2026="NIST Final Standard (FIPS 204, Aug 2024)",
        modern_successor="ML-DSA-87",
        availability="OpenSSL 3.5+ native, Python cryptography>=48, oqs-provider, Go circl",
    ),
    "slh-dsa-128f": SignatureAlgorithmSpec(
        key="slh-dsa-128f",
        display_name="SLH-DSA-SHA2-128f (FIPS 205)",
        family="Hash-Based",
        nist_level="Level 1",
        public_key_bytes=32,
        private_key_bytes=64,
        signature_bytes=17088,
        claimed_classical_bits=128,
        claimed_pq_bits=64,
        local_sign_ms=35.0,
        local_verify_ms=1.80,
        cloud_sign_ms=28.0,
        cloud_verify_ms=1.40,
        status_2026="NIST Final Standard (FIPS 205, Aug 2024)",
        modern_successor="SLH-DSA-SHA2-128f",
        availability="OpenSSL 3.5+ native, liboqs / oqs-provider, pqcrypto",
    ),
    "slh-dsa-128s": SignatureAlgorithmSpec(
        key="slh-dsa-128s",
        display_name="SLH-DSA-SHA2-128s (FIPS 205)",
        family="Hash-Based",
        nist_level="Level 1",
        public_key_bytes=32,
        private_key_bytes=64,
        signature_bytes=7856,
        claimed_classical_bits=128,
        claimed_pq_bits=64,
        local_sign_ms=420.0,
        local_verify_ms=0.65,
        cloud_sign_ms=360.0,
        cloud_verify_ms=0.55,
        status_2026="NIST Final Standard (FIPS 205, Aug 2024)",
        modern_successor="SLH-DSA-SHA2-128s",
        availability="OpenSSL 3.5+ native, liboqs / oqs-provider, pqcrypto",
    ),
    "fn-dsa-512": SignatureAlgorithmSpec(
        key="fn-dsa-512",
        display_name="FN-DSA-512 / Falcon-512",
        family="NTRU (Lattice)",
        nist_level="Level 1",
        public_key_bytes=897,
        private_key_bytes=1281,
        signature_bytes=666,
        claimed_classical_bits=128,
        claimed_pq_bits=128,
        local_sign_ms=0.28,  # With AVX2 / FPU optimizations (~20x faster than unoptimized R2)
        local_verify_ms=0.04,
        cloud_sign_ms=0.25,
        cloud_verify_ms=0.04,
        status_2026="NIST Draft Standard (FIPS 206)",
        modern_successor="FN-DSA-512",
        availability="liboqs / oqs-provider, pqcrypto",
    ),
    "fn-dsa-1024": SignatureAlgorithmSpec(
        key="fn-dsa-1024",
        display_name="FN-DSA-1024 / Falcon-1024",
        family="NTRU (Lattice)",
        nist_level="Level 5",
        public_key_bytes=1793,
        private_key_bytes=2305,
        signature_bytes=1280,
        claimed_classical_bits=256,
        claimed_pq_bits=256,
        local_sign_ms=0.55,
        local_verify_ms=0.08,
        cloud_sign_ms=0.50,
        cloud_verify_ms=0.07,
        status_2026="NIST Draft Standard (FIPS 206)",
        modern_successor="FN-DSA-1024",
        availability="liboqs / oqs-provider, pqcrypto",
    ),
}


def get_algorithm(key: str) -> SignatureAlgorithmSpec:
    """Look up an algorithm spec by key across both NDSS 2020 and Modern FIPS catalogs."""
    norm = key.strip().lower()
    if norm in NDSS_2020_ALGORITHMS:
        return NDSS_2020_ALGORITHMS[norm]
    if norm in MODERN_ALGORITHMS:
        return MODERN_ALGORITHMS[norm]
    raise KeyError(
        f"Unknown algorithm {key!r}. Available: {sorted(list(NDSS_2020_ALGORITHMS) + list(MODERN_ALGORITHMS))}"
    )


def benchmark_live_algorithms(iterations: int = 40) -> list[dict[str, Any]]:
    """
    Live cryptographic microbenchmark (Sign, Verify, KeyGen) using ``cryptography`` (>= 48.0)
    native Rust/OpenSSL implementations of FIPS 204 ML-DSA-44/65/87 vs RSA-3072 & ECDSA-384.
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa

    transcript = b"TLS 1.3 Server CertificateVerify Transcript (SHA-384)"
    runners: list[tuple[str, str, Any]] = [
        ("RSA-3072", "Classical", lambda: rsa.generate_private_key(65537, 3072)),
        ("ECDSA-P384", "Classical", lambda: ec.generate_private_key(ec.SECP384R1())),
        ("ECDSA-P256", "Classical", lambda: ec.generate_private_key(ec.SECP256R1())),
        ("ML-DSA-44", "FIPS 204 (Level 2)", mldsa.MLDSA44PrivateKey.generate),
        ("ML-DSA-65", "FIPS 204 (Level 3)", mldsa.MLDSA65PrivateKey.generate),
        ("ML-DSA-87", "FIPS 204 (Level 5)", mldsa.MLDSA87PrivateKey.generate),
    ]

    results: list[dict[str, Any]] = []
    for name, std, gen_fn in runners:
        t0 = time.perf_counter()
        sk = gen_fn()
        keygen_ms = (time.perf_counter() - t0) * 1000.0
        pk = sk.public_key()

        if name.startswith("ML-DSA"):
            pk_bytes = pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            t0 = time.perf_counter()
            sig = b""
            for _ in range(iterations):
                sig = sk.sign(transcript)
            sign_ms = ((time.perf_counter() - t0) / iterations) * 1000.0

            t0 = time.perf_counter()
            for _ in range(iterations):
                pk.verify(sig, transcript)
            verify_ms = ((time.perf_counter() - t0) / iterations) * 1000.0
        elif name.startswith("ECDSA"):
            pk_bytes = pk.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            hash_alg = hashes.SHA384() if "384" in name else hashes.SHA256()
            t0 = time.perf_counter()
            sig = b""
            for _ in range(iterations):
                sig = sk.sign(transcript, ec.ECDSA(hash_alg))
            sign_ms = ((time.perf_counter() - t0) / iterations) * 1000.0

            t0 = time.perf_counter()
            for _ in range(iterations):
                pk.verify(sig, transcript, ec.ECDSA(hash_alg))
            verify_ms = ((time.perf_counter() - t0) / iterations) * 1000.0
        else:  # RSA-3072
            pk_bytes = pk.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
            t0 = time.perf_counter()
            sig = b""
            for _ in range(iterations):
                sig = sk.sign(transcript, pss, hashes.SHA256())
            sign_ms = ((time.perf_counter() - t0) / iterations) * 1000.0

            t0 = time.perf_counter()
            for _ in range(iterations):
                pk.verify(sig, transcript, pss, hashes.SHA256())
            verify_ms = ((time.perf_counter() - t0) / iterations) * 1000.0

        results.append(
            {
                "algorithm": name,
                "standard": std,
                "public_key_bytes": len(pk_bytes),
                "signature_bytes": len(sig),
                "keygen_ms": round(keygen_ms, 3),
                "sign_ms": round(sign_ms, 3),
                "verify_ms": round(verify_ms, 3),
            }
        )
    return results
