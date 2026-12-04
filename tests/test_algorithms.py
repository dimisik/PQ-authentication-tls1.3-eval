"""Tests for NDSS 2020 & Modern FIPS 204/205/206 Algorithm Catalogs and Live Benchmarks."""

from __future__ import annotations

from pq_tls_eval.algorithms import (
    MODERN_ALGORITHMS,
    NDSS_2020_ALGORITHMS,
    benchmark_live_algorithms,
    get_algorithm,
)


def test_ndss2020_table1_catalog_completeness() -> None:
    expected_keys = {
        "rsa3072",
        "ecdsa384",
        "dilithium2",
        "falcon512",
        "mqdss48",
        "picnic_l1fs",
        "sphincs_128f",
        "rainbow_ia",
        "dilithium4",
        "falcon1024",
    }
    assert expected_keys.issubset(NDSS_2020_ALGORITHMS.keys())
    assert NDSS_2020_ALGORITHMS["rainbow_ia"].public_key_bytes == 58144
    assert NDSS_2020_ALGORITHMS["dilithium4"].signature_bytes == 3366
    assert NDSS_2020_ALGORITHMS["falcon1024"].signature_bytes == 1330
    assert get_algorithm("ml-dsa-65").public_key_bytes == 1952


def test_modern_fips_catalog_and_live_benchmarks() -> None:
    assert "ml-dsa-44" in MODERN_ALGORITHMS
    assert "slh-dsa-128f" in MODERN_ALGORITHMS
    rows = benchmark_live_algorithms(iterations=3)
    by_alg = {r["algorithm"]: r for r in rows}
    assert by_alg["ML-DSA-44"]["signature_bytes"] == 2420
    assert by_alg["ML-DSA-65"]["signature_bytes"] == 3309
    assert by_alg["ML-DSA-87"]["signature_bytes"] == 4627
    assert by_alg["RSA-3072"]["signature_bytes"] == 384
