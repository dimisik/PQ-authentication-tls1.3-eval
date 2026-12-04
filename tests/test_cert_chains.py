"""Tests for Real X.509v3 Mixed & Homogeneous Certificate Chain Generation and Analytical Sizing."""

from __future__ import annotations

from pathlib import Path

from pq_tls_eval.cert_chains import (
    ChainSpec,
    compute_analytical_chain_metrics,
    generate_real_x509_chain,
)


def test_analytical_ndss2020_mixed_falcon_dilithium_chain() -> None:
    # Paper Section V-D: Falcon 1024 (Root/ICA) + Dilithium IV (Leaf) -> ~6.52 KB (< both pure chains!)
    pure_fal = compute_analytical_chain_metrics(ChainSpec("Falcon 1024", "falcon1024", ("falcon1024",), "falcon1024"))
    pure_dil = compute_analytical_chain_metrics(ChainSpec("Dilithium IV", "dilithium4", ("dilithium4",), "dilithium4"))
    mixed = compute_analytical_chain_metrics(ChainSpec("Mixed", "falcon1024", ("falcon1024",), "dilithium4"))

    assert mixed.is_mixed is True
    assert mixed.cert_chain_der_kb < pure_fal.cert_chain_der_kb
    assert mixed.cert_chain_der_kb < pure_dil.cert_chain_der_kb
    assert mixed.server_sign_ms < pure_fal.server_sign_ms / 20.0  # ~30x faster signing


def test_rainbow_exceeds_102kb_tls_limit() -> None:
    m = compute_analytical_chain_metrics(ChainSpec("Rainbow Ia", "rainbow_ia", ("rainbow_ia",), "rainbow_ia"))
    assert m.exceeds_102kb_limit is True
    assert m.exceeds_initcwnd is True


def test_real_x509_mixed_1ica_and_2ica_generation_and_verification(tmp_path: Path) -> None:
    spec_1ica = ChainSpec(
        "Mixed 1-ICA ML-DSA-87 -> ML-DSA-65 -> ML-DSA-44",
        root_alg="ml-dsa-87",
        ica_algs=("ml-dsa-65",),
        leaf_alg="ml-dsa-44",
    )
    art1 = generate_real_x509_chain(spec_1ica, output_dir=tmp_path / "m1", timing_iterations=3)
    assert art1.verified is True
    assert art1.is_mixed is True
    assert (tmp_path / "m1" / "RootCA.crt").exists()
    assert (tmp_path / "m1" / "ICA1.crt").exists()
    assert (tmp_path / "m1" / "Server.crt").exists()
    assert (tmp_path / "m1" / "chain.pem").exists()
    assert (tmp_path / "m1" / "Server.key").exists()

    # 2-ICA mixed PQ-Root/ICA + Classical ECDSA Leaf
    spec_2ica = ChainSpec(
        "Mixed 2-ICA ML-DSA-87 -> ML-DSA-65 -> ML-DSA-44 -> ECDSA-P256",
        root_alg="ml-dsa-87",
        ica_algs=("ml-dsa-65", "ml-dsa-44"),
        leaf_alg="ecdsa-p256",
    )
    art2 = generate_real_x509_chain(spec_2ica, output_dir=tmp_path / "m2", timing_iterations=3)
    assert art2.verified is True
    assert len(art2.ica_der_bytes) == 2
    assert (tmp_path / "m2" / "ICA2.crt").exists()
    # Mixed leaf (ECDSA-P256) should have tiny CertificateVerify signature (~71 B vs 4627 B ML-DSA-87)
    assert art2.cert_verify_sig_bytes < 100
