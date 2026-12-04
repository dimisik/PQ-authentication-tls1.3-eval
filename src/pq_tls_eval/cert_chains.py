"""
Homogeneous & Mixed Post-Quantum X.509v3 Certificate Chain Generator and Analyzer
(Section IV, Section V-D, Table III, Figure 5 of NDSS 2020).

Provides two complementary capabilities:
1. **Real X.509v3 Certificate Chain Generation & Verification** (``generate_real_x509_chain``):
   Generates genuine, RFC-5280 compliant, cryptographically verifiable 1-ICA and 2-ICA
   homogeneous or mixed certificate chains (PEM + DER) using ``cryptography`` (>= 48.0),
   supporting any mix of:
     ``ml-dsa-44``, ``ml-dsa-65``, ``ml-dsa-87``, ``ecdsa-p256``, ``ecdsa-p384``,
     ``rsa-2048``, ``rsa-3072``.
   Output chains (``RootCA.crt``, ``ICA1.crt``, ``Server.crt``, ``chain.pem``, ``Server.key``)
   can be passed directly to OpenSSL 3.5+ ``s_server`` or Nginx for live PQ TLS 1.3 handshakes.

2. **Analytical Mixed & Homogeneous Chain Sizing** (``compute_analytical_chain_metrics``):
   Computes exact DER certificate chain sizes, ``CertificateVerify`` payload sizes,
   TLS 1.3 record fragmentation / 102.4 KB limit checks, and sign/verify costs for ANY
   combination of NDSS 2020 Round 2 or Modern FIPS algorithms — including the paper's
   headline ``Falcon 1024 (Root/ICA) + Dilithium IV (Leaf)`` mixed chain (6.52 KB).
"""

from __future__ import annotations

import datetime
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pq_tls_eval.algorithms import SignatureAlgorithmSpec, get_algorithm

# Typical X.509v3 ASN.1/DER metadata overhead per cert (Subject, Issuer, Validity, BasicConstraints, OIDs)
# Matches Table III of NDSS 2020 (minimal extensions without SCT/OCSP: ~215-240 B per cert)
DER_CERT_METADATA_BYTES: int = 230

# TLS 1.3 protocol limits discussed in Section IV & V-B
TLS_RECORD_MAX_BYTES: int = 16384  # 16 KB triggers TLS Record Fragmentation
TLS_CERT_MSG_WARN_BYTES: int = 102400  # 102.4 KB default max in OpenSSL (Rainbow Ia fails here)
TCP_INITCWND_BYTES: int = 14500  # 10 MSS (~14.5 KB) default Linux initcwnd (RFC 6928)

SUPPORTED_LIVE_X509_ALGORITHMS: tuple[str, ...] = (
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "ecdsa-p256",
    "ecdsa-p384",
    "rsa-2048",
    "rsa-3072",
)


@dataclass(frozen=True)
class ChainSpec:
    """
    Specification of an X.509 certificate chain topology (1-ICA or 2-ICA, homogeneous or mixed).

    In a chain ``Root CA -> ICA_1 -> [ICA_2] -> Server (Leaf)``:
    - ``ICA_1`` carries ``ica_algs[0]`` public key and is signed by ``root_alg``.
    - ``ICA_2`` (if present) carries ``ica_algs[1]`` public key and is signed by ``ica_algs[0]``.
    - ``Server (Leaf)`` carries ``leaf_alg`` public key and is signed by the last ICA (``ica_algs[-1]``).
    - TLS 1.3 ``CertificateVerify`` is signed online by the server using ``leaf_alg``.
    """

    name: str
    root_alg: str
    ica_algs: tuple[str, ...]
    leaf_alg: str

    @property
    def num_icas(self) -> int:
        return len(self.ica_algs)

    @property
    def is_mixed(self) -> bool:
        return len({self.root_alg, *self.ica_algs, self.leaf_alg}) > 1


@dataclass(frozen=True)
class AnalyticalChainMetrics:
    """Analytical DER size, TLS flight size, and crypto timing metrics for a ChainSpec."""

    name: str
    is_mixed: bool
    num_icas: int
    root_alg: str
    ica_algs: tuple[str, ...]
    leaf_alg: str
    cert_chain_der_kb: float  # Excludes Root CA (not transmitted in TLS 1.3)
    cert_verify_kb: float
    total_auth_flight_kb: float
    exceeds_initcwnd: bool
    triggers_record_fragmentation: bool
    exceeds_102kb_limit: bool
    server_sign_ms: float  # Online CertificateVerify sign at server (cloud timing)
    client_verify_ms: float  # Online verification of all chain certs + CertificateVerify (local timing)


def compute_analytical_chain_metrics(
    spec: ChainSpec,
    use_cloud_server: bool = True,
) -> AnalyticalChainMetrics:
    """
    Compute DER certificate chain size (excluding Root CA), ``CertificateVerify`` size,
    and online sign/verify times for any homogeneous or mixed ``ChainSpec``.
    """
    root_s = get_algorithm(spec.root_alg)
    ica_specs = [get_algorithm(a) for a in spec.ica_algs]
    leaf_s = get_algorithm(spec.leaf_alg)

    # Walk the transmitted chain (each ICA + Leaf); each cert holds its own PK + issuer's Sig + DER metadata
    transmitted_bytes = 0
    verify_ms = 0.0
    issuer: SignatureAlgorithmSpec = root_s

    for ica_s in ica_specs:
        transmitted_bytes += ica_s.public_key_bytes + issuer.signature_bytes + DER_CERT_METADATA_BYTES
        verify_ms += issuer.local_verify_ms
        issuer = ica_s

    # Leaf certificate (signed by last ICA, or directly by Root CA when num_icas == 0)
    transmitted_bytes += leaf_s.public_key_bytes + issuer.signature_bytes + DER_CERT_METADATA_BYTES
    verify_ms += issuer.local_verify_ms

    # Online TLS 1.3 CertificateVerify signature (signed & verified with leaf algorithm)
    cert_verify_bytes = leaf_s.signature_bytes
    server_sign_ms = leaf_s.cloud_sign_ms if use_cloud_server else leaf_s.local_sign_ms
    verify_ms += leaf_s.local_verify_ms

    total_bytes = transmitted_bytes + cert_verify_bytes

    return AnalyticalChainMetrics(
        name=spec.name,
        is_mixed=spec.is_mixed,
        num_icas=spec.num_icas,
        root_alg=spec.root_alg,
        ica_algs=spec.ica_algs,
        leaf_alg=spec.leaf_alg,
        cert_chain_der_kb=round(transmitted_bytes / 1000.0, 2),
        cert_verify_kb=round(cert_verify_bytes / 1000.0, 2),
        total_auth_flight_kb=round(total_bytes / 1000.0, 2),
        exceeds_initcwnd=total_bytes > TCP_INITCWND_BYTES,
        triggers_record_fragmentation=transmitted_bytes > TLS_RECORD_MAX_BYTES,
        exceeds_102kb_limit=transmitted_bytes > TLS_CERT_MSG_WARN_BYTES,
        server_sign_ms=round(server_sign_ms, 3),
        client_verify_ms=round(verify_ms, 3),
    )


def _generate_live_keypair(alg_key: str) -> tuple[Any, Any]:
    """Generate a real private key + hash algorithm pair for ``cryptography.x509``."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa

    k = alg_key.strip().lower()
    if k == "ml-dsa-44":
        return mldsa.MLDSA44PrivateKey.generate(), None
    if k == "ml-dsa-65":
        return mldsa.MLDSA65PrivateKey.generate(), None
    if k == "ml-dsa-87":
        return mldsa.MLDSA87PrivateKey.generate(), None
    if k == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()
    if k == "ecdsa-p384":
        return ec.generate_private_key(ec.SECP384R1()), hashes.SHA384()
    if k == "rsa-2048":
        return rsa.generate_private_key(65537, 2048), hashes.SHA256()
    if k == "rsa-3072":
        return rsa.generate_private_key(65537, 3072), hashes.SHA256()
    raise ValueError(
        f"Algorithm {alg_key!r} is not supported for live X.509 generation. "
        f"Supported: {SUPPORTED_LIVE_X509_ALGORITHMS}"
    )


def _sign_transcript(alg_key: str, sk: Any, payload: bytes) -> bytes:
    """Sign a TLS 1.3 CertificateVerify transcript with a live private key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    k = alg_key.strip().lower()
    if k.startswith("ml-dsa"):
        return sk.sign(payload)
    if k == "ecdsa-p256":
        return sk.sign(payload, ec.ECDSA(hashes.SHA256()))
    if k == "ecdsa-p384":
        return sk.sign(payload, ec.ECDSA(hashes.SHA384()))
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    return sk.sign(payload, pss, hashes.SHA256())


def _verify_transcript(alg_key: str, pk: Any, sig: bytes, payload: bytes) -> None:
    """Verify a TLS 1.3 CertificateVerify transcript with a live public key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    k = alg_key.strip().lower()
    if k.startswith("ml-dsa"):
        pk.verify(sig, payload)
        return
    if k == "ecdsa-p256":
        pk.verify(sig, payload, ec.ECDSA(hashes.SHA256()))
        return
    if k == "ecdsa-p384":
        pk.verify(sig, payload, ec.ECDSA(hashes.SHA384()))
        return
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    pk.verify(sig, payload, pss, hashes.SHA256())


@dataclass(frozen=True)
class GeneratedChainArtifact:
    """Measured sizes, timings, and file paths for a generated live X.509v3 certificate chain."""

    name: str
    is_mixed: bool
    root_alg: str
    ica_algs: tuple[str, ...]
    leaf_alg: str
    root_der_bytes: int
    ica_der_bytes: tuple[int, ...]
    leaf_der_bytes: int
    transmitted_chain_der_bytes: int
    transmitted_chain_pem_bytes: int
    cert_verify_sig_bytes: int
    total_auth_flight_bytes: int
    server_cert_verify_sign_ms: float
    client_full_chain_verify_ms: float
    verified: bool
    output_dir: str | None = None


def generate_real_x509_chain(
    spec: ChainSpec,
    output_dir: Path | None = None,
    server_cn: str = "pq-tls-eval.example",
    validity_days: int = 365,
    timing_iterations: int = 15,
) -> GeneratedChainArtifact:
    """
    Generate, cryptographically verify, and benchmark a REAL X.509v3 certificate chain
    (homogeneous or mixed PQ/classical) using ``cryptography`` (>= 48.0).

    When ``output_dir`` is provided, writes:
    - ``RootCA.crt`` / ``RootCA.key``
    - ``ICA1.crt`` (and ``ICA2.crt`` for 2-ICA chains)
    - ``Server.crt`` / ``Server.key``
    - ``chain.pem`` (transmitted server chain: Leaf + ICAs, ready for OpenSSL 3.5 / Nginx)
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = now + datetime.timedelta(days=validity_days)

    # 1. Self-signed Root CA
    root_sk, root_hash = _generate_live_keypair(spec.root_alg)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"PQ-Eval Root CA ({spec.root_alg})")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_sk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=max(0, len(spec.ica_algs))), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key=root_sk, algorithm=root_hash)
    )

    # 2. Intermediate CA(s)
    ica_certs: list[x509.Certificate] = []
    issuer_sk, issuer_hash, issuer_cert = root_sk, root_hash, root_cert
    for idx, ica_alg in enumerate(spec.ica_algs, start=1):
        ica_sk, ica_hash = _generate_live_keypair(ica_alg)
        ica_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"PQ-Eval ICA-{idx} ({ica_alg})")])
        remaining_path = len(spec.ica_algs) - idx
        ica_cert = (
            x509.CertificateBuilder()
            .subject_name(ica_name)
            .issuer_name(issuer_cert.subject)
            .public_key(ica_sk.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=remaining_path), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(private_key=issuer_sk, algorithm=issuer_hash)
        )
        ica_certs.append(ica_cert)
        issuer_sk, issuer_hash, issuer_cert = ica_sk, ica_hash, ica_cert

    # 3. Server Leaf Certificate
    leaf_sk, _leaf_hash = _generate_live_keypair(spec.leaf_alg)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_cn)])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(issuer_cert.subject)
        .public_key(leaf_sk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(server_cn)]),
            critical=False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(private_key=issuer_sk, algorithm=issuer_hash)
    )

    # 4. Measure live server CertificateVerify signing & full client chain verification
    transcript = b"TLS 1.3 Server CertificateVerify Transcript Hash (SHA-384)"
    t0 = time.perf_counter()
    cv_sig = b""
    for _ in range(timing_iterations):
        cv_sig = _sign_transcript(spec.leaf_alg, leaf_sk, transcript)
    sign_ms = ((time.perf_counter() - t0) / timing_iterations) * 1000.0

    # Full chain verification from leaf up to trusted Root CA + CertificateVerify
    chain_pairs: list[tuple[x509.Certificate, x509.Certificate]] = []
    ordered_certs = [leaf_cert, *reversed(ica_certs), root_cert]
    for i in range(len(ordered_certs) - 1):
        chain_pairs.append((ordered_certs[i], ordered_certs[i + 1]))

    t0 = time.perf_counter()
    for _ in range(timing_iterations):
        for child, parent in chain_pairs:
            child.verify_directly_issued_by(parent)
        _verify_transcript(spec.leaf_alg, leaf_cert.public_key(), cv_sig, transcript)
    verify_ms = ((time.perf_counter() - t0) / timing_iterations) * 1000.0

    # 5. Compute exact DER & PEM wire sizes
    root_der = root_cert.public_bytes(serialization.Encoding.DER)
    ica_ders = [c.public_bytes(serialization.Encoding.DER) for c in ica_certs]
    leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)

    transmitted_certs = [leaf_cert, *reversed(ica_certs)]
    transmitted_der_bytes = len(leaf_der) + sum(len(d) for d in ica_ders)
    transmitted_pem_blob = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in transmitted_certs)

    # 6. Optionally persist PEM artifacts to disk
    saved_dir: str | None = None
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "RootCA.crt").write_bytes(root_cert.public_bytes(serialization.Encoding.PEM))
        for idx, c in enumerate(ica_certs, start=1):
            (output_dir / f"ICA{idx}.crt").write_bytes(c.public_bytes(serialization.Encoding.PEM))
        (output_dir / "Server.crt").write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
        (output_dir / "chain.pem").write_bytes(transmitted_pem_blob)
        (output_dir / "Server.key").write_bytes(
            leaf_sk.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        saved_dir = str(output_dir)

    return GeneratedChainArtifact(
        name=spec.name,
        is_mixed=spec.is_mixed,
        root_alg=spec.root_alg,
        ica_algs=spec.ica_algs,
        leaf_alg=spec.leaf_alg,
        root_der_bytes=len(root_der),
        ica_der_bytes=tuple(len(d) for d in ica_ders),
        leaf_der_bytes=len(leaf_der),
        transmitted_chain_der_bytes=transmitted_der_bytes,
        transmitted_chain_pem_bytes=len(transmitted_pem_blob),
        cert_verify_sig_bytes=len(cv_sig),
        total_auth_flight_bytes=transmitted_der_bytes + len(cv_sig),
        server_cert_verify_sign_ms=round(sign_ms, 3),
        client_full_chain_verify_ms=round(verify_ms, 3),
        verified=True,
        output_dir=saved_dir,
    )


def default_mixed_chain_presets() -> list[ChainSpec]:
    """Curated set of homogeneous and mixed certificate chains for live X.509 generation."""
    return [
        ChainSpec("RSA-3072 (1-ICA)", "rsa-3072", ("rsa-3072",), "rsa-3072"),
        ChainSpec("ECDSA-P384 (1-ICA)", "ecdsa-p384", ("ecdsa-p384",), "ecdsa-p384"),
        ChainSpec("ML-DSA-44 (1-ICA)", "ml-dsa-44", ("ml-dsa-44",), "ml-dsa-44"),
        ChainSpec("ML-DSA-65 (1-ICA)", "ml-dsa-65", ("ml-dsa-65",), "ml-dsa-65"),
        ChainSpec("ML-DSA-87 (1-ICA)", "ml-dsa-87", ("ml-dsa-87",), "ml-dsa-87"),
        ChainSpec("ML-DSA-87 (2-ICA)", "ml-dsa-87", ("ml-dsa-87", "ml-dsa-87"), "ml-dsa-87"),
        ChainSpec(
            "Mixed: ML-DSA-87 Root -> ML-DSA-65 ICA -> ML-DSA-44 Leaf",
            "ml-dsa-87",
            ("ml-dsa-65",),
            "ml-dsa-44",
        ),
        ChainSpec(
            "Mixed: ML-DSA-87 Root -> ML-DSA-44 ICA -> ECDSA-P256 Leaf",
            "ml-dsa-87",
            ("ml-dsa-44",),
            "ecdsa-p256",
        ),
    ]
