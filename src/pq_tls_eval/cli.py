"""
Unified Command-Line Interface for ``pq-tls-eval`` (NDSS 2020 — Real-Measurement Tooling).

Commands:
- ``catalog``: NDSS 2020 Tables I–III parameters and 2026 FIPS standardization status
- ``benchmark-live``: Live Rust/OpenSSL FIPS 204 (ML-DSA) vs Classical crypto benchmarks
- ``generate-chain``: Generate & cryptographically verify a real X.509v3 homogeneous or mixed cert chain
- ``benchmark-chains``: Generate, verify, and measure all real homogeneous & mixed X.509v3 chain presets
- ``parse-pcap``: Parse real ``tshark`` TLS 1.3 captures with Mean / 50th / 95th percentile reporting & CSV export
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

import numpy as np

from pq_tls_eval.algorithms import (
    MODERN_ALGORITHMS,
    NDSS_2020_ALGORITHMS,
    benchmark_live_algorithms,
)
from pq_tls_eval.cert_chains import (
    ChainSpec,
    SUPPORTED_LIVE_X509_ALGORITHMS,
    compute_analytical_chain_metrics,
    default_mixed_chain_presets,
    generate_real_x509_chain,
)
from pq_tls_eval.openssl_harness import run_openssl_tls13_benchmark
from pq_tls_eval.pcap_analyzer import analyze_pcap, write_trace_csv

REPO_ROOT = Path(__file__).resolve().parents[2]


def cmd_catalog(_args: argparse.Namespace) -> None:
    print("\n=== NDSS 2020 Signature Algorithms (Tables I–III) & 2026 Availability ===\n")
    print("| Algorithm | Family | PK (B) | Sig (B) | 1-ICA (KB) | 2-ICA (KB) | 2026 Status |")
    print("| :--- | :--- | :---: | :---: | :---: | :---: | :--- |")
    for a in NDSS_2020_ALGORITHMS.values():
        print(
            f"| {a.display_name} | {a.family} | {a.public_key_bytes:,} | {a.signature_bytes:,} | "
            f"{a.paper_one_ica_kb:.2f} | {a.paper_two_icas_kb:.2f} | {a.status_2026} |"
        )

    print("\n=== Modern NIST Standardized Schemes (FIPS 204 / 205 / 206) ===\n")
    print("| Algorithm | NIST Level | PK (B) | Sig (B) | Status |")
    print("| :--- | :--- | :---: | :---: | :--- |")
    for a in MODERN_ALGORITHMS.values():
        if a.claimed_pq_bits > 0:
            print(
                f"| {a.display_name} | {a.nist_level} | {a.public_key_bytes:,} | "
                f"{a.signature_bytes:,} | {a.status_2026} |"
            )


def cmd_generate_chain(args: argparse.Namespace) -> None:
    ica_tuple = tuple(a.strip().lower() for a in args.icas.split(",") if a.strip())
    spec = ChainSpec(
        name=args.name or f"{args.root} -> {' -> '.join(ica_tuple)} -> {args.leaf}",
        root_alg=args.root.strip().lower(),
        ica_algs=ica_tuple,
        leaf_alg=args.leaf.strip().lower(),
    )

    if (
        spec.root_alg in SUPPORTED_LIVE_X509_ALGORITHMS
        and spec.leaf_alg in SUPPORTED_LIVE_X509_ALGORITHMS
        and all(a in SUPPORTED_LIVE_X509_ALGORITHMS for a in spec.ica_algs)
    ):
        out_dir = Path(args.output_dir) if args.output_dir else None
        art = generate_real_x509_chain(spec, output_dir=out_dir, server_cn=args.cn)
        print(f"\nGenerated & cryptographically verified REAL X.509v3 chain: {art.name}")
        print(f"  Mixed chain:              {art.is_mixed}")
        print(f"  Transmitted DER size:     {art.transmitted_chain_der_bytes:,} bytes ({art.transmitted_chain_der_bytes / 1000:.2f} KB)")
        print(f"  Transmitted PEM size:     {art.transmitted_chain_pem_bytes:,} bytes")
        print(f"  CertificateVerify sig:    {art.cert_verify_sig_bytes:,} bytes")
        print(f"  Total auth flight:        {art.total_auth_flight_bytes:,} bytes ({art.total_auth_flight_bytes / 1000:.2f} KB)")
        print(f"  Live server sign time:    {art.server_cert_verify_sign_ms:.3f} ms")
        print(f"  Live full chain verify:   {art.client_full_chain_verify_ms:.3f} ms")
        if art.output_dir:
            print(f"  Saved PEM/Key artifacts:  {art.output_dir}")
    else:
        m = compute_analytical_chain_metrics(spec)
        print(f"\nDeterministic DER Byte Sizing (includes archived/legacy Round 2 alg): {m.name}")
        print(f"  Cert chain DER (no root): {m.cert_chain_der_kb:.2f} KB")
        print(f"  CertificateVerify size:   {m.cert_verify_kb:.2f} KB")
        print(f"  Total auth flight:        {m.total_auth_flight_kb:.2f} KB (exceeds 14.5 KB initcwnd: {m.exceeds_initcwnd})")


def cmd_benchmark_live(args: argparse.Namespace) -> None:
    print(f"\n=== Live Cryptographic Benchmarks (cryptography native FIPS 204 ML-DSA, {args.iterations} iters) ===\n")
    rows = benchmark_live_algorithms(iterations=args.iterations)
    print("| Algorithm | Standard | PK (B) | Sig (B) | KeyGen (ms) | Sign (ms) | Verify (ms) |")
    print("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
    for r in rows:
        print(
            f"| {r['algorithm']} | {r['standard']} | {r['public_key_bytes']} | "
            f"{r['signature_bytes']} | {r['keygen_ms']:.3f} | {r['sign_ms']:.3f} | {r['verify_ms']:.3f} |"
        )


def cmd_benchmark_chains(args: argparse.Namespace) -> None:
    out_dir = Path(args.output_dir) if args.output_dir else None
    print("\n=== Live Real X.509v3 Homogeneous & Mixed Certificate Chain Benchmarks ===\n")
    print("| Chain | Mixed | Chain DER (KB) | CertVerify (KB) | Total Flight (KB) | Sign (ms) | Verify (ms) |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
    artifacts = []
    for spec in default_mixed_chain_presets():
        sub_dir = None
        if out_dir is not None:
            slug = spec.name.lower().replace(" ", "_").replace(":", "").replace("->", "_to_").replace("(", "").replace(")", "")
            sub_dir = out_dir / "certs" / slug
        art = generate_real_x509_chain(spec, output_dir=sub_dir, timing_iterations=args.iterations)
        artifacts.append(asdict(art))
        print(
            f"| {art.name} | {'Yes' if art.is_mixed else 'No'} | "
            f"{art.transmitted_chain_der_bytes / 1000:.2f} | {art.cert_verify_sig_bytes / 1000:.2f} | "
            f"{art.total_auth_flight_bytes / 1000:.2f} | {art.server_cert_verify_sign_ms:.3f} | "
            f"{art.client_full_chain_verify_ms:.3f} |"
        )
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        report = out_dir / "live_x509_benchmarks.json"
        report.write_text(json.dumps(artifacts, indent=2), encoding="utf-8")
        print(f"\nSaved PEM/Key chains and JSON report to {out_dir}")


def cmd_parse_pcap(args: argparse.Namespace) -> None:
    records = analyze_pcap(Path(args.pcap), port=args.port)
    if records:
        durs = np.array([r.handshake_duration_s * 1000.0 for r in records])
        rtts = np.array([r.tcp_rtt_s * 1000.0 for r in records])
        print(
            f"[TLS 1.3] Parsed {len(records)} handshakes from {args.pcap} | "
            f"Mean={np.mean(durs):.2f} ms, 50th={np.percentile(durs, 50):.2f} ms, "
            f"95th={np.percentile(durs, 95):.2f} ms, Mean RTT={np.mean(rtts):.2f} ms"
        )
    else:
        print(f"No complete TLS 1.3 handshakes found in {args.pcap}")
    if args.output_csv:
        write_trace_csv(records, Path(args.output_csv))
        print(f"Wrote CSV to {args.output_csv}")


def cmd_run_bench(args: argparse.Namespace) -> None:
    icas = tuple(a.strip().lower() for a in args.icas.split(",") if a.strip())
    res = run_openssl_tls13_benchmark(
        root_alg=args.root.strip().lower(),
        ica_algs=icas,
        leaf_alg=args.leaf.strip().lower(),
        iterations=args.iterations,
        port=args.port,
        groups=args.groups,
        output_dir=Path(args.output_dir) if args.output_dir else None,
        openssl_bin=args.openssl_bin,
        capture_tshark=args.tshark,
        tshark_interface=args.interface,
    )
    print(f"\n[OpenSSL TLS 1.3] {res.chain_description}")
    print(f"  Succeeded: {res.succeeded}/{res.iterations}")
    print(f"  Mean={res.mean_ms:.2f} ms, 50th={res.p50_ms:.2f} ms, 95th={res.p95_ms:.2f} ms")
    print(f"  Chain PEM: {res.chain_pem_path}")
    if res.pcap_records:
        durs = np.array([r.handshake_duration_s * 1000.0 for r in res.pcap_records])
        print(
            f"  tshark: {len(durs)} handshakes, Mean={np.mean(durs):.2f} ms, "
            f"95th={np.percentile(durs, 95):.2f} ms"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pq-tls-eval",
        description="Real-Measurement PQ TLS 1.3 Evaluation & Mixed X.509 Chain Tooling (NDSS 2020).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("catalog", help="Show NDSS 2020 Tables I–III algorithms and 2026 availability.").set_defaults(func=cmd_catalog)

    p_gen = sub.add_parser("generate-chain", help="Generate & verify a real homogeneous or mixed X.509v3 cert chain.")
    p_gen.add_argument("--root", required=True, help="Root CA algorithm (e.g., ml-dsa-87, falcon1024)")
    p_gen.add_argument("--icas", default="", help="Comma-separated ICA algorithms (e.g., ml-dsa-65 or ml-dsa-65,ml-dsa-44); empty for none")
    p_gen.add_argument("--leaf", required=True, help="Server leaf algorithm (e.g., ml-dsa-44, ecdsa-p256, dilithium4)")
    p_gen.add_argument("--name", default="")
    p_gen.add_argument("--cn", default="pq-tls-eval.example")
    p_gen.add_argument("--output-dir", default="")
    p_gen.set_defaults(func=cmd_generate_chain)

    p_bench = sub.add_parser("benchmark-live", help="Run live FIPS 204 ML-DSA vs Classical crypto benchmarks.")
    p_bench.add_argument("--iterations", type=int, default=40)
    p_bench.set_defaults(func=cmd_benchmark_live)

    p_chains = sub.add_parser("benchmark-chains", help="Generate, verify, and benchmark all real X.509v3 mixed/homogeneous presets.")
    p_chains.add_argument("--iterations", type=int, default=15)
    p_chains.add_argument("--output-dir", default="")
    p_chains.set_defaults(func=cmd_benchmark_chains)

    p_run = sub.add_parser("run-bench", help="Run live openssl s_server/s_client TLS 1.3 handshakes (optionally with tshark).")
    p_run.add_argument("--root", default="ml-dsa-87")
    p_run.add_argument("--icas", default="ml-dsa-65", help="Comma-separated; empty for none")
    p_run.add_argument("--leaf", default="ml-dsa-44")
    p_run.add_argument("--iterations", type=int, default=50)
    p_run.add_argument("--port", type=int, default=12121)
    p_run.add_argument("--groups", default="")
    p_run.add_argument("--openssl-bin", default="openssl")
    p_run.add_argument("--output-dir", default="")
    p_run.add_argument("--tshark", action="store_true")
    p_run.add_argument("--interface", default="lo")
    p_run.set_defaults(func=cmd_run_bench)

    p_pcap = sub.add_parser("parse-pcap", help="Parse a real tshark TLS 1.3 pcap file.")
    p_pcap.add_argument("--pcap", required=True)
    p_pcap.add_argument("--port", type=int, default=12121)
    p_pcap.add_argument("--output-csv", default="")
    p_pcap.set_defaults(func=cmd_parse_pcap)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
