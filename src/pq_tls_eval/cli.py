"""
Unified Command-Line Interface for ``pq-tls-eval``.

Reproduces tables, figures, live FIPS 204 X.509 mixed certificate chains,
global TLS 1.3 handshake simulations, server throughput curves, and pcap parsing
for Sikeridis, Kampanakis, and Devetsikiotis (NDSS 2020).
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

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
from pq_tls_eval.pcap_analyzer import analyze_pcap, write_trace_csv
from pq_tls_eval.plotting import (
    plot_fig1_cert_chain_sizes,
    plot_fig2_global_handshake_latency,
    plot_fig3_server_throughput,
    plot_fig4_live_x509_benchmarks,
)
from pq_tls_eval.tls_simulator import (
    ndss2020_paper_chain_suite,
    simulate_global_topology,
    simulate_server_throughput,
    simulate_tls13_handshakes,
)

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
        print(f"\nAnalytical Mixed/Homogeneous Chain Estimate (includes non-local/legacy PQ alg): {m.name}")
        print(f"  Cert chain DER (no root): {m.cert_chain_der_kb:.2f} KB")
        print(f"  CertificateVerify size:   {m.cert_verify_kb:.2f} KB")
        print(f"  Total auth flight:        {m.total_auth_flight_kb:.2f} KB (exceeds initcwnd: {m.exceeds_initcwnd})")
        print(f"  Server sign / Client ver: {m.server_sign_ms:.2f} ms / {m.client_verify_ms:.2f} ms")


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


def cmd_parse_pcap(args: argparse.Namespace) -> None:
    records = analyze_pcap(Path(args.pcap), port=args.port)
    print(f"Extracted {len(records)} TLS 1.3 handshakes from {args.pcap}")
    if args.output_csv:
        write_trace_csv(records, Path(args.output_csv))
        print(f"Wrote CSV to {args.output_csv}")


def cmd_reproduce(args: argparse.Namespace) -> None:
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    certs_dir = out_dir / "certs"

    print("1/6 Running live FIPS 204 (ML-DSA) vs Classical cryptographic microbenchmarks...")
    live_crypto = benchmark_live_algorithms(iterations=30)

    print("2/6 Generating & verifying real X.509v3 homogeneous and mixed certificate chains...")
    presets = default_mixed_chain_presets()
    live_chains = []
    for spec in presets:
        safe_dir = certs_dir / spec.name.lower().replace(" ", "_").replace(":", "").replace("->", "_to_").replace("(", "").replace(")", "")
        live_chains.append(generate_real_x509_chain(spec, output_dir=safe_dir, timing_iterations=10))

    print("3/6 Reproducing Table IV (Mixed Falcon 1024 + Dilithium IV at 11 ms RTT)...")
    table4_specs = [
        ChainSpec("RSA 3072", "rsa3072", ("rsa3072",), "rsa3072"),
        ChainSpec("Dilithium IV", "dilithium4", ("dilithium4",), "dilithium4"),
        ChainSpec("Falcon 1024", "falcon1024", ("falcon1024",), "falcon1024"),
        ChainSpec("Fal. 1024 & Dil. IV (Mixed)", "falcon1024", ("falcon1024",), "dilithium4"),
    ]
    table4_sim = [asdict(simulate_tls13_handshakes(s, rtt_ms=11.0, num_handshakes=1000, seed=args.seed)) for s in table4_specs]

    print("4/6 Reproducing Section V-E (Figure 9 & Table V: Global 6-region evaluation)...")
    global_res = simulate_global_topology(ndss2020_paper_chain_suite(), handshakes_per_region=500, seed=args.seed)

    print("5/6 Reproducing Section V-F (Figures 11 & 12: Server throughput under Siege load)...")
    lvl1_tp = simulate_server_throughput(
        [
            ChainSpec("RSA 3072", "rsa3072", ("rsa3072",), "rsa3072"),
            ChainSpec("Dilithium II", "dilithium2", ("dilithium2",), "dilithium2"),
            ChainSpec("Falcon 512", "falcon512", ("falcon512",), "falcon512"),
            ChainSpec("Picnic L1FS", "picnic_l1fs", ("picnic_l1fs",), "picnic_l1fs"),
        ]
    )
    lvl35_tp = simulate_server_throughput(table4_specs)

    print("6/6 Generating publication figures and JSON report...")
    f1 = plot_fig1_cert_chain_sizes(out_dir / "fig1_cert_chain_sizes.png")
    f2 = plot_fig2_global_handshake_latency(global_res, out_dir / "fig2_global_handshake_latency.png")
    f3 = plot_fig3_server_throughput(lvl1_tp, lvl35_tp, out_dir / "fig3_server_throughput.png")
    f4 = plot_fig4_live_x509_benchmarks(live_chains, out_dir / "fig4_live_x509_benchmarks.png")

    report = {
        "live_crypto_benchmarks": live_crypto,
        "live_x509_chains": [asdict(c) for c in live_chains],
        "table4_mixed_chain_11ms_rtt": table4_sim,
        "global_topology_table5": global_res,
        "server_throughput_level1": lvl1_tp,
        "server_throughput_level35": lvl35_tp,
        "figures": [str(f1), str(f2), str(f3), str(f4)],
    }
    report_path = out_dir / "reproduction_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\nReproduction complete!")
    print(f"  - Report: {report_path}")
    print(f"  - Certs:  {certs_dir}")
    for f in (f1, f2, f3, f4):
        print(f"  - Figure: {f}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pq-tls-eval",
        description="Reproducible PQ TLS 1.3 Authentication Evaluation & Mixed X.509 Chain Generator (NDSS 2020).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_cat = sub.add_parser("catalog", help="Show NDSS 2020 algorithms, sizes, and 2026 availability.")
    p_cat.set_defaults(func=cmd_catalog)

    p_gen = sub.add_parser("generate-chain", help="Generate & verify a homogeneous or mixed X.509v3 cert chain.")
    p_gen.add_argument("--root", required=True, help="Root CA algorithm (e.g., ml-dsa-87, falcon1024)")
    p_gen.add_argument("--icas", required=True, help="Comma-separated ICA algorithms (e.g., ml-dsa-65 or ml-dsa-65,ml-dsa-44)")
    p_gen.add_argument("--leaf", required=True, help="Server leaf algorithm (e.g., ml-dsa-44, ecdsa-p256, dilithium4)")
    p_gen.add_argument("--name", default="", help="Optional display name")
    p_gen.add_argument("--cn", default="pq-tls-eval.example", help="Server Common Name / SAN")
    p_gen.add_argument("--output-dir", default="", help="Directory to save RootCA.crt, ICA*.crt, Server.crt, chain.pem, Server.key")
    p_gen.set_defaults(func=cmd_generate_chain)

    p_bench = sub.add_parser("benchmark-live", help="Run live FIPS 204 ML-DSA vs Classical crypto benchmarks.")
    p_bench.add_argument("--iterations", type=int, default=40)
    p_bench.set_defaults(func=cmd_benchmark_live)

    p_pcap = sub.add_parser("parse-pcap", help="Parse a tshark TLS 1.3 pcap file (Python 3 replacement).")
    p_pcap.add_argument("--pcap", required=True)
    p_pcap.add_argument("--port", type=int, default=12121)
    p_pcap.add_argument("--output-csv", default="")
    p_pcap.set_defaults(func=cmd_parse_pcap)

    p_rep = sub.add_parser("reproduce", help="Reproduce all tables, live X.509 chains, simulations, and figures.")
    p_rep.add_argument("--output-dir", default=str(REPO_ROOT / "results"))
    p_rep.add_argument("--seed", type=int, default=42)
    p_rep.set_defaults(func=cmd_reproduce)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
