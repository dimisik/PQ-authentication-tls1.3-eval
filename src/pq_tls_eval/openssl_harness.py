"""
Cross-Platform Python OpenSSL TLS 1.3 Benchmark Harness.

Replaces the legacy bash scripts (``server_pq_oneICA``, ``server_pq_twoICAs``,
``server_base_case_*``, ``loop_s_client``, ``tshark_config_run``, and
``run_openssl35_tls_bench.sh``) with clean, structured Python orchestration:
- Supports arbitrary 1-ICA, 2-ICA, or N-ICA homogeneous and mixed certificate chains.
- Uses ``cryptography`` directly for supported algorithms (ML-DSA-44/65/87, ECDSA, RSA)
  and falls back seamlessly to ``openssl req`` / ``openssl x509`` CLI for additional
  OpenSSL 3.5+ / ``oqs-provider`` algorithms (e.g., ``SLH-DSA-SHA2-128f``, ``falcon512``).
- Manages ``openssl s_server`` and optional ``tshark`` packet capture lifecycles safely
  with ``try/finally`` cleanup and measures per-handshake wall-clock percentiles.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from pq_tls_eval.cert_chains import (
    ChainSpec,
    SUPPORTED_LIVE_X509_ALGORITHMS,
    generate_real_x509_chain,
)
from pq_tls_eval.pcap_analyzer import HandshakeTraceRecord, analyze_pcap


@dataclass(frozen=True)
class LiveTLSBenchResult:
    """Summary metrics from a live OpenSSL ``s_server`` / ``s_client`` TLS 1.3 run."""

    chain_description: str
    iterations: int
    succeeded: int
    mean_ms: float
    p50_ms: float
    p95_ms: float
    chain_pem_path: str
    pcap_records: tuple[HandshakeTraceRecord, ...] = ()


def _wait_for_port(host: str, port: int, timeout_s: float = 5.0) -> None:
    """Wait until ``host:port`` accepts TCP connections."""
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex((host, port)) == 0:
                return
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for openssl s_server on {host}:{port}")


def _generate_chain_via_openssl_cli(
    openssl_bin: str,
    root_alg: str,
    ica_algs: tuple[str, ...],
    leaf_alg: str,
    out_dir: Path,
) -> tuple[Path, Path, Path]:
    """Generate a 0/1/N-ICA chain via ``openssl`` CLI using portable temp extension files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    root_key = out_dir / "RootCA.key"
    root_crt = out_dir / "RootCA.crt"

    subprocess.run(
        [
            openssl_bin, "req", "-x509", "-new", "-newkey", root_alg, "-nodes",
            "-keyout", str(root_key), "-out", str(root_crt),
            "-subj", f"/CN=PQ-Eval Root CA ({root_alg})", "-days", "365",
        ],
        check=True,
        capture_output=True,
    )

    issuer_crt, issuer_key = root_crt, root_key
    ica_crts: list[Path] = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for idx, ica_alg in enumerate(ica_algs, start=1):
            ica_key = out_dir / f"ICA{idx}.key"
            ica_csr = tmp_path / f"ICA{idx}.csr"
            ica_crt = out_dir / f"ICA{idx}.crt"
            ext_file = tmp_path / f"ica{idx}_ext.cnf"
            rem = len(ica_algs) - idx
            ext_file.write_text(
                f"basicConstraints=critical,CA:TRUE,pathlen:{rem}\nkeyUsage=critical,keyCertSign,cRLSign\n",
                encoding="utf-8",
            )
            subprocess.run(
                [
                    openssl_bin, "req", "-new", "-newkey", ica_alg, "-nodes",
                    "-keyout", str(ica_key), "-out", str(ica_csr),
                    "-subj", f"/CN=PQ-Eval ICA{idx} ({ica_alg})",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    openssl_bin, "x509", "-req", "-in", str(ica_csr),
                    "-CA", str(issuer_crt), "-CAkey", str(issuer_key), "-CAcreateserial",
                    "-out", str(ica_crt), "-days", "365", "-extfile", str(ext_file),
                ],
                check=True,
                capture_output=True,
            )
            ica_crts.append(ica_crt)
            issuer_crt, issuer_key = ica_crt, ica_key

        srv_key = out_dir / "Server.key"
        srv_csr = tmp_path / "Server.csr"
        srv_crt = out_dir / "Server.crt"
        leaf_ext = tmp_path / "leaf_ext.cnf"
        leaf_ext.write_text(
            "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                openssl_bin, "req", "-new", "-newkey", leaf_alg, "-nodes",
                "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=localhost",
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                openssl_bin, "x509", "-req", "-in", str(srv_csr),
                "-CA", str(issuer_crt), "-CAkey", str(issuer_key), "-CAcreateserial",
                "-out", str(srv_crt), "-days", "365", "-extfile", str(leaf_ext),
            ],
            check=True,
            capture_output=True,
        )

    chain_pem = out_dir / "chain.pem"
    ordered = [srv_crt, *reversed(ica_crts)]
    chain_pem.write_bytes(b"".join(p.read_bytes() for p in ordered))
    return root_crt, chain_pem, srv_key


def run_openssl_tls13_benchmark(
    root_alg: str = "ml-dsa-87",
    ica_algs: tuple[str, ...] = ("ml-dsa-65",),
    leaf_alg: str = "ml-dsa-44",
    iterations: int = 50,
    port: int = 12121,
    groups: str = "",
    output_dir: Path | None = None,
    openssl_bin: str = "openssl",
    capture_tshark: bool = False,
    tshark_interface: str = "lo",
) -> LiveTLSBenchResult:
    """
    Generate a homogeneous or mixed X.509 chain, launch ``openssl s_server``,
    execute ``iterations`` TLS 1.3 handshakes with ``openssl s_client``, and
    optionally capture/parse wire timings via ``tshark``.
    """
    resolved_openssl = shutil.which(openssl_bin) or openssl_bin
    desc = " -> ".join([root_alg, *ica_algs, leaf_alg])
    work_dir = output_dir or Path(tempfile.mkdtemp(prefix="pq_tls_bench_"))
    work_dir.mkdir(parents=True, exist_ok=True)

    all_algs = (root_alg.lower(), *(a.lower() for a in ica_algs), leaf_alg.lower())
    if all(a in SUPPORTED_LIVE_X509_ALGORITHMS for a in all_algs):
        spec = ChainSpec(name=desc, root_alg=root_alg.lower(), ica_algs=tuple(a.lower() for a in ica_algs), leaf_alg=leaf_alg.lower())
        generate_real_x509_chain(spec, output_dir=work_dir, server_cn="localhost", timing_iterations=1)
        root_crt = work_dir / "RootCA.crt"
        chain_pem = work_dir / "chain.pem"
        srv_key = work_dir / "Server.key"
    else:
        root_crt, chain_pem, srv_key = _generate_chain_via_openssl_cli(
            resolved_openssl, root_alg, ica_algs, leaf_alg, work_dir
        )

    server_cmd = [
        resolved_openssl, "s_server",
        "-cert", str(chain_pem),
        "-key", str(srv_key),
        "-tls1_3",
        "-accept", f"127.0.0.1:{port}",
        "-www",
    ]
    if groups:
        server_cmd.extend(["-groups", groups])

    pcap_path = work_dir / "capture.pcap"
    tshark_proc: subprocess.Popen[bytes] | None = None
    server_proc: subprocess.Popen[bytes] | None = None

    try:
        if capture_tshark:
            tshark_proc = subprocess.Popen(
                ["tshark", "-i", tshark_interface, "-f", f"tcp port {port}", "-w", str(pcap_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.5)

        server_proc = subprocess.Popen(
            server_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        _wait_for_port("127.0.0.1", port, timeout_s=5.0)

        client_cmd = [
            resolved_openssl, "s_client",
            "-CAfile", str(root_crt),
            "-connect", f"127.0.0.1:{port}",
            "-tls1_3",
        ]
        if groups:
            client_cmd.extend(["-groups", groups])

        durations_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            res = subprocess.run(
                client_cmd,
                input=b"Q\n",
                capture_output=True,
                timeout=10.0,
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if res.returncode == 0:
                durations_ms.append(elapsed_ms)
    finally:
        if server_proc is not None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                server_proc.kill()
        if tshark_proc is not None:
            time.sleep(0.3)
            tshark_proc.terminate()
            try:
                tshark_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                tshark_proc.kill()

    pcap_records: tuple[HandshakeTraceRecord, ...] = ()
    if capture_tshark and pcap_path.exists():
        pcap_records = tuple(analyze_pcap(pcap_path, port=port))

    arr = np.array(durations_ms, dtype=np.float64) if durations_ms else np.zeros(1)
    return LiveTLSBenchResult(
        chain_description=desc,
        iterations=iterations,
        succeeded=len(durations_ms),
        mean_ms=round(float(np.mean(arr)), 2) if durations_ms else 0.0,
        p50_ms=round(float(np.percentile(arr, 50)), 2) if durations_ms else 0.0,
        p95_ms=round(float(np.percentile(arr, 95)), 2) if durations_ms else 0.0,
        chain_pem_path=str(chain_pem),
        pcap_records=pcap_records,
    )
