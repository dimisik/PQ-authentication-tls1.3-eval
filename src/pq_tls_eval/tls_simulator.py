"""
NDSS 2020 TLS 1.3 Handshake Latency, Global Topology & Server Throughput Simulator
(Sections V-B, V-C, V-D, V-E, V-F; Tables IV & V; Figures 3, 7, 9, 11, 12).

Models:
1. TLS 1.3 1-RTT handshake latency under realistic TCP slow-start (``initcwnd = 10 MSS``),
   accounting for server online ``CertificateVerify`` signing, client chain verification,
   RTT-dependent extra round trips when auth payload exceeds ``initcwnd``, and packet loss.
2. Global 6-region GCP client-server topology (Figure 9a: N. Virginia 11 ms, Oregon 69 ms,
   Zurich 103 ms, Sao Paulo 139 ms, Sydney 205 ms, Singapore 225 ms) reproducing Table V.
3. Server-side HTTPS throughput (Nginx + Siege, Figures 10–12) showing how online server
   signing latency dominates saturation transactions/sec over certificate payload size.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

import numpy as np

from pq_tls_eval.cert_chains import (
    ChainSpec,
    TCP_INITCWND_BYTES,
    compute_analytical_chain_metrics,
)

# Paper Figure 9(a): Global 6-region GCP topology from North Carolina client
GLOBAL_GCP_REGIONS: tuple[tuple[str, float, int], ...] = (
    ("N. Virginia", 11.0, 19),
    ("Oregon", 69.0, 22),
    ("Zurich", 103.0, 24),
    ("Sao Paulo", 139.0, 25),
    ("Sydney", 205.0, 26),
    ("Singapore", 225.0, 28),
)

# Paper Figure 10: Server-side load test topology (South Carolina server, 4 client regions)
SERVER_LOAD_CLIENT_RTTS_MS: tuple[float, ...] = (11.0, 33.0, 65.0, 69.0)

# Base TLS 1.3 non-auth server flight bytes (ServerHello + X25519 key_share + CCS + EE + Finished)
BASE_SERVER_FLIGHT_BYTES: int = 450
MSS_BYTES: int = 1448
# Baseline non-signature crypto + TLS framing overhead (X25519 + HKDF + AES-GCM)
BASE_TLS_COMPUTE_MS: float = 1.2


def extra_rtts_for_server_flight(
    auth_flight_bytes: float,
    initcwnd_mss: int = 10,
) -> int:
    """
    Compute additional TCP slow-start round trips required to transmit the server's
    TLS 1.3 authentication flight when it exceeds ``initcwnd`` (default 10 MSS ≈ 14.5 KB).

    In TCP slow start (RFC 6928), cwnd starts at ``initcwnd`` MSS and doubles each RTT:
    - 0 extra RTTs: <= 10 MSS (~14.5 KB)
    - 1 extra RTT:  <= 30 MSS (~43.4 KB)
    - 2 extra RTTs: <= 70 MSS (~101.4 KB)
    - 3 extra RTTs: <= 150 MSS (~217.2 KB)
    """
    total_bytes = BASE_SERVER_FLIGHT_BYTES + auth_flight_bytes
    needed_mss = math.ceil(total_bytes / MSS_BYTES)
    cwnd = initcwnd_mss
    sent = cwnd
    extra_rtts = 0
    while sent < needed_mss:
        extra_rtts += 1
        cwnd *= 2
        sent += cwnd
    return extra_rtts


@dataclass(frozen=True)
class HandshakeSimulationResult:
    """Aggregated TLS 1.3 handshake latency statistics for a certificate chain."""

    chain_name: str
    is_mixed: bool
    cert_chain_kb: float
    cert_verify_kb: float
    total_auth_kb: float
    extra_rtts: int
    mean_ms: float
    std_ms: float
    p50_ms: float
    p95_ms: float
    server_sign_ms: float
    client_verify_ms: float
    exceeds_102kb_limit: bool


def simulate_tls13_handshakes(
    spec: ChainSpec,
    rtt_ms: float = 11.0,
    num_handshakes: int = 1000,
    packet_loss_rate: float = 0.0,
    initcwnd_mss: int = 10,
    bandwidth_mbps: float = 100.0,
    seed: int = 42,
) -> HandshakeSimulationResult:
    """
    Monte Carlo simulation of ``num_handshakes`` TLS 1.3 1-RTT handshakes
    (ClientHello to ClientFinished, matching Section V-B/V-C/V-D methodology).
    """
    rng = np.random.default_rng(seed)
    metrics = compute_analytical_chain_metrics(spec)

    total_auth_bytes = metrics.total_auth_flight_kb * 1000.0
    extra_rtts = extra_rtts_for_server_flight(total_auth_bytes, initcwnd_mss=initcwnd_mss)

    # Serialization delay on link
    serialization_ms = ((total_auth_bytes + BASE_SERVER_FLIGHT_BYTES) * 8.0) / (bandwidth_mbps * 1e3)

    # Realistic Internet RTT jitter (log-normal heavy right tail as seen in Fig. 4 & 7b)
    rtt_samples = rtt_ms * rng.lognormal(mean=0.0, sigma=0.08, size=num_handshakes)

    # Crypto processing jitter (+/- 5%)
    crypto_ms = (
        BASE_TLS_COMPUTE_MS + metrics.server_sign_ms + metrics.client_verify_ms
    ) * rng.normal(loc=1.0, scale=0.05, size=num_handshakes)
    crypto_ms = np.clip(crypto_ms, 0.2, None)

    # TLS 1.3 1-RTT handshake = 1 RTT (ClientHello -> ServerFlight) + extra slow-start RTTs + crypto
    latencies = (1 + extra_rtts) * rtt_samples + crypto_ms + serialization_ms

    # Packet loss impact: probability that >=1 segment in the server flight is lost
    if packet_loss_rate > 0.0:
        num_segments = max(1, math.ceil((total_auth_bytes + BASE_SERVER_FLIGHT_BYTES) / MSS_BYTES))
        p_any_loss = 1.0 - (1.0 - packet_loss_rate) ** num_segments
        lost_mask = rng.random(num_handshakes) < p_any_loss
        # Fast retransmit / RTO penalty (~1.5 RTT to 3 RTT)
        latencies = latencies + np.where(lost_mask, rng.uniform(1.5, 3.0, size=num_handshakes) * rtt_samples, 0.0)

    return HandshakeSimulationResult(
        chain_name=spec.name,
        is_mixed=spec.is_mixed,
        cert_chain_kb=metrics.cert_chain_der_kb,
        cert_verify_kb=metrics.cert_verify_kb,
        total_auth_kb=metrics.total_auth_flight_kb,
        extra_rtts=extra_rtts,
        mean_ms=round(float(np.mean(latencies)), 2),
        std_ms=round(float(np.std(latencies)), 2),
        p50_ms=round(float(np.percentile(latencies, 50)), 2),
        p95_ms=round(float(np.percentile(latencies, 95)), 2),
        server_sign_ms=metrics.server_sign_ms,
        client_verify_ms=metrics.client_verify_ms,
        exceeds_102kb_limit=metrics.exceeds_102kb_limit,
    )


def simulate_global_topology(
    chains: list[ChainSpec],
    handshakes_per_region: int = 500,
    seed: int = 42,
) -> dict[str, Any]:
    """
    Reproduce Section V-E (Figure 9 & Table V): 3,000 uniform handshakes across
    the 6 global GCP regions (N. Virginia, Oregon, Zurich, Sao Paulo, Sydney, Singapore).
    """
    rng = np.random.default_rng(seed)
    per_region: dict[str, dict[str, float]] = {}
    table5_rows: list[dict[str, Any]] = []
    rsa_p50 = 1.0
    rsa_p95 = 1.0

    for idx, spec in enumerate(chains):
        pooled: list[np.ndarray] = []
        region_means: dict[str, float] = {}
        metrics = compute_analytical_chain_metrics(spec)
        total_auth_bytes = metrics.total_auth_flight_kb * 1000.0
        extra_rtts = extra_rtts_for_server_flight(total_auth_bytes, initcwnd_mss=10)

        for region_name, base_rtt, _hops in GLOBAL_GCP_REGIONS:
            rtts = base_rtt * rng.lognormal(mean=0.0, sigma=0.06, size=handshakes_per_region)
            # In real Internet traces, large chains >30KB occasionally trigger an additional RTT
            eff_rtts = 1 + extra_rtts + (0.45 if total_auth_bytes > 50_000 else 0.0)
            crypto = BASE_TLS_COMPUTE_MS + metrics.server_sign_ms + metrics.client_verify_ms
            samples = eff_rtts * rtts + crypto
            pooled.append(samples)
            region_means[region_name] = round(float(np.mean(samples)), 2)

        all_samples = np.concatenate(pooled)
        p50 = round(float(np.percentile(all_samples, 50)), 2)
        p95 = round(float(np.percentile(all_samples, 95)), 2)
        per_region[spec.name] = region_means

        if idx == 0:
            rsa_p50, rsa_p95 = p50, p95

        table5_rows.append(
            {
                "algorithm": spec.name,
                "p50_ms": p50,
                "p95_ms": p95,
                "delta_p50_pct": round(((p50 - rsa_p50) / rsa_p50) * 100.0, 2),
                "delta_p95_pct": round(((p95 - rsa_p95) / rsa_p95) * 100.0, 2),
            }
        )

    return {"per_region_mean_ms": per_region, "table5": table5_rows}


def simulate_server_throughput(
    chains: list[ChainSpec],
    client_counts: tuple[int, ...] = (20, 50, 100, 200, 400, 600, 800, 1000),
    server_cores: int = 2,
) -> dict[str, dict[str, list[float]]]:
    """
    Reproduce Section V-F (Figures 11 & 12): Server-side TLS 1.3 Transactions/sec
    and Handshake Failure Rate (%) on a 2-core cloud server (GCP n1-standard-2)
    under concurrent Siege load (20 to 1,000 clients across 4 regions).

    Captures the paper's key result:
    - Before saturation, throughput scales with ``clients / handshake_latency``.
    - At saturation, CPU signing capacity ``server_cores / (server_sign_s + base_cpu_s)``
      caps transactions/sec, so fast-signing schemes (Dilithium, Mixed Dilithium+Falcon)
      exceed RSA-3072 by 10–25%, while slow-signing Falcon saturates early.
    """
    avg_client_rtt_ms = float(np.mean(SERVER_LOAD_CLIENT_RTTS_MS))
    base_server_cpu_ms = 0.75  # Nginx + X25519 + symmetric TLS framing per connection on 1 core
    out: dict[str, dict[str, list[float]]] = {}

    for spec in chains:
        metrics = compute_analytical_chain_metrics(spec)
        extra_rtts = extra_rtts_for_server_flight(metrics.total_auth_flight_kb * 1000.0)
        # Single-client closed-loop RTT + handshake time
        hs_time_s = (
            (1 + extra_rtts) * avg_client_rtt_ms
            + BASE_TLS_COMPUTE_MS
            + metrics.server_sign_ms
            + metrics.client_verify_ms
        ) / 1000.0

        # Server CPU ceiling (transactions/sec across 2 cores)
        server_service_s = (base_server_cpu_ms + metrics.server_sign_ms) / 1000.0
        # Slight penalty for very large chains (>40 KB) due to kernel socket buffer copying
        io_penalty = 1.0 + max(0.0, (metrics.total_auth_flight_kb - 15.0) / 160.0)
        max_tps = (server_cores / server_service_s) / io_penalty

        tps_list: list[float] = []
        fail_pct_list: list[float] = []
        for n_clients in client_counts:
            offered_tps = n_clients / hs_time_s
            # Smooth saturation curve (M/M/c style)
            achieved_tps = max_tps * (1.0 - math.exp(-offered_tps / max_tps))
            overload_ratio = max(0.0, (offered_tps - max_tps) / max_tps)
            fail_pct = min(15.0, overload_ratio * 0.45) if offered_tps > max_tps * 1.4 else 0.0
            tps_list.append(round(achieved_tps, 1))
            fail_pct_list.append(round(fail_pct, 2))

        out[spec.name] = {
            "clients": list(client_counts),
            "tps": tps_list,
            "failure_pct": fail_pct_list,
            "saturation_tps": [round(max_tps, 1)],
        }
    return out


def ndss2020_paper_chain_suite() -> list[ChainSpec]:
    """The 9 single-ICA chains evaluated in Table V & Figure 9 of NDSS 2020."""
    return [
        ChainSpec("RSA 3072", "rsa3072", ("rsa3072",), "rsa3072"),
        ChainSpec("ECDSA 384", "ecdsa384", ("ecdsa384",), "ecdsa384"),
        ChainSpec("Dilithium II", "dilithium2", ("dilithium2",), "dilithium2"),
        ChainSpec("Falcon 512", "falcon512", ("falcon512",), "falcon512"),
        ChainSpec("MQDSS 48", "mqdss48", ("mqdss48",), "mqdss48"),
        ChainSpec("Picnic L1FS", "picnic_l1fs", ("picnic_l1fs",), "picnic_l1fs"),
        ChainSpec("SPHINCS+ 128f", "sphincs_128f", ("sphincs_128f",), "sphincs_128f"),
        ChainSpec("Dilithium IV", "dilithium4", ("dilithium4",), "dilithium4"),
        ChainSpec("Falcon 1024", "falcon1024", ("falcon1024",), "falcon1024"),
        ChainSpec("Fal. 1024 & Dil. IV (Mixed)", "falcon1024", ("falcon1024",), "dilithium4"),
    ]
