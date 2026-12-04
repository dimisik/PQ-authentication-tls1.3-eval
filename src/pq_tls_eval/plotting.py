"""
Publication-Quality Matplotlib Figures Reproducing Sikeridis et al. (NDSS 2020).

Generates:
1. ``fig1_cert_chain_sizes.png``: Table III 1-ICA & 2-ICA DER chain + CertificateVerify sizes vs initcwnd.
2. ``fig2_global_handshake_latency.png``: Figure 9 & Table V global 6-region handshake latency (Level 1 & Levels 3/5).
3. ``fig3_mixed_chains_and_throughput.png``: Table IV mixed Falcon+Dilithium gains & Figs. 11–12 server throughput.
4. ``fig4_live_x509_benchmarks.png``: Live measured real X.509v3 ML-DSA / ECDSA / RSA mixed & homogeneous chains.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from pq_tls_eval.algorithms import NDSS_2020_ALGORITHMS
from pq_tls_eval.cert_chains import GeneratedChainArtifact, TCP_INITCWND_BYTES
from pq_tls_eval.tls_simulator import GLOBAL_GCP_REGIONS

plt.rcParams.update(
    {
        "font.size": 9,
        "axes.titlesize": 10,
        "axes.labelsize": 9,
        "legend.fontsize": 8,
        "xtick.labelsize": 8,
        "ytick.labelsize": 8,
        "axes.grid": True,
        "grid.alpha": 0.3,
        "grid.linestyle": "--",
        "figure.dpi": 200,
    }
)


def plot_fig1_cert_chain_sizes(output_path: Path) -> Path:
    """Reproduce Table III: 1-ICA & 2-ICA Certificate Chain + CertificateVerify Sizes (KB)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(10.5, 4.4))

    order = [
        "ecdsa384",
        "rsa3072",
        "falcon512",
        "falcon1024",
        "dilithium2",
        "dilithium4",
        "sphincs_128f",
        "mqdss48",
        "picnic_l1fs",
        "rainbow_ia",
    ]
    labels = [NDSS_2020_ALGORITHMS[k].display_name.replace(" SHA256-128f-simple", " 128f").replace(" - Cyclic", "") for k in order]
    one_ica = [(NDSS_2020_ALGORITHMS[k].paper_one_ica_kb or 0) + (NDSS_2020_ALGORITHMS[k].paper_cert_verify_kb or 0) for k in order]
    two_ica = [(NDSS_2020_ALGORITHMS[k].paper_two_icas_kb or 0) + (NDSS_2020_ALGORITHMS[k].paper_cert_verify_kb or 0) for k in order]

    x = np.arange(len(order))
    w = 0.36
    ax.bar(x - w / 2, one_ica, width=w, color="#60a5fa", edgecolor="#1e3a8a", label="1 ICA + CertVerify")
    ax.bar(x + w / 2, two_ica, width=w, color="#1e3a8a", edgecolor="#1e3a8a", label="2 ICAs + CertVerify")
    ax.axhline(TCP_INITCWND_BYTES / 1000.0, color="#dc2626", linestyle="--", linewidth=1.4, label="TCP initcwnd (10 MSS ≈ 14.5 KB)")
    ax.axhline(102.4, color="#7c3aed", linestyle=":", linewidth=1.4, label="TLS 1.3 Default Cert Limit (102.4 KB)")

    ax.set_yscale("log")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=24, ha="right")
    ax.set_ylabel("Total Auth Flight Size (KB, log scale)")
    ax.set_title("NDSS 2020 Table III: TLS 1.3 PQ Certificate Chain + CertificateVerify Size", fontweight="bold")
    ax.legend(loc="upper left", frameon=True)

    fig.tight_layout()
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)
    return output_path


def plot_fig2_global_handshake_latency(global_results: dict[str, Any], output_path: Path) -> Path:
    """Reproduce Figure 9(b) & (c): Global 6-Region TLS 1.3 Handshake Latency."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 4.4))
    regions = [r[0] for r in GLOBAL_GCP_REGIONS]
    per_region = global_results["per_region_mean_ms"]

    # Panel (a): NIST Level 1
    ax = axes[0]
    lvl1 = ["RSA 3072", "Dilithium II", "Falcon 512", "SPHINCS+ 128f", "MQDSS 48", "Picnic L1FS"]
    x = np.arange(len(regions))
    w = 0.13
    colors = ["#374151", "#2563eb", "#059669", "#d97706", "#7c3aed", "#dc2626"]
    for idx, alg in enumerate(lvl1):
        vals = [per_region[alg][r] for r in regions]
        ax.bar(x + (idx - len(lvl1) / 2 + 0.5) * w, vals, width=w, color=colors[idx], label=alg)
    ax.set_xticks(x)
    ax.set_xticklabels(regions, rotation=20, ha="right")
    ax.set_ylabel("TLS 1.3 Handshake Time (ms)")
    ax.set_title("(a) NIST Security Level 1 (1-ICA)")
    ax.legend(loc="upper left", fontsize=7.5, ncol=2, frameon=True)

    # Panel (b): NIST Levels 3 & 5 + Mixed Chain
    ax = axes[1]
    lvl35 = ["RSA 3072", "Dilithium IV", "Falcon 1024", "Fal. 1024 & Dil. IV (Mixed)"]
    w2 = 0.19
    colors2 = ["#374151", "#2563eb", "#059669", "#dc2626"]
    for idx, alg in enumerate(lvl35):
        vals = [per_region[alg][r] for r in regions]
        ax.bar(x + (idx - len(lvl35) / 2 + 0.5) * w2, vals, width=w2, color=colors2[idx], label=alg)
    ax.set_xticks(x)
    ax.set_xticklabels(regions, rotation=20, ha="right")
    ax.set_ylabel("TLS 1.3 Handshake Time (ms)")
    ax.set_title("(b) NIST Levels 3/5 & Mixed Falcon+Dilithium Chain")
    ax.legend(loc="upper left", fontsize=7.5, frameon=True)

    fig.suptitle("Figure 9 Reproduction: Global 6-Region TLS 1.3 Handshake Latency", y=1.02, fontweight="bold")
    fig.tight_layout()
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)
    return output_path


def plot_fig3_server_throughput(
    lvl1_tp: dict[str, dict[str, list[float]]],
    lvl35_tp: dict[str, dict[str, list[float]]],
    output_path: Path,
) -> Path:
    """Reproduce Figures 11 & 12: Server-Side TLS 1.3 Throughput vs Concurrent Clients."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, axes = plt.subplots(1, 2, figsize=(13.0, 4.2))

    # Left: Level 1 (Fig 11)
    ax = axes[0]
    styles1 = [
        ("RSA 3072", "o-", "#374151"),
        ("Dilithium II", "s-", "#2563eb"),
        ("Picnic L1FS", "^--", "#d97706"),
        ("Falcon 512", "d:", "#059669"),
    ]
    for name, fmt, color in styles1:
        if name in lvl1_tp:
            ax.plot(lvl1_tp[name]["clients"], lvl1_tp[name]["tps"], fmt, color=color, linewidth=1.8, markersize=5, label=name)
    ax.set_xlabel("Concurrent Clients")
    ax.set_ylabel("TLS Transactions / sec")
    ax.set_title("(a) Level 1 Server Throughput (Fig. 11)")
    ax.legend(loc="lower right", frameon=True)

    # Right: Levels 3 & 5 + Mixed Chain (Fig 12)
    ax = axes[1]
    styles2 = [
        ("RSA 3072", "o-", "#374151"),
        ("Dilithium IV", "s-", "#2563eb"),
        ("Falcon 1024", "d:", "#059669"),
        ("Fal. 1024 & Dil. IV (Mixed)", "*-", "#dc2626"),
    ]
    for name, fmt, color in styles2:
        if name in lvl35_tp:
            ax.plot(lvl35_tp[name]["clients"], lvl35_tp[name]["tps"], fmt, color=color, linewidth=2.0, markersize=6, label=name)
    ax.set_xlabel("Concurrent Clients")
    ax.set_ylabel("TLS Transactions / sec")
    ax.set_title("(b) Levels 3/5 & Mixed Chain Throughput (Fig. 12)")
    ax.legend(loc="lower right", frameon=True)

    fig.suptitle("Figures 11 & 12 Reproduction: Server-Side PQ TLS 1.3 Throughput (2-Core Cloud Server)", y=1.02, fontweight="bold")
    fig.tight_layout()
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)
    return output_path


def plot_fig4_live_x509_benchmarks(artifacts: list[GeneratedChainArtifact], output_path: Path) -> Path:
    """Plot real measured X.509v3 DER chain sizes and sign/verify latency from live cryptography runs."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 4.4))

    short_labels = [a.name.replace("Mixed: ", "Mix:\n").replace(" -> ", "→") for a in artifacts]
    x = np.arange(len(artifacts))

    # Left: Real DER Chain + CertificateVerify Size (KB)
    ax = axes[0]
    chain_kb = [a.transmitted_chain_der_bytes / 1000.0 for a in artifacts]
    cv_kb = [a.cert_verify_sig_bytes / 1000.0 for a in artifacts]
    ax.bar(x, chain_kb, color="#2563eb", label="Transmitted X.509 Chain (DER)")
    ax.bar(x, cv_kb, bottom=chain_kb, color="#93c5fd", edgecolor="#1e3a8a", label="CertificateVerify Signature")
    ax.axhline(TCP_INITCWND_BYTES / 1000.0, color="#dc2626", linestyle="--", linewidth=1.3, label="TCP initcwnd (14.5 KB)")
    ax.set_xticks(x)
    ax.set_xticklabels(short_labels, rotation=25, ha="right", fontsize=7.5)
    ax.set_ylabel("Measured Wire Size (KB)")
    ax.set_title("(a) Live X.509v3 Chain + CertVerify Wire Size")
    ax.legend(loc="upper left", fontsize=7.5, frameon=True)

    # Right: Real Server Sign & Full Client Chain Verify Latency (ms)
    ax = axes[1]
    w = 0.36
    sign_ms = [a.server_cert_verify_sign_ms for a in artifacts]
    ver_ms = [a.client_full_chain_verify_ms for a in artifacts]
    ax.bar(x - w / 2, sign_ms, width=w, color="#059669", label="Server CertVerify Sign (ms)")
    ax.bar(x + w / 2, ver_ms, width=w, color="#f59e0b", label="Client Full Chain Verify (ms)")
    ax.set_xticks(x)
    ax.set_xticklabels(short_labels, rotation=25, ha="right", fontsize=7.5)
    ax.set_ylabel("Measured Latency (ms)")
    ax.set_title("(b) Live Cryptographic Latency (cryptography Rust/OpenSSL)")
    ax.legend(loc="upper left", fontsize=7.5, frameon=True)

    fig.suptitle("Live Real X.509v3 Homogeneous & Mixed FIPS 204 (ML-DSA) Certificate Chains", y=1.02, fontweight="bold")
    fig.tight_layout()
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)
    return output_path
