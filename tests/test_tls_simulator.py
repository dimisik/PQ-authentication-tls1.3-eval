"""Tests for NDSS 2020 TLS 1.3 Handshake Simulator, Server Throughput Model, and PCAP Parser."""

from __future__ import annotations

from pq_tls_eval.cert_chains import ChainSpec
from pq_tls_eval.pcap_analyzer import parse_tshark_output
from pq_tls_eval.tls_simulator import (
    extra_rtts_for_server_flight,
    ndss2020_paper_chain_suite,
    simulate_global_topology,
    simulate_server_throughput,
    simulate_tls13_handshakes,
)


def test_extra_rtts_initcwnd_slow_start() -> None:
    assert extra_rtts_for_server_flight(6900 + 2044) == 0  # Dilithium II fits in 10 MSS
    assert extra_rtts_for_server_flight(10700 + 3366) == 1  # Dilithium IV + 450B > 14.48KB -> +1 RTT
    assert extra_rtts_for_server_flight(66200 + 30030) == 2  # Picnic L1FS -> +2 RTTs


def test_table4_mixed_chain_beats_both_pure_chains() -> None:
    dil4 = simulate_tls13_handshakes(ChainSpec("Dilithium IV", "dilithium4", ("dilithium4",), "dilithium4"), rtt_ms=11.0)
    fal1024 = simulate_tls13_handshakes(ChainSpec("Falcon 1024", "falcon1024", ("falcon1024",), "falcon1024"), rtt_ms=11.0)
    mixed = simulate_tls13_handshakes(ChainSpec("Mixed", "falcon1024", ("falcon1024",), "dilithium4"), rtt_ms=11.0)

    assert mixed.mean_ms < dil4.mean_ms
    assert mixed.mean_ms < fal1024.mean_ms


def test_global_topology_and_server_throughput_ordering() -> None:
    global_res = simulate_global_topology(ndss2020_paper_chain_suite(), handshakes_per_region=100)
    by_alg = {r["algorithm"]: r for r in global_res["table5"]}
    assert by_alg["Dilithium II"]["p50_ms"] < by_alg["SPHINCS+ 128f"]["p50_ms"]
    assert by_alg["Fal. 1024 & Dil. IV (Mixed)"]["p50_ms"] < by_alg["Dilithium IV"]["p50_ms"]

    tp = simulate_server_throughput(
        [
            ChainSpec("RSA 3072", "rsa3072", ("rsa3072",), "rsa3072"),
            ChainSpec("Dilithium II", "dilithium2", ("dilithium2",), "dilithium2"),
            ChainSpec("Falcon 512", "falcon512", ("falcon512",), "falcon512"),
            ChainSpec("Picnic L1FS", "picnic_l1fs", ("picnic_l1fs",), "picnic_l1fs"),
        ]
    )
    # Paper Fig. 11 headline findings: Dilithium II > RSA 3072 at saturation; Picnic > Falcon 512 at saturation!
    assert tp["Dilithium II"]["saturation_tps"][0] > tp["RSA 3072"]["saturation_tps"][0]
    assert tp["Picnic L1FS"]["saturation_tps"][0] > tp["Falcon 512"]["saturation_tps"][0]


def test_tshark_pcap_parser() -> None:
    sample = """
    1 0.000000 10.0.0.1 -> 10.0.0.2 TCP 74 54321 -> 12121 [SYN] Seq=0
    2 0.011000 10.0.0.2 -> 10.0.0.1 TCP 74 12121 -> 54321 [SYN, ACK] Seq=0 Ack=1
    3 0.011200 10.0.0.1 -> 10.0.0.2 TLSv1.3 517 Client Hello
    4 0.023000 10.0.0.2 -> 10.0.0.1 TLSv1.3 1514 Server Hello
    5 0.024500 10.0.0.2 -> 10.0.0.1 TLSv1.3 4096 Application Data
    6 0.025000 10.0.0.1 -> 10.0.0.2 TLSv1.3 60 Change Cipher Spec
    7 0.026000 10.0.0.1 -> 10.0.0.2 TLSv1.3 128 Application Data
    """
    records = parse_tshark_output(sample)
    assert len(records) == 1
    r = records[0]
    assert abs(r.tcp_rtt_s - 0.011) < 1e-6
    assert abs(r.handshake_duration_s - 0.0148) < 1e-6
    assert r.cert_transfer_bytes == 5610.0
