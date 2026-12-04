"""Tests for the Python 3 tshark TLS 1.3 PCAP Analyzer."""

from __future__ import annotations

from pathlib import Path

from pq_tls_eval.pcap_analyzer import parse_tshark_output, write_trace_csv


def test_tshark_pcap_parser_and_csv_export(tmp_path: Path) -> None:
    sample = """
    1 0.000000 10.0.0.1 -> 10.0.0.2 TCP 74 54321 -> 12121 [SYN] Seq=0
    2 0.011000 10.0.0.2 -> 10.0.0.1 TCP 74 12121 -> 54321 [SYN, ACK] Seq=0 Ack=1
    3 0.011200 10.0.0.1 -> 10.0.0.2 TLSv1.3 517 Client Hello
    4 0.023000 10.0.0.2 -> 10.0.0.1 TLSv1.3 1514 Server Hello
    5 0.024500 10.0.0.2 -> 10.0.0.1 TLSv1.3 4096 Application Data
    6 0.025000 10.0.0.1 -> 10.0.0.2 TLSv1.3 60 Change Cipher Spec
    7 0.026000 10.0.0.2 -> 10.0.0.1 TLSv1.3 128 Application Data
    """
    records = parse_tshark_output(sample)
    assert len(records) == 1
    r = records[0]
    assert abs(r.tcp_rtt_s - 0.011) < 1e-6
    assert abs(r.handshake_duration_s - 0.0148) < 1e-6
    assert r.cert_transfer_bytes == 5610.0
    csv_file = write_trace_csv(records, tmp_path / "tls.csv")
    assert csv_file.exists()
