"""
Modernized Python 3 ``tshark`` TLS 1.3 Handshake PCAP Analyzer.

Replaces the legacy Python 2 ``legacy/handshake_time/handshake_time`` script.
Parses ``tshark`` TLS/TCP packet summaries to extract per-handshake:
- TCP SYN / SYN-ACK RTT (seconds)
- TLS 1.3 Handshake Duration (ClientHello -> Application Data)
- Certificate Transfer Duration (ServerHello -> Change Cipher Spec)
- Total Certificate Flight Bytes
"""

from __future__ import annotations

import csv
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class HandshakeTraceRecord:
    """Metrics extracted from one TLS 1.3 handshake in a tshark capture."""

    handshake_index: int
    start_frame: int
    start_time_s: float
    finish_frame: int
    finish_time_s: float
    handshake_duration_s: float
    tcp_rtt_s: float
    cert_transfer_duration_s: float
    cert_transfer_bytes: float


def parse_tshark_output(tshark_stdout: str) -> list[HandshakeTraceRecord]:
    """
    Parse text output from:
        ``tshark -r <file.pcap> -d tcp.port==<port>,tls -2R "tls or tcp"``
    """
    records: list[HandshakeTraceRecord] = []
    loop_count = 0
    rtt_start = 0.0
    rtt = 0.0
    start_frame = 0
    start_time = 0.0
    cert_flag = False
    end_flag = False
    cert_start = 0.0
    cert_stop = 0.0
    cert_dur = 0.0
    cert_bytes = 0.0

    for raw_line in tshark_stdout.splitlines():
        line = re.sub(r"\s+", " ", raw_line.strip())
        if not line:
            continue
        tokens = line.split(" ")
        if len(tokens) < 7:
            continue

        try:
            frame_no = int(tokens[0])
            ts = float(tokens[1])
            pkt_len = float(tokens[5]) if tokens[5].isdigit() else float(tokens[6])
        except (ValueError, IndexError):
            continue

        if "[SYN]" in line and "[SYN, ACK]" not in line:
            rtt_start = ts
            end_flag = False
            continue
        if "[SYN, ACK]" in line:
            rtt = max(0.0, ts - rtt_start)
            continue
        if "Client Hello" in line:
            loop_count += 1
            start_frame = frame_no
            start_time = ts
            continue
        if "Server Hello" in line:
            cert_bytes = pkt_len
            cert_dur = 0.0
            cert_flag = True
            cert_start = ts
            cert_stop = ts
            continue
        if "Change Cipher Spec" in line:
            cert_flag = False
            cert_dur = max(0.0, cert_stop - cert_start)
            end_flag = True
            continue
        if "Application Data" in line:
            if cert_flag:
                cert_bytes += pkt_len
                cert_stop = ts
            if end_flag and loop_count > 0:
                records.append(
                    HandshakeTraceRecord(
                        handshake_index=loop_count,
                        start_frame=start_frame,
                        start_time_s=round(start_time, 6),
                        finish_frame=frame_no,
                        finish_time_s=round(ts, 6),
                        handshake_duration_s=round(max(0.0, ts - start_time), 6),
                        tcp_rtt_s=round(rtt, 6),
                        cert_transfer_duration_s=round(cert_dur, 6),
                        cert_transfer_bytes=round(cert_bytes, 1),
                    )
                )
                end_flag = False

    return records


def analyze_pcap(pcap_path: Path, port: int = 12121) -> list[HandshakeTraceRecord]:
    """Invoke ``tshark`` on ``pcap_path`` and parse all TLS 1.3 handshake records."""
    cmd = [
        "tshark",
        "-r",
        str(pcap_path),
        "-d",
        f"tcp.port=={port},tls",
        "-2R",
        "tls or tcp",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return parse_tshark_output(proc.stdout)


def write_trace_csv(records: list[HandshakeTraceRecord], output_csv: Path) -> Path:
    """Write extracted handshake trace records to CSV."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(asdict(records[0]).keys()) if records else [
        "handshake_index",
        "start_frame",
        "start_time_s",
        "finish_frame",
        "finish_time_s",
        "handshake_duration_s",
        "tcp_rtt_s",
        "cert_transfer_duration_s",
        "cert_transfer_bytes",
    ]
    with output_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in records:
            writer.writerow(asdict(r))
    return output_csv
