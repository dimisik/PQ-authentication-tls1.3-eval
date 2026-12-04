"""
Modernized Python 3 ``tshark`` TLS 1.3 Handshake PCAP Analyzer.

Replaces the legacy Python 2 ``legacy/handshake_time/handshake_time`` script.
Handles both split and coalesced TLS 1.3 records (e.g., ``Server Hello, Change Cipher Spec,
Application Data`` inside a single TCP segment) and extracts packet byte length reliably
across Wireshark/tshark column layouts.
"""

from __future__ import annotations

import csv
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

_PROTO_LEN_RE = re.compile(r"\b(?:TLSv1\.3|TLSv1\.2|SSL|TLS|TCP)\s+(\d+)\b")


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


def _extract_pkt_len(line: str, tokens: list[str]) -> float:
    m = _PROTO_LEN_RE.search(line)
    if m:
        return float(m.group(1))
    return float(tokens[5]) if tokens[5].isdigit() else float(tokens[6])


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
        if len(tokens) < 6:
            continue

        try:
            frame_no = int(tokens[0])
            ts = float(tokens[1])
            pkt_len = _extract_pkt_len(line, tokens)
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
            cert_flag = False
            end_flag = False
            continue

        # Note: TLS 1.3 records can be coalesced in one TCP segment
        # (e.g., "Server Hello, Change Cipher Spec, Application Data"),
        # so evaluate Server Hello -> Application Data -> Change Cipher Spec without skipping.
        has_sh = "Server Hello" in line
        has_ccs = "Change Cipher Spec" in line
        has_app = "Application Data" in line

        if has_sh:
            cert_bytes = pkt_len
            cert_dur = 0.0
            cert_flag = True
            cert_start = ts
            cert_stop = ts

        if has_app and cert_flag and not has_sh:
            cert_bytes += pkt_len
            cert_stop = ts

        if has_ccs:
            if cert_flag:
                cert_stop = ts
                cert_dur = max(0.0, cert_stop - cert_start)
                cert_flag = False
            end_flag = True

        # Final client/server Application Data after Change Cipher Spec completes handshake
        if has_app and end_flag and not has_sh and loop_count > 0:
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
