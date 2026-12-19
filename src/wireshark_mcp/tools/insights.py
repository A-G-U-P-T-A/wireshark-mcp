"""High-level questions about a capture file: what is it, who talked, to which sites."""

from __future__ import annotations

import os
import subprocess
from collections import Counter

from wireshark_mcp.security import validate_pcap_read_path, validate_positive_int
from wireshark_mcp.tshark_runner import read_pcap_fields, run_tshark, tshark_executable

SECTION_RULE = "=" * 80


def _top_rows_per_section(text: str, top: int) -> str:
    """Trim each `tshark -z` table to its header plus the first `top` rows."""
    out, rows, in_section, title_seen = [], 0, False, False
    for line in text.splitlines():
        if line.startswith(SECTION_RULE):
            out.append(line)
            in_section, rows, title_seen = True, 0, False
            continue
        if not in_section or not line.strip():
            continue
        is_header = not title_seen or "|" in line or line.startswith("Filter:")
        title_seen = True
        if is_header:
            out.append(line)
        elif rows < top:
            out.append(line)
            rows += 1
        elif rows == top:
            out.append("   ... (more rows; raise `top` to see them)")
            rows += 1
    return "\n".join(out)


def capture_file_info(pcap_file: str) -> str:
    path, err = validate_pcap_read_path(pcap_file)
    if err:
        return err
    exe = tshark_executable()
    capinfos = os.path.join(os.path.dirname(exe), "capinfos" + (".exe" if os.name == "nt" else ""))
    if not os.path.isfile(capinfos):
        return "Error: capinfos not found next to tshark; install the full Wireshark/TShark package"
    try:
        proc = subprocess.run(
            [capinfos, path], shell=False, capture_output=True, text=True,
            timeout=60, encoding="utf-8", errors="replace",
        )
    except Exception as exc:
        return f"Error reading capture info: {exc}"
    if proc.returncode != 0:
        return f"Error reading capture info: {proc.stderr.strip()}"
    return "CAPTURE FILE INFO\n=================\n" + proc.stdout.strip()


def conversation_statistics(pcap_file: str, top: int = 15) -> str:
    path, err = validate_pcap_read_path(pcap_file)
    if err:
        return err
    top = validate_positive_int(top, default=15, minimum=1, maximum=500)
    try:
        result = run_tshark(
            # tshark prints -z tables in reverse order; list them backwards
            ["-r", path, "-q",
             "-z", "endpoints,ipv6", "-z", "endpoints,ip",
             "-z", "conv,tcp", "-z", "conv,ipv6", "-z", "conv,ip"],
            timeout=120,
        )
    except Exception as exc:
        return f"Error computing conversations: {exc}"
    if result.returncode != 0 or SECTION_RULE not in result.stdout:
        return f"Error computing conversations: {result.stderr.strip() or 'no output'}"
    return "TOP TALKERS\n===========\n" + _top_rows_per_section(result.stdout, top)


def list_contacted_hosts(pcap_file: str, top: int = 25) -> str:
    path, err = validate_pcap_read_path(pcap_file)
    if err:
        return err
    top = validate_positive_int(top, default=25, minimum=1, maximum=500)
    try:
        result = read_pcap_fields(
            path,
            ["tls.handshake.extensions_server_name", "http.host", "dns.qry.name"],
            display_filter="(tls.handshake.type == 1) or http.request or (dns.flags.response == 0)",
            timeout=120,
        )
    except Exception as exc:
        return f"Error listing hosts: {exc}"
    if result.returncode != 0:
        return f"Error listing hosts: {result.stderr.strip()}"

    sni, http, dns = Counter(), Counter(), Counter()
    for line in result.stdout.splitlines():
        parts = (line.split("\t") + ["", "", ""])[:3]
        for counter, value in zip((sni, http, dns), parts):
            for name in filter(None, value.split(",")):
                counter[name.strip()] += 1

    lines = ["CONTACTED HOSTS", "==============="]
    for title, counter, note in (
        ("HTTPS / QUIC sites (TLS SNI)", sni, "encrypted; only the hostname is visible"),
        ("Plain HTTP hosts", http, "unencrypted; full URLs readable"),
        ("DNS lookups", dns, ""),
    ):
        lines.append(f"\n{title}: {len(counter)} unique" + (f"  ({note})" if note else ""))
        for name, count in counter.most_common(top):
            lines.append(f"  - {name}: {count}")
    if not (sni or http or dns):
        lines.append("\nNo TLS ClientHello, HTTP request or DNS query found in this file.")
    return "\n".join(lines)


def follow_tcp_stream(pcap_file: str, stream_index: int = 0, max_bytes: int = 4000) -> str:
    path, err = validate_pcap_read_path(pcap_file)
    if err:
        return err
    stream_index = validate_positive_int(stream_index, default=0, minimum=0, maximum=10_000_000)
    max_bytes = validate_positive_int(max_bytes, default=4000, minimum=100, maximum=200_000)
    try:
        result = run_tshark(["-r", path, "-q", "-z", f"follow,tcp,ascii,{stream_index}"], timeout=120)
    except Exception as exc:
        return f"Error following stream: {exc}"
    body = result.stdout.strip()
    if result.returncode != 0 or "Follow:" not in body:
        return f"Error following stream {stream_index}: {result.stderr.strip() or 'no output'}"
    if "Node 0:" not in body:
        return f"Error: TCP stream {stream_index} not found in {path}"
    if len(body) > max_bytes:
        body = body[:max_bytes] + f"\n...[truncated at {max_bytes} chars; raise max_bytes for more]"
    return body


def register(mcp) -> None:
    @mcp.tool(name="capture_file_info")
    def _capture_file_info(pcap_file: str) -> str:
        """Summarise a .pcap/.pcapng file: packet count, duration, start/end time,
        data rate, link type and hashes. Good first call on any capture file."""
        return capture_file_info(pcap_file)

    @mcp.tool(name="conversation_statistics")
    def _conversation_statistics(pcap_file: str, top: int = 15) -> str:
        """Top talkers in a capture file: IPv4/IPv6/TCP conversations (who talked to
        whom, frames, bytes, duration) and the busiest endpoints. `top` limits rows
        per table."""
        return conversation_statistics(pcap_file, top)

    @mcp.tool(name="list_contacted_hosts")
    def _list_contacted_hosts(pcap_file: str, top: int = 25) -> str:
        """Which websites / servers were contacted in a capture file: HTTPS and QUIC
        hostnames (TLS SNI), plain-HTTP Host headers, and DNS names looked up,
        with counts. Answers "what was this machine talking to?"."""
        return list_contacted_hosts(pcap_file, top)

    @mcp.tool(name="follow_tcp_stream")
    def _follow_tcp_stream(pcap_file: str, stream_index: int = 0, max_bytes: int = 4000) -> str:
        """Reassemble one TCP conversation as text (like Wireshark's Follow TCP
        Stream). Readable for HTTP/SMTP/FTP; TLS streams show as unreadable bytes.
        Find a stream_index with filtered_packet_display (each packet shows
        "[Stream index: N]") or the display filter "tcp.stream == N"."""
        return follow_tcp_stream(pcap_file, stream_index, max_bytes)
