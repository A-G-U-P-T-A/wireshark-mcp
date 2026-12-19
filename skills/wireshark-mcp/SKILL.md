---
name: wireshark-mcp
description: >-
  Use the wireshark MCP server (TShark) for authorized packet capture and
  pcap/pcapng analysis. Apply whenever the user asks to capture traffic, open
  or explain a capture file, see what a machine is talking to, or debug
  DNS/HTTP/TLS at the packet level. For a guided workflow prefer the
  pcap-triage, network-troubleshooting or traffic-security-review skills.
---

# Wireshark MCP

## Hard rules

1. **Only capture traffic the user owns or is authorized to inspect.** If unclear, ask.
2. **Never invent packets, hosts or numbers.** If a tool returns `Error: ...`, quote it and stop or fix the cause. "No packets matched … (0 results)" is not an error: it means the thing you looked for isn't there.
3. Keep live captures short (3–10 s) with modest packet limits; widen only if needed.
4. Captures can hold cookies, tokens and passwords: redact secrets before showing or sharing output.

## Picking an interface

- Leave `interface` empty (`""`) on live tools to auto-pick the main NIC (Wi-Fi / Ethernet / eth0 / en0); the result says which one was used.
- To choose, call `list_interfaces` and pass an **exact** returned name (e.g. `Wi-Fi`). Anything else is rejected.

## Live vs offline

Most deep analysis works on files. For anything beyond a quick look:

1. `save_capture_to_file(output_file="name.pcapng", duration=10)` → returns the full path (saved under `~/wireshark-mcp-captures` by default).
2. Run the file tools below on that path.

## Tool cheat-sheet

| Goal | Tool | Source |
|------|------|--------|
| Is TShark/Npcap OK? | `check_environment`, `configure_tshark` | — |
| List NICs | `list_interfaces` | — |
| Quick look at live traffic | `quick_capture`, `quick_traffic_analysis` | live |
| Save a capture | `save_capture_to_file` | live |
| Live capture with host/port filter | `capture_targeted_traffic`, `capture_live_packets` | live |
| Live HTTP/TLS table | `analyze_http_traffic_tabular` | live |
| What is this file? | `capture_file_info` | file |
| Protocol mix | `read_pcap_file`, `protocol_hierarchy_statistics` | file / live |
| Who talked to whom (top talkers) | `conversation_statistics` | file |
| Which sites/servers were contacted | `list_contacted_hosts` | file |
| DNS lookups | `analyze_dns_traffic` | file / live |
| Plain HTTP requests | `analyze_http_traffic` | file |
| Warnings (retransmissions, resets…) | `expert_information` | file / live |
| Inspect matching packets in detail | `filtered_packet_display` | file / live |
| Read one TCP conversation as text | `follow_tcp_stream` | file |

## Useful display filters (tested)

| Looking for | Filter |
|-------------|--------|
| One host | `ip.addr == 192.168.1.10` |
| One port | `tcp.port == 443` |
| HTTP requests | `http.request` |
| Failed DNS answers | `dns.flags.rcode != 0` |
| Retransmissions | `tcp.analysis.retransmission` |
| Connection attempts (SYN) | `tcp.flags.syn == 1 and tcp.flags.ack == 0` |
| Connection resets | `tcp.flags.reset == 1` |
| TLS alerts | `tls.alert_message` |
| TLS handshakes (ClientHello) | `tls.handshake.type == 1` |
| One TCP conversation | `tcp.stream == 3` |

Braces (`{}`), `~` and `;` are rejected by the server's filter validation; use `or` instead of set syntax.

## Setup / offline server

If the host shows the server offline, TShark was not found at startup:

1. `python -m wireshark_mcp doctor`
2. `python -m wireshark_mcp setup`
3. Restart / reload the MCP server in the host.

Live capture also needs Npcap (Windows) or libpcap plus capture permission (Linux: `wireshark` group or root; macOS: ChmodBPF).
