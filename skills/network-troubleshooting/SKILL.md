---
name: network-troubleshooting
description: >-
  Diagnose "the site is slow", "can't connect", "DNS isn't resolving" or
  "connection keeps dropping" problems with packet evidence from the wireshark
  MCP server. Use when the user reports a connectivity or performance problem
  on a machine they control and wants to know where it breaks.
---

# Network troubleshooting with packets

Goal: find which layer fails — name lookup, connection, TLS, or the server/app — and back it with packet evidence.

## 1. Pin down the symptom

Ask (or infer) the **target** (hostname or IP, port) and what "broken" means: fails every time, slow, or intermittent. You need the user to reproduce the problem while capturing.

## 2. Capture while reproducing

1. `check_environment` — confirm live capture is available.
2. `save_capture_to_file(output_file="troubleshoot.pcapng", duration=15)` and ask the user to reproduce the problem **during** those seconds (open the site, run the command).
   - Busy network? Narrow it: `capture_filter="host example.com"` or `capture_filter="port 443"`.
   - Leave `interface` empty to auto-pick, or use the NIC the traffic actually leaves on.
3. Use the returned path for everything below.

## 3. Walk the layers (stop at the first one that fails)

| Layer | Call | Healthy | Broken looks like |
|-------|------|---------|-------------------|
| DNS | `analyze_dns_traffic(pcap_file=...)` then `filtered_packet_display(display_filter="dns.flags.rcode != 0", pcap_file=...)` | each query has a response | no responses, or NXDOMAIN / SERVFAIL (rcode ≠ 0) |
| Reachability | `conversation_statistics(pcap_file)` | target IP appears with packets both ways | only outgoing packets to the target → firewall / routing / server down |
| TCP connect | `filtered_packet_display(display_filter="tcp.flags.syn == 1 and tcp.flags.ack == 0", pcap_file=...)` (connection attempts) and `filtered_packet_display(display_filter="tcp.flags.reset == 1", pcap_file=...)` | each SYN answered by a SYN/ACK | RST right after SYN → port closed / rejected; the same SYN repeated with no reply → dropped by a firewall or host down |
| Packet loss / slowness | `expert_information(pcap_file=...)` and `filtered_packet_display(display_filter="tcp.analysis.retransmission", pcap_file=...)` | few or no retransmissions | many retransmissions, zero-window or duplicate ACKs on the target conversation |
| TLS | `filtered_packet_display(display_filter="tls.alert_message", pcap_file=...)` | handshake completes, then application data | TLS alert right after the handshake. TLS 1.2 names it (handshake failure, unknown CA…); TLS 1.3 shows only "Encrypted Alert" — one sent by the client right after the server's certificate usually means the client rejected the certificate (expired, wrong name, untrusted) |
| Application | `list_contacted_hosts(pcap_file)`, `analyze_http_traffic(capture_file=...)` for plain HTTP | 2xx/3xx responses | 4xx/5xx codes, or the request never gets a response |

Add `ip.addr == <target IP>` to a filter with `and` to focus on the target, e.g. `tcp.analysis.retransmission and ip.addr == 93.184.215.14`.

## 4. Report

```
## Verdict
<one sentence: where it breaks, e.g. "DNS works; TCP connections to 10.0.0.5:443 get no reply — likely a firewall or the server is down.">

## Evidence
- <tool → finding, with packet numbers or counts>

## Next steps
- <concrete actions: check firewall rule X, try another resolver, contact server owner…>
```

## Rules

- "No packets matched filter … (0 results)" is a real answer (e.g. no resets), not a failure — keep going.
- Evidence first: every claim cites a tool result. Say "inconclusive" rather than guess.
- A clean capture with no traffic to the target usually means the capture missed it (wrong interface, problem not reproduced in the window); say so and re-capture.
- Encrypted payloads (HTTPS/QUIC) can't be read; reason from handshakes, timing, resets and alerts instead.
