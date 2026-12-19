---
name: traffic-security-review
description: >-
  Review a capture (or a short live capture) for security issues using the
  wireshark MCP server: cleartext credentials and protocols, unexpected
  destinations, suspicious DNS, and connection anomalies. Use when the user
  asks "is anything suspicious in this traffic?", "is my app sending data in
  cleartext?" or wants a defensive review of their own network traffic.
---

# Traffic security review

Defensive review of traffic the user owns or is authorized to inspect. If authorization is unclear, ask before capturing.

## 1. Get a capture

- Existing file: use its path.
- Otherwise: `save_capture_to_file(output_file="review.pcapng", duration=30)` while the app or device under review is active.

## 2. Checks

Run on the file; note findings with counts or packet numbers.

| Check | Call | Red flag |
|-------|------|----------|
| Overview | `capture_file_info(pcap_file)`, `protocol_hierarchy_statistics(pcap_file=...)` | — |
| Cleartext web | `list_contacted_hosts(pcap_file)` → "Plain HTTP hosts"; `analyze_http_traffic(capture_file=...)` | logins, APIs or forms over plain HTTP |
| Credentials in clear | `filtered_packet_display(display_filter="http.authorization", pcap_file=..., max_packets=5)` | any match: Basic/Bearer credentials readable on the wire |
| Legacy cleartext protocols | `filtered_packet_display(display_filter="telnet or ftp or pop or imap or smtp", pcap_file=..., max_packets=5)` | logins over Telnet/FTP/POP3/IMAP/SMTP without TLS |
| Unexpected destinations | `conversation_statistics(pcap_file)`, `list_contacted_hosts(pcap_file)` | large uploads to unknown hosts; hosts the user doesn't recognise |
| DNS anomalies | `analyze_dns_traffic(pcap_file=...)` | very long or random-looking names, many TXT queries, high volume to one domain (possible tunnelling or malware beaconing) |
| Connection anomalies | `expert_information(pcap_file=...)`, `filtered_packet_display(display_filter="tcp.flags.reset == 1", pcap_file=...)` | many resets or SYNs to many ports (scanning) |
| TLS problems | `filtered_packet_display(display_filter="tls.alert_message", pcap_file=...)` | repeated handshake failures; very old TLS versions (`read_pcap_file` shows `TLSv1` / `SSL`) |

To read a suspicious plain-text conversation: find its stream index in `filtered_packet_display` output (`[Stream index: N]`) and call `follow_tcp_stream(pcap_file, stream_index=N)`.

## 3. Report

```
## Summary
<one or two sentences: overall risk and the most important finding>

## Findings
| Severity | Finding | Evidence | Fix |
|----------|---------|----------|-----|
| High/Med/Low | ... | tool + packet numbers/counts | ... |

## Not checked / limits
- Encrypted traffic (HTTPS/QUIC) content is not visible; only metadata was reviewed.
```

## Rules

- "No packets matched filter … (0 results)" means that check is clean — record it as passed.
- **Redact** every password, token, cookie and Authorization value: show `Authorization: Basic <redacted>`, never the value.
- No finding without evidence from a tool result. "Nothing suspicious found in this sample" is a valid outcome.
- A hostname you don't recognise is not malicious by itself (CDNs, telemetry); say what it is if known, otherwise mark it "unrecognised — verify".
