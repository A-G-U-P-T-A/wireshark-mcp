---
name: pcap-triage
description: >-
  Explain what is inside a .pcap / .pcapng capture file using the wireshark
  MCP server, and produce a short plain-English report. Use when the user
  shares or names a capture file and asks "what's in this?", "summarize this
  pcap", "what was this machine doing?" or similar.
---

# PCAP triage

Goal: a short, factual report a non-expert can read, built only from tool output.

## Steps

Run these on the file path (absolute path is safest). Stop and report if any step returns `Error: ...`.

1. `capture_file_info(pcap_file)` — packet count, duration, start/end time, capture interface.
2. `protocol_hierarchy_statistics(pcap_file=...)` — protocol mix (how much is TLS, DNS, HTTP, QUIC…).
3. `conversation_statistics(pcap_file, top=10)` — top talkers and the busiest conversations.
4. `list_contacted_hosts(pcap_file)` — which sites were contacted (TLS SNI, HTTP Host, DNS names).
5. `expert_information(pcap_file=...)` — warnings: retransmissions, resets, zero windows, malformed packets.
6. Only if something stands out, drill in with `filtered_packet_display(display_filter=..., pcap_file=..., max_packets=5)`
   or `follow_tcp_stream(pcap_file, stream_index=N)` for a plain-text protocol.

Skip steps that clearly don't apply (e.g. no HTTP → skip HTTP drill-down).

## Report format

```
## Capture summary
- File: <name> — <N> packets over <duration>, <start time> → <end time>
- Interface: <name>

## What happened
- <2–5 bullets in plain language: "Mostly HTTPS to chatgpt.com and wikipedia.org", "One plain-HTTP request to neverssl.com">

## Top talkers
| Host A | Host B | Packets | Bytes |
|--------|--------|---------|-------|

## Problems spotted
- <from expert_information; say "none notable" if only routine notes>

## Worth a closer look
- <optional: concrete next filter or stream to inspect, and why>
```

## Rules

- Every number and hostname must come from a tool result. If you didn't get it, don't state it.
- Explain jargon once in brackets (e.g. "SNI (the site name sent at the start of an HTTPS connection)").
- Routine TCP notes (keep-alives, D-SACK, "previous segment not captured" at the start of a capture) are normal; don't call them problems unless they are frequent.
- Redact cookies, Authorization headers, tokens and passwords if any appear.
