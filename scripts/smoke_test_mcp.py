#!/usr/bin/env python3
"""End-to-end smoke test: start the server over stdio like a real MCP host does,
then call tools through the protocol.

    python scripts/smoke_test_mcp.py                    # offline checks only
    python scripts/smoke_test_mcp.py --pcap some.pcapng # analyse a real file
    python scripts/smoke_test_mcp.py --live             # also capture live (needs Npcap/root)

Exits non-zero if any tool call fails or returns an "Error".
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _text(result) -> str:
    return "\n".join(getattr(c, "text", "") for c in result.content)


async def run(pcap: str | None, live: bool) -> int:
    params = StdioServerParameters(command=sys.executable, args=["-m", "wireshark_mcp"])
    failures: list[str] = []

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def call(name: str, **args) -> str:
                result = await session.call_tool(name, args)
                text = _text(result)
                bad = result.isError or text.startswith("Error")
                print(f"\n=== {name} {'FAIL' if bad else 'ok'} ===")
                print(text[:1500] + ("\n...[truncated]" if len(text) > 1500 else ""))
                if bad:
                    failures.append(name)
                return text

            tools = (await session.list_tools()).tools
            prompts = (await session.list_prompts()).prompts
            print(f"tools ({len(tools)}):", ", ".join(sorted(t.name for t in tools)))
            print(f"prompts ({len(prompts)}):", ", ".join(sorted(p.name for p in prompts)))

            await call("check_environment")
            await call("list_interfaces")

            if pcap:
                await call("capture_file_info", pcap_file=pcap)
                await call("read_pcap_file", file_path=pcap)
                await call("protocol_hierarchy_statistics", pcap_file=pcap)
                await call("conversation_statistics", pcap_file=pcap)
                await call("analyze_dns_traffic", pcap_file=pcap)
                await call("analyze_http_traffic", capture_file=pcap)
                await call("list_contacted_hosts", pcap_file=pcap)
                await call("expert_information", pcap_file=pcap)
                await call("filtered_packet_display", display_filter="dns", pcap_file=pcap, max_packets=2)
                await call("follow_tcp_stream", pcap_file=pcap, stream_index=0, max_bytes=800)

            if live:
                # interface="" -> server auto-picks the main NIC
                await call("quick_capture", interface="", duration=3, packet_limit=10)
                await call("quick_traffic_analysis", duration=3, packets=10)
                saved = await call("save_capture_to_file", output_file="smoke.pcapng", duration=3)
                if saved.startswith("Capture saved to "):
                    path = saved.splitlines()[0].removeprefix("Capture saved to ")
                    await call("capture_file_info", pcap_file=path)
                    os.remove(path)

    print("\nRESULT:", "FAILED " + ", ".join(failures) if failures else "all calls ok")
    return 1 if failures else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap")
    ap.add_argument("--live", action="store_true")
    a = ap.parse_args()
    return asyncio.run(run(a.pcap, a.live))


if __name__ == "__main__":
    raise SystemExit(main())
