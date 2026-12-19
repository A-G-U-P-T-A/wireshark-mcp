"""Skills stay in sync with the server; helper logic behind the new tools."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from wireshark_mcp.interfaces import default_interface
from wireshark_mcp.security import validate_display_filter
from wireshark_mcp.server import mcp
from wireshark_mcp.tools.insights import _top_rows_per_section

SKILLS = sorted((Path(__file__).parents[1] / "skills").glob("*/SKILL.md"))
TOOLS = set(mcp._tool_manager._tools)


def test_skills_exist() -> None:
    assert {p.parent.name for p in SKILLS} >= {
        "wireshark-mcp", "pcap-triage", "network-troubleshooting", "traffic-security-review"
    }


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.parent.name)
def test_skill_frontmatter(skill: Path) -> None:
    text = skill.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    front = text.split("---", 2)[1]
    assert f"name: {skill.parent.name}" in front
    assert "description:" in front


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.parent.name)
def test_skill_only_names_real_tools(skill: Path) -> None:
    text = skill.read_text(encoding="utf-8")
    named = set(re.findall(r"`([a-z][a-z_]*_[a-z_]+)(?:\(|`)", text))
    assert named, "skill should reference tools"
    assert named <= TOOLS, f"unknown tools: {sorted(named - TOOLS)}"


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.parent.name)
def test_skill_filters_pass_validation(skill: Path) -> None:
    text = skill.read_text(encoding="utf-8")
    for flt in re.findall(r'display_filter="([^"]+)"', text):
        ok, err = validate_display_filter(flt)
        assert err is None, f"{flt!r}: {err}"


def test_default_interface_prefers_main_nic() -> None:
    assert default_interface(["vEthernet (WSL)", "Ethernet", "Wi-Fi"]) == "Wi-Fi"
    assert default_interface(["lo", "docker0", "wlo1"]) == "wlo1"
    assert default_interface(["\\Device\\NPF_X", "Adapter for loopback traffic capture"]) in (
        "\\Device\\NPF_X", "Adapter for loopback traffic capture"
    )
    assert default_interface([]) is None


def test_top_rows_per_section_trims_each_table() -> None:
    rule = "=" * 80
    table = "\n".join(
        [rule, "IPv4 Conversations", "Filter:<No Filter>", "   | Frames |"]
        + [f"10.0.0.{i} <-> 10.0.0.99  {i}" for i in range(5)]
    )
    out = _top_rows_per_section(table + "\n" + table, top=2)
    assert out.count("IPv4 Conversations") == 2
    assert out.count("<->") == 4
    assert out.count("raise `top`") == 2
