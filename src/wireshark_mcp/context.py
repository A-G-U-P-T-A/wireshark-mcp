"""Shared lifespan context for the MCP server."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class PySharkContext:
    """Runtime state shared across tool calls."""

    capture_history: List[Dict[str, Any]] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)


def default_capture_dir() -> str:
    """Where saved captures go: $WIRESHARK_MCP_CAPTURE_DIR or ~/wireshark-mcp-captures.

    Not the working directory: hosts often launch servers from a folder the
    user can't write to (or can't find).
    """
    raw = os.environ.get("WIRESHARK_MCP_CAPTURE_DIR")
    return os.path.abspath(os.path.expanduser(raw or "~/wireshark-mcp-captures"))


def default_config(capture_dir: str | None = None) -> Dict[str, Any]:
    """Build default server configuration."""
    from wireshark_mcp import __version__
    from wireshark_mcp.preflight import resolve_tshark

    tshark = resolve_tshark()
    return {
        "default_timeout": 30,
        "capture_dir": capture_dir or default_capture_dir(),
        "tshark_path": str(tshark) if tshark else None,
        "allow_simulation": False,
        "package_version": __version__,
    }
