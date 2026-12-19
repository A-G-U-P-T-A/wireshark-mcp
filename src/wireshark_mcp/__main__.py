"""python -m wireshark_mcp [run|setup|doctor]"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

SKILL_TARGETS = {
    "claude": Path.home() / ".claude" / "skills",
    "cursor": Path.home() / ".cursor" / "skills",
}


def skills_source() -> Path:
    """Bundled skills (wheel) or the repo's skills/ folder (source checkout)."""
    here = Path(__file__).resolve().parent
    for candidate in (here / "skills", here.parents[1] / "skills"):
        if candidate.is_dir():
            return candidate
    raise SystemExit("wireshark-mcp: skills folder not found in this install")


def install_skills(target: str) -> int:
    dest = SKILL_TARGETS.get(target, Path(target).expanduser())
    src = skills_source()
    for skill in sorted(p for p in src.iterdir() if (p / "SKILL.md").is_file()):
        shutil.copytree(skill, dest / skill.name, dirs_exist_ok=True)
        print(f"installed {skill.name} -> {dest / skill.name}")
    print("Restart your agent (Claude Code / Cursor) to pick up the skills.")
    return 0


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "run"

    if cmd in ("-h", "--help", "help"):
        print(
            "Usage:\n"
            "  python -m wireshark_mcp              # run MCP server (preflight required)\n"
            "  python -m wireshark_mcp run          # same\n"
            "  python -m wireshark_mcp setup        # prompt for TShark + write/print config\n"
            "  python -m wireshark_mcp setup --client print|cursor|claude-desktop|...\n"
            "  python -m wireshark_mcp doctor       # print dependency status (exit 0/1)\n"
            "  python -m wireshark_mcp install-skills [claude|cursor|<folder>]\n"
            "                                       # copy agent skills (default: claude)\n"
        )
        raise SystemExit(0)

    if cmd == "setup":
        from wireshark_mcp.preflight import interactive_setup

        client_id = None
        if "--client" in argv:
            i = argv.index("--client")
            if i + 1 < len(argv):
                client_id = argv[i + 1]
        raise SystemExit(interactive_setup(client_id=client_id))

    if cmd == "install-skills":
        raise SystemExit(install_skills(argv[1] if len(argv) > 1 else "claude"))

    if cmd == "doctor":
        from wireshark_mcp.preflight import run_preflight

        report = run_preflight()
        print(report.to_json())
        raise SystemExit(0 if report.ok else 1)

    if cmd == "run":
        argv = argv[1:]

    from wireshark_mcp.preflight import ensure_ready_or_exit
    from wireshark_mcp.server import main as run_server

    ensure_ready_or_exit()
    run_server()


if __name__ == "__main__":
    main()
