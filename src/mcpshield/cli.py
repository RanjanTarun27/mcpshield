"""Command-line interface for MCPShield."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from mcpshield.pinning import create_lockfile, load_lockfile, save_lockfile
from mcpshield.reporters import to_markdown, to_sarif
from mcpshield.scanner import MCPShieldScanner


def _load_servers(path: str | Path) -> dict[str, list[dict[str, Any]]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return {"default": data}
    if "tools" in data and isinstance(data["tools"], list):
        return {str(data.get("server", "default")): data["tools"]}
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpshield", description="Zero-trust security scanner for MCP servers.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_man = sub.add_parser("scan-manifest", help="Scan MCP tools manifest JSON.")
    p_man.add_argument("manifest")
    p_man.add_argument("--lockfile", default=None)
    p_man.add_argument("--sarif", default=None)
    p_man.add_argument("--markdown", default=None)

    p_cfg = sub.add_parser("scan-config", help="Audit mcpServers JSON config.")
    p_cfg.add_argument("config")
    p_cfg.add_argument("--sarif", default=None)

    p_code = sub.add_parser("scan-code", help="AST static audit on MCP Python server code.")
    p_code.add_argument("path")
    p_code.add_argument("--sarif", default=None)

    p_pin = sub.add_parser("pin", help="Generate cryptographic SHA-256 lockfile for MCP tools.")
    p_pin.add_argument("manifest")
    p_pin.add_argument("--out", default="mcpshield.lock.json")

    args = parser.parse_args(argv)
    scanner = MCPShieldScanner()

    if args.command == "pin":
        lock = create_lockfile(_load_servers(args.manifest))
        save_lockfile(lock, args.out)
        print(f"Pinned {len(lock.tools)} tool(s) to {args.out}")
        return 0

    if args.command == "scan-manifest":
        lock = load_lockfile(args.lockfile) if args.lockfile else None
        report = scanner.scan_servers(_load_servers(args.manifest), lockfile=lock, target=args.manifest)
    elif args.command == "scan-config":
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
        report = scanner.scan_config(cfg, target=args.config)
    else:
        report = scanner.scan_code(args.path)

    if getattr(args, "sarif", None):
        Path(args.sarif).write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")
    if getattr(args, "markdown", None):
        Path(args.markdown).write_text(to_markdown(report), encoding="utf-8")

    print(to_markdown(report))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
