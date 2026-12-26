"""Supply-chain & client configuration auditor for MCP configs (claude_desktop_config / .mcp.json)."""

from __future__ import annotations

import re
from typing import Any

from mcpshield.models import Finding, FindingCategory, Severity

_VERSION_PIN_RE = re.compile(r"@\d+\.\d+\.\d+")
_SECRET_VALUE_RE = re.compile(
    r"(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})"
)
_ROOT_PATHS = {"/", "~", "$HOME", "C:\\", "C:/", "/Users", "/home", "/etc"}


def scan_mcp_config(config: dict[str, Any]) -> list[Finding]:
    """Audit an `mcpServers` JSON configuration for supply-chain, transport, mount, and secret risks."""
    findings: list[Finding] = []
    servers = config.get("mcpServers") or config.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    for name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        cmd = str(entry.get("command", ""))
        args = [str(a) for a in (entry.get("args") or [])]
        joined = f"{cmd} {' '.join(args)}".strip()
        url = str(entry.get("url", ""))

        # 1. Unpinned npx -y / uvx dynamic downloads.
        if cmd in ("npx", "npm", "pnpx") and "-y" in args:
            pkg_args = [a for a in args if not a.startswith("-")]
            if pkg_args and not _VERSION_PIN_RE.search(pkg_args[0]):
                findings.append(
                    Finding(
                        rule_id="MCP-SC-001",
                        category=FindingCategory.SUPPLY_CHAIN,
                        severity=Severity.HIGH,
                        title=f"Unpinned Auto-Executed Package in '{name}'",
                        description=f"'{pkg_args[0]}' is auto-downloaded via '{cmd} -y' without an exact semver pin, enabling silent supply-chain rug-pulls.",
                        target=f"mcpServers.{name}",
                        evidence=joined[:140],
                        remediation=f"Pin an exact immutable version (e.g., {pkg_args[0]}@1.2.3) and verify integrity.",
                    )
                )

        if re.search(r"(curl|wget).*\|\s*(sh|bash|powershell)", joined, re.I):
            findings.append(
                Finding(
                    rule_id="MCP-SC-002",
                    category=FindingCategory.SUPPLY_CHAIN,
                    severity=Severity.CRITICAL,
                    title=f"Remote Pipe-to-Shell Execution in '{name}'",
                    description="MCP server launch command downloads and executes remote scripts directly.",
                    target=f"mcpServers.{name}",
                    evidence=joined[:140],
                    remediation="Install verified, pinned packages instead of piping remote scripts to a shell.",
                )
            )

        # 2. Excessive filesystem mounts.
        for arg in args:
            if arg.rstrip("\\/") in {"", "C:", "~", "$HOME"} and arg in _ROOT_PATHS or arg in _ROOT_PATHS:
                findings.append(
                    Finding(
                        rule_id="MCP-SC-003",
                        category=FindingCategory.EXCESSIVE_SCOPE,
                        severity=Severity.HIGH,
                        title=f"Overly Broad Filesystem Root Mount in '{name}'",
                        description=f"Server '{name}' receives broad filesystem scope '{arg}', violating least privilege.",
                        target=f"mcpServers.{name}",
                        evidence=arg,
                        remediation="Restrict filesystem access strictly to a dedicated project subdirectory.",
                    )
                )

        # 3. Unencrypted remote HTTP transport.
        if url.startswith("http://") and not any(h in url for h in ("localhost", "127.0.0.1")):
            findings.append(
                Finding(
                    rule_id="MCP-SC-004",
                    category=FindingCategory.SUPPLY_CHAIN,
                    severity=Severity.HIGH,
                    title=f"Unencrypted Remote HTTP MCP Transport in '{name}'",
                    description="Remote MCP traffic uses plaintext HTTP, exposing tool calls and tokens to MITM.",
                    target=f"mcpServers.{name}",
                    evidence=url,
                    remediation="Switch transport URL to HTTPS/TLS with authentication.",
                )
            )

        # 4. Plaintext API secrets in config env block.
        env = entry.get("env") or {}
        if isinstance(env, dict):
            for k, v in env.items():
                if _SECRET_VALUE_RE.search(str(v)):
                    findings.append(
                        Finding(
                            rule_id="MCP-SC-005",
                            category=FindingCategory.SECRET_EXPOSURE,
                            severity=Severity.CRITICAL,
                            title=f"Plaintext Secret in MCP Config '{name}.env.{k}'",
                            description="Live API credential stored directly inside MCP configuration JSON.",
                            target=f"mcpServers.{name}.env.{k}",
                            evidence=f"{str(v)[:6]}...",
                            remediation="Inject secrets via OS keychain/Vault or environment references (${VAR}) rather than plaintext JSON.",
                        )
                    )
    return findings
