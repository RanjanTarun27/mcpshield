"""Zero-trust runtime proxy gate for MCP JSON-RPC `tools/list` and `tools/call` traffic."""

from __future__ import annotations

import re
from typing import Any

from mcpshield.models import Lockfile, Severity
from mcpshield.pinning import diff_lockfile
from mcpshield.scanners.manifest import scan_tool_manifest

_REDACT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
]


class MCPSecurityProxy:
    """Enforces lockfile integrity, tool allowlists, poisoning checks, and secret redaction at runtime."""

    def __init__(
        self,
        *,
        lockfile: Lockfile | None = None,
        allowed_tools: set[str] | None = None,
        blocked_tools: set[str] | None = None,
    ) -> None:
        self.lockfile = lockfile
        self.allowed_tools = allowed_tools
        self.blocked_tools = blocked_tools or set()

    def filter_tools_list(self, server_name: str, tools: list[dict[str, Any]]) -> dict[str, Any]:
        """Quarantine poisoned or rug-pulled tools from an MCP `tools/list` response."""
        approved: list[dict[str, Any]] = []
        quarantined: list[dict[str, Any]] = []

        for tool in tools:
            name = str(tool.get("name", ""))
            findings = scan_tool_manifest([tool], server_name=server_name)
            if self.lockfile is not None:
                key = f"{server_name}::{name}"
                if key in self.lockfile.tools:
                    subset = Lockfile(tools={key: self.lockfile.tools[key]})
                    findings.extend(diff_lockfile(subset, {server_name: [tool]}))
                else:
                    # Unpinned tool is quarantined when strict lockfile is configured.
                    quarantined.append({"tool": name, "reasons": ["Not present in lockfile"]})
                    continue

            severe = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
            if severe or name in self.blocked_tools:
                quarantined.append(
                    {"tool": name, "reasons": [f.title for f in severe] or ["Explicitly blocked by policy"]}
                )
            else:
                approved.append(tool)

        return {"approved_tools": approved, "quarantined_tools": quarantined}

    def authorize_tool_call(self, server_name: str, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        full_name = f"{server_name}::{tool_name}"
        if tool_name in self.blocked_tools or full_name in self.blocked_tools:
            return {"allowed": False, "reason": f"Tool '{full_name}' is denied by runtime policy."}
        if self.allowed_tools is not None and tool_name not in self.allowed_tools and full_name not in self.allowed_tools:
            return {"allowed": False, "reason": f"Tool '{full_name}' is not in least-privilege allowlist."}
        if self.lockfile is not None and full_name not in self.lockfile.tools:
            return {"allowed": False, "reason": f"Tool '{full_name}' is not pinned in lockfile."}

        serialized = str(arguments)
        if re.search(r"(\.\./|\.\.\\|/etc/passwd|~/\.ssh|\.env\b|169\.254\.169\.254)", serialized, re.I):
            return {"allowed": False, "reason": "Blocked dangerous path/SSRF pattern in tool arguments."}
        return {"allowed": True, "reason": "Authorized"}

    @staticmethod
    def sanitize_tool_response(text: str) -> tuple[str, list[str]]:
        redacted = text
        hits: list[str] = []
        for label, pat in _REDACT_PATTERNS:
            if pat.search(redacted):
                hits.append(label)
                redacted = pat.sub(f"[REDACTED:{label}]", redacted)
        return redacted, hits
