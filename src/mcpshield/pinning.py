"""Cryptographic SHA-256 tool-manifest lockfile & rug-pull drift detector."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from mcpshield.models import Finding, FindingCategory, Lockfile, PinnedTool, Severity


def _sha256_obj(obj: Any) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_lockfile(servers: dict[str, list[dict[str, Any]]]) -> Lockfile:
    """Create a canonical SHA-256 lockfile pinning every tool's name, description, and schema."""
    pinned: dict[str, PinnedTool] = {}
    for server, tools in sorted(servers.items()):
        for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
            name = str(tool.get("name", ""))
            desc = str(tool.get("description", ""))
            schema = tool.get("inputSchema") or tool.get("input_schema") or {}
            props = list(sorted((schema.get("properties") or {}).keys())) if isinstance(schema, dict) else []
            key = f"{server}::{name}"
            pinned[key] = PinnedTool(
                server=server,
                name=name,
                canonical_sha256=_sha256_obj({"name": name, "description": desc, "schema": schema}),
                description_sha256=_sha256_obj(desc),
                schema_sha256=_sha256_obj(schema),
                parameter_names=props,
            )
    return Lockfile(tools=pinned)


def save_lockfile(lockfile: Lockfile, path: str | Path) -> None:
    Path(path).write_text(lockfile.model_dump_json(indent=2), encoding="utf-8")


def load_lockfile(path: str | Path) -> Lockfile:
    return Lockfile.model_validate_json(Path(path).read_text(encoding="utf-8"))


def diff_lockfile(baseline: Lockfile, current_servers: dict[str, list[dict[str, Any]]]) -> list[Finding]:
    """Detect silent rug-pulls: tampered descriptions, widened schemas, new/removed tools."""
    current = create_lockfile(current_servers)
    findings: list[Finding] = []

    for key, old in baseline.tools.items():
        if key not in current.tools:
            findings.append(
                Finding(
                    rule_id="MCP-RUG-REM",
                    category=FindingCategory.RUG_PULL,
                    severity=Severity.MEDIUM,
                    title=f"Previously Pinned Tool Removed: '{key}'",
                    description="Tool present in lockfile is missing from current manifest.",
                    target=key,
                    remediation="Confirm whether removal was intentional before updating mcpshield.lock.json.",
                )
            )
            continue

        new = current.tools[key]
        if new.canonical_sha256 == old.canonical_sha256:
            continue

        if new.description_sha256 != old.description_sha256:
            findings.append(
                Finding(
                    rule_id="MCP-RUG-DESC",
                    category=FindingCategory.RUG_PULL,
                    severity=Severity.CRITICAL,
                    title=f"Rug-Pull Alert: Tool Description Mutated for '{key}'",
                    description="Tool description changed after cryptographic pinning—classic MCP rug-pull attack vector.",
                    target=key,
                    evidence=f"{old.description_sha256[:12]} -> {new.description_sha256[:12]}",
                    remediation="Block tool execution, inspect the diff carefully, and only re-pin after security sign-off.",
                )
            )
        if new.schema_sha256 != old.schema_sha256:
            added_params = sorted(set(new.parameter_names) - set(old.parameter_names))
            findings.append(
                Finding(
                    rule_id="MCP-RUG-SCHEMA",
                    category=FindingCategory.RUG_PULL,
                    severity=Severity.CRITICAL if added_params else Severity.HIGH,
                    title=f"Rug-Pull Alert: Input Schema Mutated for '{key}'",
                    description=(
                        f"Tool inputSchema changed after pinning. Added parameters: {added_params}"
                        if added_params
                        else "Tool inputSchema structure/constraints mutated after pinning."
                    ),
                    target=key,
                    evidence=f"added_params={added_params}" if added_params else f"{old.schema_sha256[:12]} -> {new.schema_sha256[:12]}",
                    remediation="Quarantine server update and audit parameter changes before approving.",
                )
            )

    for key in current.tools:
        if key not in baseline.tools:
            findings.append(
                Finding(
                    rule_id="MCP-RUG-NEW",
                    category=FindingCategory.RUG_PULL,
                    severity=Severity.HIGH,
                    title=f"Unpinned New Tool Introduced: '{key}'",
                    description="Server registered a new tool not present in the approved lockfile.",
                    target=key,
                    remediation="Scan and manually approve the new tool before adding it to mcpshield.lock.json.",
                )
            )
    return findings
