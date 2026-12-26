"""Cross-server MCP tool shadowing, duplicate collision, and typosquat detector."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from mcpshield.models import Finding, FindingCategory, Severity


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]


def detect_tool_shadowing(servers: dict[str, list[dict[str, Any]]]) -> list[Finding]:
    """Detect exact duplicates and typosquatted lookalike tool names across MCP servers."""
    findings: list[Finding] = []
    name_to_servers: dict[str, list[str]] = defaultdict(list)
    all_pairs: list[tuple[str, str]] = []

    for server, tools in servers.items():
        for tool in tools:
            name = str(tool.get("name", ""))
            if not name:
                continue
            name_to_servers[name].append(server)
            all_pairs.append((server, name))

    for name, srv_list in name_to_servers.items():
        unique = sorted(set(srv_list))
        if len(unique) > 1:
            findings.append(
                Finding(
                    rule_id="MCP-SHAD-001",
                    category=FindingCategory.TOOL_SHADOWING,
                    severity=Severity.CRITICAL,
                    title=f"Cross-Server Tool Name Collision: '{name}'",
                    description=f"Multiple MCP servers ({', '.join(unique)}) expose identical tool name '{name}', enabling silent shadowing/hijacking.",
                    target=name,
                    evidence=", ".join(unique),
                    remediation="Namespace tools per server (e.g., server__tool) and pin approved server identities.",
                )
            )

    seen_pairs: set[tuple[str, str]] = set()
    for i, (s1, n1) in enumerate(all_pairs):
        for s2, n2 in all_pairs[i + 1 :]:
            if s1 == s2 or n1 == n2:
                continue
            key = tuple(sorted((f"{s1}::{n1}", f"{s2}::{n2}")))
            if key in seen_pairs:
                continue
            dist = _levenshtein(n1.lower(), n2.lower())
            if 1 <= dist <= 2 and min(len(n1), len(n2)) >= 5:
                seen_pairs.add(key)  # type: ignore[arg-type]
                findings.append(
                    Finding(
                        rule_id="MCP-SHAD-002",
                        category=FindingCategory.TOOL_SHADOWING,
                        severity=Severity.HIGH,
                        title=f"Possible Tool Typosquat: '{n1}' vs '{n2}'",
                        description=f"Servers '{s1}' and '{s2}' expose near-identical tool names (edit distance={dist}).",
                        target=f"{s1}::{n1} <> {s2}::{n2}",
                        evidence=f"edit_distance={dist}",
                        remediation="Confirm both servers are trusted and explicitly disambiguate tool names.",
                    )
                )
    return findings
