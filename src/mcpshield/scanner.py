"""Unified MCPShield scanner orchestrating manifest, shadowing, rug-pull, config, and AST audits."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from mcpshield.models import Finding, Lockfile, ScanReport, compute_score_and_grade
from mcpshield.pinning import diff_lockfile
from mcpshield.scanners.code_audit import scan_code_directory
from mcpshield.scanners.manifest import scan_tool_manifest
from mcpshield.scanners.shadowing import detect_tool_shadowing
from mcpshield.scanners.supply_chain import scan_mcp_config


class MCPShieldScanner:
    @staticmethod
    def _build_report(target: str, findings: list[Finding], *, tool_count: int = 0, max_risk_score: int = 20) -> ScanReport:
        counts = Counter(f.severity.value for f in findings)
        score, grade = compute_score_and_grade(findings)
        has_critical = counts.get("critical", 0) > 0
        passed = not has_critical and score <= max_risk_score
        return ScanReport(
            target=target,
            risk_score=score,
            grade=grade,
            passed=passed,
            summary={
                "total": len(findings),
                "critical": counts.get("critical", 0),
                "high": counts.get("high", 0),
                "medium": counts.get("medium", 0),
                "low": counts.get("low", 0),
            },
            findings=findings,
            tool_count=tool_count,
        )

    def scan_servers(
        self,
        servers: dict[str, list[dict[str, Any]]],
        *,
        lockfile: Lockfile | None = None,
        target: str = "mcp-manifest",
        max_risk_score: int = 20,
    ) -> ScanReport:
        findings: list[Finding] = []
        total_tools = 0
        for server_name, tools in servers.items():
            total_tools += len(tools)
            findings.extend(scan_tool_manifest(tools, server_name=server_name))
        findings.extend(detect_tool_shadowing(servers))
        if lockfile is not None:
            findings.extend(diff_lockfile(lockfile, servers))
        return self._build_report(target, findings, tool_count=total_tools, max_risk_score=max_risk_score)

    def scan_config(self, config: dict[str, Any], *, target: str = "mcp-config", max_risk_score: int = 20) -> ScanReport:
        findings = scan_mcp_config(config)
        return self._build_report(target, findings, tool_count=len(config.get("mcpServers") or {}), max_risk_score=max_risk_score)

    def scan_code(self, path: str | Path, *, max_risk_score: int = 20) -> ScanReport:
        findings = scan_code_directory(path)
        return self._build_report(str(path), findings, max_risk_score=max_risk_score)
