"""Report exporters: Markdown, GitHub SARIF 2.1.0, and CycloneDX-style MCP Tool BOM."""

from __future__ import annotations

from typing import Any

from mcpshield.models import ScanReport, Severity


def to_markdown(report: ScanReport) -> str:
    lines = [
        f"# MCPShield Security Report: `{report.target}`",
        "",
        f"- **Risk Score**: `{report.risk_score}/100` | **Grade**: **`{report.grade}`** | **Passed Gate**: `{report.passed}`",
        f"- **Findings**: {report.summary.get('total', 0)} "
        f"(Critical: {report.summary.get('critical', 0)}, High: {report.summary.get('high', 0)}, "
        f"Medium: {report.summary.get('medium', 0)}, Low: {report.summary.get('low', 0)})",
        "",
    ]
    if not report.findings:
        lines.append("No security findings detected.")
        return "\n".join(lines)
    lines.append("| Severity | Rule | Category | Target | Title |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for f in report.findings:
        lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | `{f.category.value}` | `{f.target}` | {f.title} |")
    return "\n".join(lines)


def to_sarif(report: ScanReport) -> dict[str, Any]:
    results = []
    for f in report.findings:
        level = "error" if f.severity in (Severity.CRITICAL, Severity.HIGH) else ("warning" if f.severity == Severity.MEDIUM else "note")
        region = {"startLine": f.line} if f.line else {"startLine": 1}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": f"[{f.category.value}] {f.title}: {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                            "region": region,
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCPShield",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/RanjanTarun27/mcpshield",
                    }
                },
                "results": results,
            }
        ],
    }


def to_tool_bom(servers: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Generate a CycloneDX-inspired Software/Tool Bill of Materials (TBOM) for MCP deployments."""
    components = []
    for server, tools in sorted(servers.items()):
        for t in sorted(tools, key=lambda x: str(x.get("name", ""))):
            schema = t.get("inputSchema") or t.get("input_schema") or {}
            params = list(sorted((schema.get("properties") or {}).keys())) if isinstance(schema, dict) else []
            components.append(
                {
                    "type": "mcp-tool",
                    "group": server,
                    "name": t.get("name", ""),
                    "properties": [{"name": "parameters", "value": ",".join(params)}],
                }
            )
    return {"bomFormat": "CycloneDX-MCP", "specVersion": "1.0", "components": components}
