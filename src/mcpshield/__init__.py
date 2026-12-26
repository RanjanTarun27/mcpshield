"""MCPShield: Zero-Trust Security Scanner, Rug-Pull Pinning & Runtime Proxy for MCP Servers."""

from mcpshield.models import Finding, FindingCategory, Lockfile, ScanReport, Severity
from mcpshield.pinning import create_lockfile, diff_lockfile
from mcpshield.proxy import MCPSecurityProxy
from mcpshield.reporters import to_markdown, to_sarif, to_tool_bom
from mcpshield.scanner import MCPShieldScanner

__all__ = [
    "Finding",
    "FindingCategory",
    "Lockfile",
    "MCPSecurityProxy",
    "MCPShieldScanner",
    "ScanReport",
    "Severity",
    "create_lockfile",
    "diff_lockfile",
    "to_markdown",
    "to_sarif",
    "to_tool_bom",
]
__version__ = "1.0.0"
