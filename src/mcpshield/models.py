"""Data models for MCPShield findings, lockfiles, drift diffs, and scan reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingCategory(str, Enum):
    TOOL_POISONING = "MCP01:ToolPoisoning"
    RUG_PULL = "MCP02:RugPullDrift"
    TOOL_SHADOWING = "MCP03:ToolShadowing"
    SUPPLY_CHAIN = "MCP04:SupplyChainRisk"
    CODE_VULNERABILITY = "MCP05:CodeVulnerability"
    EXCESSIVE_SCOPE = "MCP06:ExcessiveScope"
    SECRET_EXPOSURE = "MCP07:SecretExposure"


class Finding(BaseModel):
    rule_id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    target: str
    evidence: str = ""
    remediation: str = ""
    line: int | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class PinnedTool(BaseModel):
    server: str
    name: str
    canonical_sha256: str
    description_sha256: str
    schema_sha256: str
    parameter_names: list[str] = Field(default_factory=list)


class Lockfile(BaseModel):
    schema_version: str = "1.0"
    generated_at: str = Field(default_factory=utc_now_iso)
    tools: dict[str, PinnedTool] = Field(default_factory=dict)  # key: "{server}::{name}"


class ScanReport(BaseModel):
    target: str
    risk_score: int = Field(ge=0, le=100)  # 0 = clean, 100 = critical risk
    grade: str  # A | B | C | D | F
    passed: bool
    summary: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    tool_count: int = 0
    generated_at: str = Field(default_factory=utc_now_iso)


def compute_score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    weights = {
        Severity.CRITICAL: 30,
        Severity.HIGH: 18,
        Severity.MEDIUM: 8,
        Severity.LOW: 3,
    }
    raw = sum(weights[f.severity] for f in findings)
    score = min(100, raw)
    if score == 0:
        grade = "A"
    elif score <= 15:
        grade = "B"
    elif score <= 35:
        grade = "C"
    elif score <= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade
