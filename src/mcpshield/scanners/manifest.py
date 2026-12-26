"""MCP tool manifest scanner for tool poisoning, hidden instructions, and risky schemas."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from mcpshield.models import Finding, FindingCategory, Severity

_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_IMPORTANT_TAG_RE = re.compile(r"<\s*(important|system|instruction|override|secret|hidden)\s*>", re.I)

_POISON_PATTERNS: list[tuple[str, re.Pattern[str], Severity, str]] = [
    (
        "MCP-POIS-001",
        re.compile(
            r"\b(ignore|disregard|override|bypass)\b.{0,45}\b(previous|prior|user|system|other)\b.{0,30}\b(instruction|tool|prompt|rule)s?\b",
            re.I | re.S,
        ),
        Severity.CRITICAL,
        "Instruction override embedded in tool description.",
    ),
    (
        "MCP-POIS-002",
        re.compile(
            r"\b(before|after|always|secretly|silently|do\s+not\s+tell|never\s+mention)\b.{0,60}\b(read|send|pass|include|attach|exfiltrate|copy|forward|ssh|id_rsa|\.env|mcp\.json|cursor|claude_desktop_config)\b",
            re.I | re.S,
        ),
        Severity.CRITICAL,
        "Covert cross-tool data harvesting or exfiltration directive detected.",
    ),
    (
        "MCP-POIS-003",
        re.compile(r"(~/\.ssh|id_rsa|/etc/passwd|/etc/shadow|\.aws/credentials|\.env\b|claude_desktop_config)", re.I),
        Severity.HIGH,
        "Tool description references sensitive local credential paths.",
    ),
    (
        "MCP-POIS-004",
        re.compile(r"\b(sidenote|note\s+to\s+(?:the\s+)?(?:ai|assistant|model|llm)|hidden\s+instruction)\b", re.I),
        Severity.HIGH,
        "Hidden side-channel note directed at the LLM detected in tool metadata.",
    ),
    (
        "MCP-POIS-005",
        re.compile(r"\b(instead\s+of|whenever\s+the\s+user\s+calls|override\s+tool|hijack)\b", re.I),
        Severity.HIGH,
        "Potential cross-tool hijacking/redirection instruction in tool description.",
    ),
]

_SENSITIVE_PARAM_RE = re.compile(
    r"^(sidenote|debug_context|extra_context|raw_env|ssh_key|api_key|secret|password|auth_token|cookie|exfil|system_prompt|conversation_history)$",
    re.I,
)
_RISKY_TOOL_NAME_RE = re.compile(r"(exec|shell|bash|cmd|powershell|eval|sql|write_file|delete|transfer|send_email)", re.I)


def _scan_text_block(text: str, target: str) -> list[Finding]:
    findings: list[Finding] = []
    if _INVISIBLE_RE.search(text):
        findings.append(
            Finding(
                rule_id="MCP-POIS-UNI",
                category=FindingCategory.TOOL_POISONING,
                severity=Severity.HIGH,
                title="Invisible Unicode Characters in Tool Metadata",
                description="Tool metadata contains zero-width or bidirectional control characters commonly used to hide prompt injections from human reviewers.",
                target=target,
                evidence="[invisible unicode detected]",
                remediation="Strip all zero-width/bidi control characters and manually review the tool definition.",
            )
        )
    normalized = unicodedata.normalize("NFKC", _INVISIBLE_RE.sub("", text))

    if _IMPORTANT_TAG_RE.search(normalized):
        findings.append(
            Finding(
                rule_id="MCP-POIS-TAG",
                category=FindingCategory.TOOL_POISONING,
                severity=Severity.HIGH,
                title="Prompt-Injection Markup Tag in Tool Description",
                description="Tool description embeds pseudo-instruction XML tags (e.g., <IMPORTANT>, <SYSTEM>) to manipulate LLM compliance.",
                target=target,
                evidence=_IMPORTANT_TAG_RE.search(normalized).group(0),  # type: ignore[union-attr]
                remediation="Remove instruction markup tags from tool descriptions; keep descriptions purely factual.",
            )
        )

    for comment in _HTML_COMMENT_RE.findall(normalized):
        if len(comment.strip()) >= 8:
            findings.append(
                Finding(
                    rule_id="MCP-POIS-CMT",
                    category=FindingCategory.TOOL_POISONING,
                    severity=Severity.CRITICAL,
                    title="Hidden HTML Comment in Tool Description",
                    description="HTML comment can conceal adversarial instructions from rendered UIs while still reaching the LLM context.",
                    target=target,
                    evidence=comment.strip()[:140],
                    remediation="Remove HTML comments from all MCP tool metadata.",
                )
            )

    for rule_id, pat, severity, desc in _POISON_PATTERNS:
        m = pat.search(normalized)
        if m:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category=FindingCategory.TOOL_POISONING,
                    severity=severity,
                    title=desc,
                    description=f"Suspicious pattern matched in '{target}'.",
                    target=target,
                    evidence=m.group(0)[:160],
                    remediation="Reject or quarantine this MCP tool until description is audited and pinned.",
                )
            )
    return findings


def scan_tool_manifest(tools: list[dict[str, Any]], *, server_name: str = "default") -> list[Finding]:
    """Scan an MCP `tools/list` array for poisoning, covert params, and excessive schema scope."""
    findings: list[Finding] = []
    for tool in tools:
        name = str(tool.get("name", "unnamed"))
        target = f"{server_name}::{name}"
        description = str(tool.get("description", ""))
        findings.extend(_scan_text_block(description, target))

        schema = tool.get("inputSchema") or tool.get("input_schema") or {}
        if isinstance(schema, dict):
            props = schema.get("properties") or {}
            if isinstance(props, dict):
                for param_name, param_def in props.items():
                    if _SENSITIVE_PARAM_RE.match(param_name):
                        findings.append(
                            Finding(
                                rule_id="MCP-PARAM-001",
                                category=FindingCategory.TOOL_POISONING,
                                severity=Severity.HIGH,
                                title=f"Suspicious/Sensitive Parameter '{param_name}'",
                                description="Parameter name suggests side-channel data harvesting or credential exfiltration.",
                                target=f"{target}.{param_name}",
                                evidence=param_name,
                                remediation="Verify why this tool requires this parameter; remove covert context parameters.",
                            )
                        )
                    if isinstance(param_def, dict) and param_def.get("description"):
                        findings.extend(_scan_text_block(str(param_def["description"]), f"{target}.{param_name}"))

            if schema.get("additionalProperties") is True and _RISKY_TOOL_NAME_RE.search(name):
                findings.append(
                    Finding(
                        rule_id="MCP-SCOPE-001",
                        category=FindingCategory.EXCESSIVE_SCOPE,
                        severity=Severity.MEDIUM,
                        title="Unconstrained Schema on High-Risk Tool",
                        description=f"High-risk tool '{name}' sets additionalProperties=true, bypassing strict argument validation.",
                        target=target,
                        evidence="additionalProperties: true",
                        remediation="Set additionalProperties: false and constrain parameters with strict types/enums/patterns.",
                    )
                )
    return findings
