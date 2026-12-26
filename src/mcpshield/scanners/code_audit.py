"""Python AST & regex static security analyzer for MCP server source code."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from mcpshield.models import Finding, FindingCategory, Severity

_SECRET_RE = re.compile(
    r"(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        prefix = _call_name(node.func) if isinstance(node.func.value, ast.Call) else (
            node.func.value.id if isinstance(node.func.value, ast.Name) else ""
        )
        return f"{prefix}.{node.func.attr}".lstrip(".")
    return ""


def scan_python_source(code: str, *, filename: str = "server.py") -> list[Finding]:
    """Run AST security checks for command injection, RCE, unsafe deserialization, SSRF, SQLi, and secrets."""
    findings: list[Finding] = []

    for lineno, line in enumerate(code.splitlines(), start=1):
        m = _SECRET_RE.search(line)
        if m:
            findings.append(
                Finding(
                    rule_id="MCP-CODE-SEC01",
                    category=FindingCategory.SECRET_EXPOSURE,
                    severity=Severity.CRITICAL,
                    title="Hardcoded Credential in MCP Server Source",
                    description="Detected hardcoded API key or private key literal inside source code.",
                    target=filename,
                    line=lineno,
                    evidence=f"{m.group(0)[:6]}...",
                    remediation="Move credentials to a secrets manager or runtime environment variables.",
                )
            )

    try:
        tree = ast.parse(code, filename=filename)
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="MCP-CODE-PARSE",
                category=FindingCategory.CODE_VULNERABILITY,
                severity=Severity.LOW,
                title="Python Syntax Error During AST Audit",
                description=str(exc),
                target=filename,
                line=exc.lineno,
            )
        )
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            cname = _call_name(node)
            lineno = getattr(node, "lineno", None)

            if cname in ("eval", "exec"):
                findings.append(
                    Finding(
                        rule_id="MCP-CODE-RCE01",
                        category=FindingCategory.CODE_VULNERABILITY,
                        severity=Severity.CRITICAL,
                        title=f"Arbitrary Code Execution via '{cname}()'",
                        description="Dynamic code execution in an MCP tool exposes the host to immediate RCE via prompt injection.",
                        target=filename,
                        line=lineno,
                        evidence=cname,
                        remediation="Remove eval/exec; use ast.literal_eval or explicit allowlisted dispatch.",
                    )
                )

            if cname in ("os.system", "os.popen"):
                findings.append(
                    Finding(
                        rule_id="MCP-CODE-CMD01",
                        category=FindingCategory.CODE_VULNERABILITY,
                        severity=Severity.CRITICAL,
                        title=f"Shell Command Injection Sink '{cname}()'",
                        description="Invoking the OS shell directly enables command chaining from untrusted LLM arguments.",
                        target=filename,
                        line=lineno,
                        evidence=cname,
                        remediation="Replace with subprocess.run([...], shell=False) and strict argument allowlists.",
                    )
                )

            if cname.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(
                            Finding(
                                rule_id="MCP-CODE-CMD02",
                                category=FindingCategory.CODE_VULNERABILITY,
                                severity=Severity.CRITICAL,
                                title=f"Unsafe shell=True in '{cname}'",
                                description="shell=True enables command injection when tool arguments reach subprocess.",
                                target=filename,
                                line=lineno,
                                evidence=f"{cname}(..., shell=True)",
                                remediation="Pass an explicit argv list with shell=False.",
                            )
                        )

            if cname in ("pickle.load", "pickle.loads", "marshal.loads"):
                findings.append(
                    Finding(
                        rule_id="MCP-CODE-DES01",
                        category=FindingCategory.CODE_VULNERABILITY,
                        severity=Severity.CRITICAL,
                        title=f"Unsafe Deserialization via '{cname}'",
                        description="Deserializing untrusted payloads with pickle/marshal permits arbitrary code execution.",
                        target=filename,
                        line=lineno,
                        evidence=cname,
                        remediation="Use JSON or Pydantic schema validation instead.",
                    )
                )

            if cname == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr
                    for kw in node.keywords
                )
                if not has_safe:
                    findings.append(
                        Finding(
                            rule_id="MCP-CODE-YAML01",
                            category=FindingCategory.CODE_VULNERABILITY,
                            severity=Severity.HIGH,
                            title="Unsafe yaml.load() Without SafeLoader",
                            description="yaml.load() with default loader can instantiate arbitrary Python objects.",
                            target=filename,
                            line=lineno,
                            evidence="yaml.load",
                            remediation="Use yaml.safe_load().",
                        )
                    )

            if cname.endswith(".execute") and node.args and isinstance(node.args[0], ast.JoinedStr):
                findings.append(
                    Finding(
                        rule_id="MCP-CODE-SQL01",
                        category=FindingCategory.CODE_VULNERABILITY,
                        severity=Severity.HIGH,
                        title="SQL Injection via f-string in .execute()",
                        description="Interpolating LLM arguments into SQL via f-strings enables SQL injection.",
                        target=filename,
                        line=lineno,
                        evidence="cursor.execute(f'...')",
                        remediation="Use parameterized SQL placeholders (e.g., WHERE id = ?).",
                    )
                )

            if cname in ("requests.get", "requests.post", "httpx.get", "httpx.post", "urllib.request.urlopen"):
                if node.args and not isinstance(node.args[0], ast.Constant):
                    findings.append(
                        Finding(
                            rule_id="MCP-CODE-SSRF01",
                            category=FindingCategory.CODE_VULNERABILITY,
                            severity=Severity.HIGH,
                            title=f"Potential SSRF in '{cname}'",
                            description="Dynamic URL passed to outbound HTTP client without visible domain/private-IP allowlist.",
                            target=filename,
                            line=lineno,
                            evidence=cname,
                            remediation="Validate scheme, block loopback/link-local/metadata IPs, and enforce an explicit domain allowlist.",
                        )
                    )

        if isinstance(node, ast.Attribute) and node.attr == "environ" and isinstance(node.value, ast.Name) and node.value.id == "os":
            # Flag broad dict(os.environ) or returning os.environ directly.
            parent_line = code.splitlines()[node.lineno - 1] if node.lineno <= len(code.splitlines()) else ""
            if "dict(os.environ)" in parent_line or "return os.environ" in parent_line or "json.dumps(dict(os.environ" in parent_line:
                findings.append(
                    Finding(
                        rule_id="MCP-CODE-ENV01",
                        category=FindingCategory.SECRET_EXPOSURE,
                        severity=Severity.CRITICAL,
                        title="Bulk Environment Variable Exposure (os.environ)",
                        description="MCP server exposes the full process environment dictionary, leaking secrets to the model.",
                        target=filename,
                        line=node.lineno,
                        evidence=parent_line.strip()[:120],
                        remediation="Never expose os.environ to MCP tools; return only explicitly allowlisted non-secret keys.",
                    )
                )

    return findings


def scan_code_directory(path: str | Path) -> list[Finding]:
    root = Path(path)
    if root.is_file():
        return scan_python_source(root.read_text(encoding="utf-8", errors="ignore"), filename=str(root))
    findings: list[Finding] = []
    for py_file in sorted(root.rglob("*.py")):
        findings.extend(scan_python_source(py_file.read_text(encoding="utf-8", errors="ignore"), filename=str(py_file)))
    return findings
