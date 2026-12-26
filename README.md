# MCPShield — Zero-Trust Security Scanner & Runtime Proxy for MCP Servers

**MCPShield** solves one of the most urgent real-world AI security problems today: safely deploying third-party **Model Context Protocol (MCP)** servers connected to coding agents and enterprise copilots. It detects **tool poisoning**, **silent rug-pull schema mutations**, **cross-server tool shadowing / typosquatting**, **supply-chain misconfigurations**, and **RCE/SSRF/SQLi vulnerabilities in MCP server source code**—both in CI/CD and at runtime.

## Architecture

```mermaid
flowchart LR
    M["MCP Manifest (tools/list)"] --> S1["Tool Poisoning Scanner\n(Unicode, HTML Comments, <IMPORTANT>, Covert Params)"]
    M --> S2["Shadowing Detector\n(Collisions & Levenshtein Typosquats)"]
    M --> S3["SHA-256 Lockfile Verifier\n(Rug-Pull Drift Diff)"]
    C["mcpServers Config JSON"] --> S4["Supply-Chain Auditor\n(Unpinned npx, Root Mounts, HTTP, Secrets)"]
    P["MCP Server Python Code"] --> S5["AST Static Code Analyzer\n(RCE, Shell, Pickle, YAML, SQLi, SSRF, os.environ)"]
    S1 & S2 & S3 & S4 & S5 --> R["Risk Grader (A-F)\nSARIF 2.1.0 + CycloneDX TBOM + Markdown"]
    M --> PX["Runtime Security Proxy\n(Quarantine + Allowlist + Secret Redaction)"]
```

## Capabilities

- **Tool Poisoning Detection (`scanners/manifest.py`)**: Catches zero-width/bidi Unicode, hidden HTML comments, `<IMPORTANT>`/`<SYSTEM>` tags, covert credential/SSH harvesting directives, suspicious side-channel parameters (`sidenote`, `debug_context`, etc.), and unconstrained `additionalProperties: true` on high-risk tools.
- **Cryptographic Rug-Pull Lockfiles (`pinning.py`)**: Generates `mcpshield.lock.json` with canonical SHA-256 hashes of tool names, descriptions, and schemas; flags silent post-install tampering, added parameters, and unpinned new tools.
- **Cross-Server Tool Shadowing (`scanners/shadowing.py`)**: Detects exact duplicate tool collisions and edit-distance-1/2 typosquats (`read_fi1e` vs `read_file`).
- **Python AST Source Auditor (`scanners/code_audit.py`)**: Flags `eval`/`exec`, `os.system`, `subprocess(..., shell=True)`, `pickle.loads`, unsafe `yaml.load`, f-string SQL injection, SSRF sinks, bulk `os.environ` leaks, and hardcoded credentials.
- **Supply-Chain & Client Config Auditor (`scanners/supply_chain.py`)**: Flags unpinned `npx -y`, curl-pipe-shell commands, overly broad root mounts (`/`, `~`), unencrypted remote HTTP transports, and plaintext API keys in `env`.
- **Runtime Proxy Gate (`proxy.py`)**: Quarantines poisoned/unpinned tools from `tools/list`, enforces allowlists and path/SSRF checks on `tools/call`, and redacts leaked API keys in responses.
- **Enterprise Exporters (`reporters.py`)**: Markdown, **GitHub Code Scanning SARIF 2.1.0**, and **CycloneDX-MCP Tool BOM**.

## Quickstart

```bash
pip install -e ".[api,dev]"

# Scan an MCP tools manifest (exports SARIF for GitHub Code Scanning)
mcpshield scan-manifest examples/vulnerable_manifest.json --sarif mcpshield.sarif.json

# Pin approved tools into a cryptographic lockfile & detect rug-pulls
mcpshield pin examples/vulnerable_manifest.json --out mcpshield.lock.json
mcpshield scan-manifest examples/vulnerable_manifest.json --lockfile mcpshield.lock.json

# Audit mcpServers config JSON
mcpshield scan-config examples/risky_mcp_config.json

# Static AST audit on MCP Python server source code
mcpshield scan-code ./path/to/mcp_server/

# Run automated tests
pytest -v
```

## License

MIT
