"""FastAPI microservice for MCPShield security scanning."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel

from mcpshield.models import Lockfile
from mcpshield.pinning import create_lockfile
from mcpshield.scanner import MCPShieldScanner
from mcpshield.scanners.code_audit import scan_python_source

app = FastAPI(title="MCPShield Security API", version="1.0.0")
_scanner = MCPShieldScanner()


class ManifestScanPayload(BaseModel):
    servers: dict[str, list[dict[str, Any]]]
    lockfile: Lockfile | None = None


class SourceScanPayload(BaseModel):
    filename: str = "server.py"
    code: str


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/scan/manifest")
def scan_manifest(payload: ManifestScanPayload) -> dict[str, Any]:
    return _scanner.scan_servers(payload.servers, lockfile=payload.lockfile).model_dump()


@app.post("/v1/pin")
def pin_manifest(payload: ManifestScanPayload) -> dict[str, Any]:
    return create_lockfile(payload.servers).model_dump()


@app.post("/v1/scan/config")
def scan_config(config: dict[str, Any]) -> dict[str, Any]:
    return _scanner.scan_config(config).model_dump()


@app.post("/v1/scan/source")
def scan_source(payload: SourceScanPayload) -> dict[str, Any]:
    findings = scan_python_source(payload.code, filename=payload.filename)
    return _scanner._build_report(payload.filename, findings).model_dump()  # noqa: SLF001
