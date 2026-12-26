"""Typed data structures for MCP manifests, security findings, and scan reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class ToolDef:
    """Normalized MCP tool definition from tools/list or an offline manifest."""

    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)
    server: str = "default"


@dataclass(frozen=True)
class PromptDef:
    """Normalized MCP prompt definition from prompts/list."""

    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = field(default_factory=list)
    server: str = "default"


@dataclass(frozen=True)
class ResourceDef:
    """Normalized MCP resource definition from resources/list."""

    uri: str
    name: str = ""
    description: str = ""
    mime_type: str = ""
    server: str = "default"


@dataclass
class TransportAuditMeta:
    """Transport-level security observations collected during live probing."""

    transport: str = "manifest"
    target: str = ""
    http_unauthenticated_access: bool = False
    http_plaintext_non_loopback: bool = False
    http_status: int | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class ServerManifest:
    """Complete MCP protocol surface for one or more servers."""

    server_name: str
    server_version: str = ""
    tools: list[ToolDef] = field(default_factory=list)
    prompts: list[PromptDef] = field(default_factory=list)
    resources: list[ResourceDef] = field(default_factory=list)
    transport_meta: TransportAuditMeta = field(default_factory=TransportAuditMeta)


@dataclass(frozen=True)
class Finding:
    """A single deterministic security finding emitted by mcp-vet."""

    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    cwe: str
    subject: str
    location: str
    message: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "subject": self.subject,
            "location": self.location,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class ScanReport:
    """Aggregated result of scanning an MCP server or manifest."""

    target: str
    transport: str
    tool_count: int
    prompt_count: int
    resource_count: int
    findings: list[Finding] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        return counts

    def max_severity(self) -> str | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity

    def exceeds_threshold(self, threshold: str) -> bool:
        min_rank = SEVERITY_ORDER.get(threshold.lower(), 3)
        return any(SEVERITY_ORDER.get(f.severity, 0) >= min_rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "transport": self.transport,
            "summary": {
                "tools": self.tool_count,
                "prompts": self.prompt_count,
                "resources": self.resource_count,
                "findings_total": len(self.findings),
                "by_severity": self.counts_by_severity(),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
