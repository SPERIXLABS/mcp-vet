"""Output formatters: SARIF v2.1.0, 1-page Markdown summary, JSON, and CLI text."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import ScanReport
from .rules import RULE_CATALOG

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SARIF_SCORE = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "info": "1.0",
}


def format_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def format_sarif(report: ScanReport) -> str:
    """Emit GitHub Code Scanning compatible SARIF v2.1.0 JSON."""
    rules_meta = []
    for r in RULE_CATALOG:
        rules_meta.append(
            {
                "id": r["id"],
                "name": r["title"].replace(" ", ""),
                "shortDescription": {"text": r["title"]},
                "fullDescription": {"text": r["summary"]},
                "helpUri": "https://github.com/SPERIXLABS/mcp-vet#rules",
                "properties": {
                    "security-severity": _SARIF_SCORE.get(r["severity"], "5.0"),
                    "tags": ["security", "mcp", r["cwe"]],
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Evidence: {f.evidence}. Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.target},
                        },
                        "logicalLocations": [
                            {
                                "name": f.subject,
                                "fullyQualifiedName": f.location,
                                "kind": "function",
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "evidence": f.evidence,
                },
            }
        )

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SPERIXLABS mcp-vet",
                        "version": __version__,
                        "informationUri": "https://github.com/SPERIXLABS/mcp-vet",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def format_markdown(report: ScanReport) -> str:
    """Emit a crisp 1-page Markdown summary suitable for PR comments & GitHub Step Summary."""
    counts = report.counts_by_severity()
    status = "PASS" if not report.findings else f"FINDINGS DETECTED ({len(report.findings)})"
    lines = [
        f"# SPERIXLABS `mcp-vet` Security Summary — {status}",
        "",
        f"- **Target:** `{report.target}` (`{report.transport}`)",
        f"- **Surface Inspected:** {report.tool_count} tools, {report.prompt_count} prompts, {report.resource_count} resources",
        f"- **Severity Breakdown:** Critical `{counts['critical']}` | High `{counts['high']}` | Medium `{counts['medium']}` | Low `{counts['low']}`",
        "",
    ]

    if not report.findings:
        lines.append("No protocol-level MCP security findings detected.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Rule | Severity | CWE | Subject | Finding |",
            "|---|---|---|---|---|",
        ]
    )
    for f in report.findings:
        msg = f.message.replace("|", "\\|")
        lines.append(f"| `{f.rule_id}` | **{f.severity.upper()}** | `{f.cwe}` | `{f.subject}` | {msg} |")

    lines.extend(["", "## Remediation Notes", ""])
    seen_rules: set[str] = set()
    for f in report.findings:
        if f.rule_id in seen_rules:
            continue
        seen_rules.add(f.rule_id)
        lines.append(f"- **`{f.rule_id}` ({f.title}):** {f.remediation}")

    return "\n".join(lines) + "\n"


def format_text(report: ScanReport) -> str:
    """Emit clean deterministic terminal output."""
    counts = report.counts_by_severity()
    lines = [
        f"SPERIXLABS mcp-vet v{__version__}",
        f"Target:  {report.target} ({report.transport})",
        f"Surface: {report.tool_count} tools, {report.prompt_count} prompts, {report.resource_count} resources",
        f"Counts:  critical={counts['critical']} high={counts['high']} medium={counts['medium']} low={counts['low']} info={counts['info']}",
        "",
    ]
    if not report.findings:
        lines.append("PASS: No MCP security findings detected.")
        return "\n".join(lines) + "\n"

    for f in report.findings:
        lines.append(f"[{f.severity.upper():8s}] {f.rule_id} ({f.cwe}) {f.location}")
        lines.append(f"  Message:     {f.message}")
        lines.append(f"  Evidence:    {f.evidence}")
        lines.append(f"  Remediation: {f.remediation}")
    return "\n".join(lines) + "\n"
