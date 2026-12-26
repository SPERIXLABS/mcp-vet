"""Canonical SHA-256 `mcp-vet.lock` schema pinner and rug-pull verifier (MV007)."""

from __future__ import annotations

import hashlib
import json
import pathlib
from datetime import datetime, timezone
from typing import Any

from .models import Finding, ServerManifest, ToolDef

LOCKFILE_SCHEMA_VERSION = "1.0"


def canonical_tool_payload(tool: ToolDef) -> dict[str, Any]:
    """Return a deterministic canonical representation of an MCP tool."""
    return {
        "name": tool.name,
        "server": tool.server,
        "description": tool.description,
        "inputSchema": tool.input_schema,
        "annotations": tool.annotations,
    }


def tool_sha256(tool: ToolDef) -> str:
    """Compute canonical SHA-256 hex digest of a tool's description, schema, and annotations."""
    blob = json.dumps(canonical_tool_payload(tool), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def build_lockfile(manifest: ServerManifest) -> dict[str, Any]:
    """Build a canonical `mcp-vet.lock` dictionary for a manifest."""
    entries: dict[str, dict[str, Any]] = {}
    for tool in sorted(manifest.tools, key=lambda t: (t.server, t.name)):
        key = f"{tool.server}:{tool.name}"
        entries[key] = {
            "server": tool.server,
            "name": tool.name,
            "sha256": tool_sha256(tool),
            "description_sha256": hashlib.sha256(tool.description.encode("utf-8")).hexdigest(),
            "schema_sha256": hashlib.sha256(
                json.dumps(tool.input_schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            ).hexdigest(),
        }
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "server_name": manifest.server_name,
        "server_version": manifest.server_version,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_count": len(entries),
        "tools": entries,
    }


def write_lockfile(manifest: ServerManifest, path: str | pathlib.Path) -> dict[str, Any]:
    """Write canonical `mcp-vet.lock` JSON to disk."""
    lock = build_lockfile(manifest)
    p = pathlib.Path(path)
    p.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return lock


def verify_against_lockfile(manifest: ServerManifest, lock_path: str | pathlib.Path) -> list[Finding]:
    """Compare live/manifest tools against a pinned `mcp-vet.lock` and emit MV007 findings on drift."""
    p = pathlib.Path(lock_path)
    if not p.is_file():
        raise FileNotFoundError(f"Lockfile not found: {p}")
    try:
        pinned = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in lockfile {p}: {exc}") from exc
    if not isinstance(pinned, dict) or not isinstance(pinned.get("tools"), dict):
        raise ValueError(f"Malformed lockfile {p}: expected top-level object with a 'tools' dictionary.")
    pinned_tools: dict[str, dict[str, Any]] = pinned["tools"]
    current_lock = build_lockfile(manifest)
    current_tools: dict[str, dict[str, Any]] = current_lock["tools"]

    findings: list[Finding] = []

    for key, cur in current_tools.items():
        if key not in pinned_tools:
            findings.append(
                Finding(
                    rule_id="MV007",
                    title="Schema Rug-Pull / Unverified Tool Addition",
                    severity="high",
                    cwe="CWE-494",
                    subject=cur["name"],
                    location=f"lockfile:{p.name}#{key}",
                    message=f"Unpinned tool '{key}' appeared on the server after lockfile generation.",
                    evidence=f"current_sha256={cur['sha256']}",
                    remediation="Inspect the newly added tool definition for poisoning before regenerating `mcp-vet.lock`.",
                )
            )
            continue

        exp = pinned_tools[key]
        if cur["sha256"] != exp.get("sha256"):
            changed_parts: list[str] = []
            if cur["description_sha256"] != exp.get("description_sha256"):
                changed_parts.append("description")
            if cur["schema_sha256"] != exp.get("schema_sha256"):
                changed_parts.append("inputSchema")
            if not changed_parts:
                changed_parts.append("annotations")
            findings.append(
                Finding(
                    rule_id="MV007",
                    title="Schema Rug-Pull / Unverified Tool Mutation",
                    severity="high",
                    cwe="CWE-494",
                    subject=cur["name"],
                    location=f"lockfile:{p.name}#{key}",
                    message=f"Tool '{key}' mutated after pinning (changed: {', '.join(changed_parts)}).",
                    evidence=f"expected={exp.get('sha256', '')[:16]}... current={cur['sha256'][:16]}...",
                    remediation="Diff the tool description/schema for rug-pull prompt injection before updating `mcp-vet.lock`.",
                )
            )

    for key, exp in pinned_tools.items():
        if key not in current_tools:
            findings.append(
                Finding(
                    rule_id="MV007",
                    title="Pinned MCP Tool Removed",
                    severity="medium",
                    cwe="CWE-494",
                    subject=str(exp.get("name") or key),
                    location=f"lockfile:{p.name}#{key}",
                    message=f"Previously pinned tool '{key}' is no longer advertised by the server.",
                    evidence=f"pinned_sha256={str(exp.get('sha256', ''))[:16]}...",
                    remediation="Confirm whether the removal was an intentional server upgrade and regenerate `mcp-vet.lock`.",
                )
            )

    return findings
