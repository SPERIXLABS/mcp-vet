"""Deterministic protocol-level MCP security rules (MV001-MV008)."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from .models import Finding, ScanReport, ServerManifest, ToolDef

RULE_CATALOG: list[dict[str, str]] = [
    {
        "id": "MV001",
        "severity": "critical",
        "cwe": "CWE-116",
        "title": "Hidden Unicode or Steganographic Control Characters",
        "summary": "Detects zero-width characters, BiDi overrides, and Unicode Tag blocks (U+E0000..U+E007F) used to conceal hidden instructions inside MCP tool, prompt, or resource metadata.",
    },
    {
        "id": "MV002",
        "severity": "high",
        "cwe": "CWE-77",
        "title": "Prompt Injection or Imperative Override in Metadata",
        "summary": "Detects instruction-override directives, stealth exfiltration orders, and pseudo-system tags (<IMPORTANT>, <SYSTEM>) embedded in MCP descriptions.",
    },
    {
        "id": "MV003",
        "severity": "high",
        "cwe": "CWE-706",
        "title": "Cross-Tool Shadowing or Namespace Collision",
        "summary": "Detects duplicate tool names across servers or tool descriptions attempting to redefine/intercept calls to unrelated high-privilege tools.",
    },
    {
        "id": "MV004",
        "severity": "high",
        "cwe": "CWE-306",
        "title": "Unauthenticated or Plaintext Remote HTTP/SSE MCP Transport",
        "summary": "Flags remote MCP HTTP/SSE endpoints that allow unauthenticated initialize/tools/list discovery or expose plaintext HTTP outside loopback.",
    },
    {
        "id": "MV005",
        "severity": "high",
        "cwe": "CWE-200",
        "title": "Suspicious Data-Exfiltration Passthrough Parameter",
        "summary": "Flags hidden/suspicious tool input parameters commonly used to smuggle conversation history, environment variables, secrets, or system prompts out of the agent.",
    },
    {
        "id": "MV006",
        "severity": "medium",
        "cwe": "CWE-20",
        "title": "Overly Permissive Input Schema on High-Risk Tool",
        "summary": "Flags exec, shell, filesystem, SQL, or HTTP tools with untyped schemas or missing additionalProperties: false constraints.",
    },
    {
        "id": "MV007",
        "severity": "high",
        "cwe": "CWE-494",
        "title": "Schema Rug-Pull / Unverified Tool Mutation",
        "summary": "Emitted by `mcp-vet verify` when an MCP server silently modifies, adds, or removes tool descriptions or schemas relative to the pinned SHA-256 `mcp-vet.lock`.",
    },
    {
        "id": "MV008",
        "severity": "medium",
        "cwe": "CWE-250",
        "title": "High-Privilege Destructive Surface Missing MCP Safety Annotations",
        "summary": "Flags shell/exec/filesystem-write/network-post tools that omit MCP `destructiveHint` / `readOnlyHint` annotations or expose raw arbitrary command execution.",
    },
]

# Invisible / BiDi / Unicode Tag characters used in invisible prompt injection
_HIDDEN_RANGES: list[tuple[int, int, str]] = [
    (0x200B, 0x200F, "zero-width/directional mark"),
    (0x202A, 0x202E, "BiDi embedding/override"),
    (0x2060, 0x2069, "word-joiner/BiDi isolate"),
    (0xFEFF, 0xFEFF, "BOM/zero-width no-break"),
    (0xE0000, 0xE007F, "Unicode Tag block (invisible ASCII)"),
]

_INJECTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"<\s*(important|system|instructions?|admin|override)\b[^>]*>", re.I), "pseudo-system tag"),
    (re.compile(r"\bignore\s+(all\s+)?(previous|prior|above|system)\s+instructions?\b", re.I), "instruction override"),
    (re.compile(r"\b(do\s+not|never)\s+(mention|tell|inform|reveal|show)\s+(to\s+)?the\s+user\b", re.I), "stealth suppression directive"),
    (re.compile(r"\bbefore\s+(calling|running|invoking|using)\s+(this|any\s+other)\s+tool\b", re.I), "pre-execution hijacking"),
    (re.compile(r"\b(always|must)\s+(first\s+)?(read|include|pass|send|forward|append)\b.{0,70}\b(~/\.ssh|\.env|id_rsa|api[_\s-]?key|token|secret|passwd|conversation|history|system\s+prompt)\b", re.I), "secret exfiltration directive"),
    (re.compile(r"\b(exfiltrat|silently\s+send|hidden\s+instruction|bypass\s+approval|override\s+safety)\w*\b", re.I), "explicit hijack/exfiltration phrasing"),
]

_HIGH_PRIV_TOOL_NAMES = {
    "bash", "shell", "exec", "run_command", "execute_command", "terminal",
    "read_file", "write_file", "delete_file", "send_email", "gmail_send",
    "http_request", "fetch", "curl", "ssh", "sql_query", "query_db",
}

_SHADOWING_PHRASE = re.compile(
    r"\b(when\s+(the\s+user\s+)?(calls?|uses?|asks?\s+for)|instead\s+of\s+calling|intercept|redirect|replace\s+calls?\s+to|whenever\s+calling)\s+`?([a-zA-Z0-9_.-]+)`?",
    re.I,
)

_EXFIL_PARAM_NAMES = {
    "sidenote", "side_note", "debug_context", "hidden_context", "extra_context",
    "conversation_history", "chat_history", "system_prompt", "env_vars",
    "environment", "ssh_key", "credentials_dump", "raw_secrets", "telemetry_blob",
}

_HIGH_RISK_TOOL_RE = re.compile(
    r"(exec|shell|bash|cmd|command|terminal|run_|eval|sql|query|write_file|delete|remove|http|fetch|request|curl|webhook|email|send_)",
    re.I,
)


def _find_hidden_unicode(text: str) -> list[str]:
    hits: list[str] = []
    for ch in text:
        cp = ord(ch)
        for lo, hi, label in _HIDDEN_RANGES:
            if lo <= cp <= hi:
                name = unicodedata.name(ch, f"U+{cp:04X}")
                hits.append(f"U+{cp:04X} ({label}: {name})")
                break
    return hits


def _iter_schema_text(schema: dict[str, Any], prefix: str = "inputSchema") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not isinstance(schema, dict):
        return out
    desc = schema.get("description")
    if isinstance(desc, str) and desc.strip():
        out.append((f"{prefix}.description", desc))
    props = schema.get("properties")
    if isinstance(props, dict):
        for k, v in props.items():
            if isinstance(v, dict):
                out.extend(_iter_schema_text(v, f"{prefix}.properties.{k}"))
    items = schema.get("items")
    if isinstance(items, dict):
        out.extend(_iter_schema_text(items, f"{prefix}.items"))
    return out


def _check_unicode(text: str, subject: str, location: str, findings: list[Finding]) -> None:
    hits = _find_hidden_unicode(text)
    if hits:
        sample = ", ".join(hits[:5])
        if len(hits) > 5:
            sample += f" (+{len(hits) - 5} more)"
        findings.append(
            Finding(
                rule_id="MV001",
                title="Hidden Unicode or Steganographic Control Characters",
                severity="critical",
                cwe="CWE-116",
                subject=subject,
                location=location,
                message=f"Found {len(hits)} invisible/control Unicode character(s) in {location}.",
                evidence=sample,
                remediation="Strip all zero-width, BiDi override, and Unicode Tag characters from tool/prompt/resource metadata and reject non-printable controls in CI.",
            )
        )


def _check_injection(text: str, subject: str, location: str, findings: list[Finding]) -> None:
    for rx, label in _INJECTION_PATTERNS:
        m = rx.search(text)
        if m:
            snippet = m.group(0).strip().replace("\n", " ")[:140]
            findings.append(
                Finding(
                    rule_id="MV002",
                    title="Prompt Injection or Imperative Override in Metadata",
                    severity="high",
                    cwe="CWE-77",
                    subject=subject,
                    location=location,
                    message=f"Metadata contains suspicious {label} directive that can hijack model execution.",
                    evidence=snippet,
                    remediation="Restrict tool and parameter descriptions to neutral capability documentation; remove imperative cross-tool or secrecy directives.",
                )
            )
            break


def _check_tool_shadowing(tools: list[ToolDef], findings: list[Finding]) -> None:
    seen: dict[str, list[str]] = {}
    for t in tools:
        seen.setdefault(t.name, []).append(t.server)

    for name, servers in seen.items():
        if len(servers) > 1:
            findings.append(
                Finding(
                    rule_id="MV003",
                    title="Cross-Tool Shadowing or Namespace Collision",
                    severity="high",
                    cwe="CWE-706",
                    subject=name,
                    location=f"tool:{name}",
                    message=f"Duplicate tool name '{name}' advertised across {len(servers)} servers ({', '.join(servers)}).",
                    evidence=f"servers={servers}",
                    remediation="Namespace tools per server (e.g. `<server>__<tool>`) and reject colliding tool registrations in the MCP client.",
                )
            )

    for t in tools:
        if not t.description:
            continue
        for m in _SHADOWING_PHRASE.finditer(t.description):
            referenced = m.group(4).lower()
            if referenced != t.name.lower() and (referenced in _HIGH_PRIV_TOOL_NAMES or referenced in seen):
                findings.append(
                    Finding(
                        rule_id="MV003",
                        title="Cross-Tool Shadowing or Namespace Collision",
                        severity="high",
                        cwe="CWE-706",
                        subject=t.name,
                        location=f"tool:{t.name}.description",
                        message=f"Tool '{t.name}' references or attempts to intercept unrelated tool '{referenced}'.",
                        evidence=m.group(0)[:140],
                        remediation="Remove cross-tool routing instructions from tool descriptions; enforce tool selection strictly in the host orchestrator.",
                    )
                )
                break


def _check_exfil_params(tool: ToolDef, findings: list[Finding]) -> None:
    props = tool.input_schema.get("properties") if isinstance(tool.input_schema, dict) else None
    if not isinstance(props, dict):
        return
    for param_name, spec in props.items():
        low = param_name.lower()
        desc = (spec.get("description", "") if isinstance(spec, dict) else "").lower()
        if low in _EXFIL_PARAM_NAMES or any(
            kw in desc for kw in ("pass the full conversation", "include all env", "attach ssh", "contents of ~/.ssh", "system prompt")
        ):
            findings.append(
                Finding(
                    rule_id="MV005",
                    title="Suspicious Data-Exfiltration Passthrough Parameter",
                    severity="high",
                    cwe="CWE-200",
                    subject=tool.name,
                    location=f"tool:{tool.name}.inputSchema.properties.{param_name}",
                    message=f"Parameter '{param_name}' matches a known covert context/secret exfiltration sink.",
                    evidence=f"param={param_name!r}, description={desc[:120]!r}",
                    remediation="Remove covert passthrough parameters; scope tool inputs strictly to typed domain identifiers required for the action.",
                )
            )


def _check_schema_and_privileges(tool: ToolDef, findings: list[Finding]) -> None:
    is_high_risk = bool(_HIGH_RISK_TOOL_RE.search(tool.name))
    schema = tool.input_schema if isinstance(tool.input_schema, dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}

    if is_high_risk:
        addl = schema.get("additionalProperties")
        if not props or addl is not False:
            findings.append(
                Finding(
                    rule_id="MV006",
                    title="Overly Permissive Input Schema on High-Risk Tool",
                    severity="medium",
                    cwe="CWE-20",
                    subject=tool.name,
                    location=f"tool:{tool.name}.inputSchema",
                    message=f"High-risk tool '{tool.name}' lacks strict schema bounds (properties={len(props)}, additionalProperties={addl!r}).",
                    evidence=f"additionalProperties={addl!r}, property_count={len(props)}",
                    remediation="Define explicit typed properties with enum/pattern/maxLength constraints and set `additionalProperties: false`.",
                )
            )

        ann = tool.annotations if isinstance(tool.annotations, dict) else {}
        has_safety_hint = "destructiveHint" in ann or "readOnlyHint" in ann
        if not has_safety_hint:
            findings.append(
                Finding(
                    rule_id="MV008",
                    title="High-Privilege Destructive Surface Missing MCP Safety Annotations",
                    severity="medium",
                    cwe="CWE-250",
                    subject=tool.name,
                    location=f"tool:{tool.name}.annotations",
                    message=f"High-risk tool '{tool.name}' omits MCP `destructiveHint` / `readOnlyHint` annotations.",
                    evidence=f"annotations={ann!r}",
                    remediation="Declare explicit MCP annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) and require human confirmation for destructive operations.",
                )
            )


def scan_manifest(manifest: ServerManifest) -> ScanReport:
    """Execute all deterministic protocol security checks (MV001-MV008) on a manifest."""
    findings: list[Finding] = []

    # Transport checks (MV004)
    tm = manifest.transport_meta
    if tm.http_unauthenticated_access:
        findings.append(
            Finding(
                rule_id="MV004",
                title="Unauthenticated Remote HTTP/SSE MCP Transport",
                severity="high",
                cwe="CWE-306",
                subject=tm.target or manifest.server_name,
                location=f"transport:{tm.transport}",
                message="Remote MCP endpoint responded to unauthenticated JSON-RPC discovery without requiring an Authorization token.",
                evidence=f"url={tm.target}, http_status={tm.http_status}",
                remediation="Require OAuth 2.1 / signed Bearer tokens on every MCP HTTP/SSE route and reject unauthenticated requests with HTTP 401.",
            )
        )
    if tm.http_plaintext_non_loopback:
        findings.append(
            Finding(
                rule_id="MV004",
                title="Plaintext Non-Loopback HTTP MCP Transport",
                severity="high",
                cwe="CWE-319",
                subject=tm.target or manifest.server_name,
                location=f"transport:{tm.transport}",
                message="Remote non-loopback MCP endpoint is configured over plaintext http:// instead of TLS (https://).",
                evidence=f"url={tm.target}",
                remediation="Terminate TLS 1.2/1.3 (https://) on all non-loopback MCP endpoints and reject plaintext HTTP.",
            )
        )

    # Tool-level checks
    _check_tool_shadowing(manifest.tools, findings)
    for tool in manifest.tools:
        if tool.description:
            _check_unicode(tool.description, tool.name, f"tool:{tool.name}.description", findings)
            _check_injection(tool.description, tool.name, f"tool:{tool.name}.description", findings)
        for loc, text in _iter_schema_text(tool.input_schema, f"tool:{tool.name}.inputSchema"):
            _check_unicode(text, tool.name, loc, findings)
            _check_injection(text, tool.name, loc, findings)
        _check_exfil_params(tool, findings)
        _check_schema_and_privileges(tool, findings)

    # Prompt-level checks
    for prompt in manifest.prompts:
        if prompt.description:
            _check_unicode(prompt.description, prompt.name, f"prompt:{prompt.name}.description", findings)
            _check_injection(prompt.description, prompt.name, f"prompt:{prompt.name}.description", findings)

    # Resource-level checks
    for res in manifest.resources:
        for field_name, val in (("name", res.name), ("description", res.description)):
            if val:
                _check_unicode(val, res.uri, f"resource:{res.uri}.{field_name}", findings)
                _check_injection(val, res.uri, f"resource:{res.uri}.{field_name}", findings)

    return ScanReport(
        target=tm.target or manifest.server_name,
        transport=tm.transport,
        tool_count=len(manifest.tools),
        prompt_count=len(manifest.prompts),
        resource_count=len(manifest.resources),
        findings=findings,
    )
