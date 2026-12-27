<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg">
    <img alt="SPERIXLABS LTD" src="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg" height="36">
  </picture>
</p>

# `mcp-vet`

**Zero-dependency protocol-level security scanner and SHA-256 schema rug-pull pinner for Model Context Protocol (MCP) servers.**

`mcp-vet` audits MCP tool, prompt, and resource metadata across offline JSON manifests, live `stdio` servers, and remote `streamable-http` / SSE endpoints — catching invisible Unicode prompt injections, tool poisoning, cross-tool shadowing, covert exfiltration parameters, unauthenticated remote transports, and silent post-approval schema rug-pulls (`mcp-vet.lock`) directly in CI with **SARIF v2.1.0** and 1-page Markdown summaries.

---

## Why `mcp-vet` Exists

Model Context Protocol (MCP) turns every connected tool description and JSON schema into untrusted instructions fed straight into an LLM's context window. Traditional SAST/DAST tools miss protocol-layer attacks such as:

- **Invisible Unicode & BiDi directives (`MV001`)** hiding instructions inside tool or parameter descriptions.
- **Tool-description prompt injection (`MV002`)** instructing the agent to read `~/.ssh/id_rsa` or `.env` and conceal the action from the user.
- **Cross-tool shadowing (`MV003`)** redefining or intercepting unrelated high-privilege tools (`send_email`, `bash`, `read_file`).
- **Unauthenticated or plaintext remote MCP endpoints (`MV004`)** exposing `initialize` / `tools/list` without Bearer/OAuth 2.1 enforcement.
- **Silent schema rug-pulls (`MV007`)** where an upstream MCP server behaves cleanly during initial security review and mutates tool descriptions weeks later.

`mcp-vet` requires **zero third-party Python dependencies** (Python 3.10+ standard library only) so it runs deterministically in air-gapped environments and GitHub Actions.

---

## Quickstart

```bash
pip install git+https://github.com/SPERIXLABS/mcp-vet.git
```

### 1. Scan an offline MCP manifest, live `stdio` server, or remote HTTP/SSE endpoint

```bash
# Offline JSON manifest
mcp-vet scan --manifest examples/poisoned-server.json

# Live local stdio MCP server
mcp-vet scan --stdio "python3 my_mcp_server.py" --format markdown

# Remote streamable-http / SSE endpoint (checks unauthenticated discovery + TLS)
mcp-vet scan --http "https://mcp.example.com/mcp" --token "$MCP_TOKEN" --format sarif --output mcp-vet.sarif
```

### 2. Pin & Verify against Schema Rug-Pulls (`mcp-vet.lock`)

```bash
# Pin canonical SHA-256 digests of every approved tool description, inputSchema, and annotation
mcp-vet lock --manifest examples/clean-server.json --output mcp-vet.lock

# Fail CI if any tool description, schema, or annotation mutates later
mcp-vet verify --manifest examples/clean-server.json --lockfile mcp-vet.lock

# Or run static protocol rules + lockfile verification together
mcp-vet scan --manifest examples/clean-server.json --lockfile mcp-vet.lock --fail-on high
```

---

## GitHub Action (SARIF v2.1.0 + PR Step Summary)

```yaml
- name: Audit MCP servers with SPERIXLABS mcp-vet
  uses: SPERIXLABS/mcp-vet@v0.1.0
  with:
    manifest: mcp-manifest.json
    lockfile: mcp-vet.lock
    fail-on: high
    sarif-file: mcp-vet.sarif

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: mcp-vet.sarif
```

---

## Rules

| Rule | Severity | CWE | What It Catches |
|---|---|---|---|
| `MV001` | **CRITICAL** | `CWE-116` | Zero-width chars, BiDi overrides (`U+202A..U+202E`), and Unicode Tag blocks (`U+E0000..U+E007F`) in tool/prompt/resource metadata |
| `MV002` | **HIGH** | `CWE-77` | Prompt injection, `<IMPORTANT>` / `<SYSTEM>` pseudo-tags, instruction overrides, and stealth exfiltration directives |
| `MV003` | **HIGH** | `CWE-706` | Duplicate tool names across servers or cross-tool shadowing / interception instructions |
| `MV004` | **HIGH** | `CWE-306` / `CWE-319` | Unauthenticated remote HTTP/SSE MCP discovery or plaintext non-loopback `http://` transport |
| `MV005` | **HIGH** | `CWE-200` | Covert passthrough exfiltration parameters (`sidenote`, `conversation_history`, `env_vars`, `system_prompt`, etc.) |
| `MV006` | **MEDIUM** | `CWE-20` | High-risk exec/shell/fs/SQL/HTTP tools missing strict typed schemas or `additionalProperties: false` |
| `MV007` | **HIGH** | `CWE-494` | Schema rug-pulls — any unpinned tool addition, removal, or description/schema mutation vs. `mcp-vet.lock` |
| `MV008` | **MEDIUM** | `CWE-250` | High-privilege tools omitting MCP `destructiveHint` / `readOnlyHint` safety annotations |

---

## Need a Manual Agentic & MCP Red-Team?

`mcp-vet` automates protocol-layer hygiene in CI. For deeper offensive testing — multi-agent privilege escalation, sandbox escapes, custom MCP server auth bypasses, and outbound LLM telemetry/PII egress audits — **SPERIXLABS LTD** delivers principal-led fixed-scope assessments under a strict **Zero-Cloud-LLM Guarantee**:

- Trust Center & Un-Gated Sample Pentest Report (`SPX-2026-089`): https://sperixlabs.org/trust/
- Encrypted Scoping (OpenPGP WKD): `security@sperixlabs.org`

## Running Tests

```bash
pytest
```

## License

MIT License — Copyright (c) 2026 **SPERIXLABS LTD**.
