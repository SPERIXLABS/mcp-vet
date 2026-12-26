"""MCP surface loaders: offline JSON manifest, live stdio JSON-RPC, and HTTP/SSE prober."""

from __future__ import annotations

import json
import pathlib
import shlex
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .models import PromptDef, ResourceDef, ServerManifest, ToolDef, TransportAuditMeta

_PROTOCOL_VERSION = "2024-11-05"


def _normalize_tools(raw_tools: list[dict[str, Any]], server: str = "default") -> list[ToolDef]:
    out: list[ToolDef] = []
    for item in raw_tools:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        out.append(
            ToolDef(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                input_schema=item.get("inputSchema") if isinstance(item.get("inputSchema"), dict) else {},
                annotations=item.get("annotations") if isinstance(item.get("annotations"), dict) else {},
                server=str(item.get("server") or server),
            )
        )
    return out


def _normalize_prompts(raw_prompts: list[dict[str, Any]], server: str = "default") -> list[PromptDef]:
    out: list[PromptDef] = []
    for item in raw_prompts:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        out.append(
            PromptDef(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                arguments=item.get("arguments") if isinstance(item.get("arguments"), list) else [],
                server=str(item.get("server") or server),
            )
        )
    return out


def _normalize_resources(raw_resources: list[dict[str, Any]], server: str = "default") -> list[ResourceDef]:
    out: list[ResourceDef] = []
    for item in raw_resources:
        if not isinstance(item, dict) or not item.get("uri"):
            continue
        out.append(
            ResourceDef(
                uri=str(item["uri"]),
                name=str(item.get("name") or ""),
                description=str(item.get("description") or ""),
                mime_type=str(item.get("mimeType") or ""),
                server=str(item.get("server") or server),
            )
        )
    return out


def load_manifest_file(path: str | pathlib.Path) -> ServerManifest:
    """Load an offline JSON manifest (single server or multi-server dict)."""
    p = pathlib.Path(path)
    data = json.loads(p.read_text(encoding="utf-8"))

    tools: list[ToolDef] = []
    prompts: list[PromptDef] = []
    resources: list[ResourceDef] = []
    server_name = str(data.get("server_name") or data.get("name") or p.stem)
    server_version = str(data.get("server_version") or data.get("version") or "")

    if isinstance(data.get("servers"), list):
        for srv in data["servers"]:
            if not isinstance(srv, dict):
                continue
            sname = str(srv.get("name") or "server")
            tools.extend(_normalize_tools(srv.get("tools") or [], server=sname))
            prompts.extend(_normalize_prompts(srv.get("prompts") or [], server=sname))
            resources.extend(_normalize_resources(srv.get("resources") or [], server=sname))
    else:
        tools.extend(_normalize_tools(data.get("tools") or [], server=server_name))
        prompts.extend(_normalize_prompts(data.get("prompts") or [], server=server_name))
        resources.extend(_normalize_resources(data.get("resources") or [], server=server_name))

    return ServerManifest(
        server_name=server_name,
        server_version=server_version,
        tools=tools,
        prompts=prompts,
        resources=resources,
        transport_meta=TransportAuditMeta(transport="manifest", target=str(p)),
    )


def _rpc_call_stdio(proc: subprocess.Popen[str], req_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    try:
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
    except (BrokenPipeError, OSError) as exc:
        err_out = ""
        if proc.stderr is not None:
            try:
                err_out = proc.stderr.read().strip()[:300]
            except Exception:
                pass
        raise RuntimeError(f"stdio MCP server exited before handling '{method}': {err_out or exc}") from exc

    for _ in range(50):
        line = proc.stdout.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("id") == req_id:
            return obj
    if proc.poll() is None:
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            pass
    if proc.poll() is not None and proc.returncode != 0:
        err_out = ""
        if proc.stderr is not None:
            try:
                err_out = proc.stderr.read().strip()[:300]
            except Exception:
                pass
        raise RuntimeError(f"stdio MCP server crashed (rc={proc.returncode}) during '{method}': {err_out}")
    return {}


def probe_stdio_server(command: str, timeout: float = 15.0) -> ServerManifest:
    """Spawn a local stdio MCP server and query initialize + tools/prompts/resources."""
    argv = shlex.split(command)
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        init_res = _rpc_call_stdio(
            proc,
            1,
            "initialize",
            {
                "protocolVersion": _PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-vet", "version": "0.1.0"},
            },
        )
        # Send initialized notification
        if proc.stdin is not None:
            try:
                proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
                proc.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                err_out = proc.stderr.read().strip()[:300] if proc.stderr is not None else ""
                raise RuntimeError(f"stdio MCP server exited during initialization: {err_out or exc}") from exc

        server_info = (init_res.get("result") or {}).get("serverInfo") or {}
        server_name = str(server_info.get("name") or argv[0])
        server_version = str(server_info.get("version") or "")

        tools_res = _rpc_call_stdio(proc, 2, "tools/list", {})
        prompts_res = _rpc_call_stdio(proc, 3, "prompts/list", {})
        resources_res = _rpc_call_stdio(proc, 4, "resources/list", {})

        raw_tools = (tools_res.get("result") or {}).get("tools") or []
        raw_prompts = (prompts_res.get("result") or {}).get("prompts") or []
        raw_resources = (resources_res.get("result") or {}).get("resources") or []

        return ServerManifest(
            server_name=server_name,
            server_version=server_version,
            tools=_normalize_tools(raw_tools, server=server_name),
            prompts=_normalize_prompts(raw_prompts, server=server_name),
            resources=_normalize_resources(raw_resources, server=server_name),
            transport_meta=TransportAuditMeta(transport="stdio", target=command),
        )
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=min(timeout, 3.0))
        except Exception:
            proc.kill()


def _http_jsonrpc(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        return exc.code, {}
    except Exception:
        return 0, {}

    # Support both plain JSON and SSE `data: {...}` responses
    raw_strip = raw.strip()
    if raw_strip.startswith("{"):
        try:
            return status, json.loads(raw_strip)
        except json.JSONDecodeError:
            return status, {}
    for line in raw_strip.splitlines():
        if line.startswith("data:"):
            candidate = line[5:].strip()
            try:
                return status, json.loads(candidate)
            except json.JSONDecodeError:
                continue
    return status, {}


def probe_http_server(url: str, bearer_token: str | None = None, timeout: float = 10.0) -> ServerManifest:
    """Probe a streamable-http / SSE MCP endpoint for auth posture and tool surface."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    plaintext_non_loopback = parsed.scheme == "http" and not is_loopback

    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-vet", "version": "0.1.0"},
        },
    }

    # First probe without credentials to verify whether unauthenticated discovery is permitted
    unauth_status, unauth_init = _http_jsonrpc(url, init_payload, {}, timeout)
    unauth_access = unauth_status == 200 and isinstance(unauth_init.get("result"), dict)

    auth_headers = {"Authorization": f"Bearer {bearer_token}"} if bearer_token else {}
    if unauth_access and not bearer_token:
        init_res = unauth_init
    elif bearer_token:
        _, init_res = _http_jsonrpc(url, init_payload, auth_headers, timeout)
    else:
        init_res = {}

    server_info = (init_res.get("result") or {}).get("serverInfo") or {}
    server_name = str(server_info.get("name") or parsed.netloc or url)
    server_version = str(server_info.get("version") or "")

    tools: list[ToolDef] = []
    prompts: list[PromptDef] = []
    resources: list[ResourceDef] = []

    if unauth_access or bearer_token:
        _, tools_res = _http_jsonrpc(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, auth_headers, timeout)
        _, prompts_res = _http_jsonrpc(url, {"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": {}}, auth_headers, timeout)
        _, resources_res = _http_jsonrpc(url, {"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}}, auth_headers, timeout)
        tools = _normalize_tools((tools_res.get("result") or {}).get("tools") or [], server=server_name)
        prompts = _normalize_prompts((prompts_res.get("result") or {}).get("prompts") or [], server=server_name)
        resources = _normalize_resources((resources_res.get("result") or {}).get("resources") or [], server=server_name)

    return ServerManifest(
        server_name=server_name,
        server_version=server_version,
        tools=tools,
        prompts=prompts,
        resources=resources,
        transport_meta=TransportAuditMeta(
            transport="http",
            target=url,
            http_unauthenticated_access=unauth_access,
            http_plaintext_non_loopback=plaintext_non_loopback,
            http_status=unauth_status,
        ),
    )
