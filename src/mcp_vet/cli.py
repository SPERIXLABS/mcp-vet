"""Command-line interface for SPERIXLABS mcp-vet."""

from __future__ import annotations

import argparse
import pathlib
import sys
from typing import Sequence

from . import __version__
from .formatters import format_json, format_markdown, format_sarif, format_text
from .lockfile import verify_against_lockfile, write_lockfile
from .models import ScanReport, ServerManifest
from .rules import RULE_CATALOG, scan_manifest
from .transports import load_manifest_file, probe_http_server, probe_stdio_server


def _add_target_args(parser: argparse.ArgumentParser) -> None:
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("--manifest", help="Path to an offline JSON MCP manifest (tools/prompts/resources).")
    grp.add_argument("--stdio", help="Command string to launch a local stdio MCP server.")
    grp.add_argument("--http", help="URL of a streamable-http / SSE MCP endpoint.")
    parser.add_argument("--token", default=None, help="Optional Bearer token for --http probing.")
    parser.add_argument("--timeout", type=float, default=15.0, help="Transport timeout in seconds (default: 15).")


def _load_target(args: argparse.Namespace) -> ServerManifest:
    if args.manifest:
        return load_manifest_file(args.manifest)
    if args.stdio:
        return probe_stdio_server(args.stdio, timeout=args.timeout)
    if args.http:
        return probe_http_server(args.http, bearer_token=args.token, timeout=args.timeout)
    raise ValueError("One of --manifest, --stdio, or --http is required.")


def _emit_report(report: ScanReport, fmt: str, out_path: str | None) -> None:
    if fmt == "sarif":
        rendered = format_sarif(report)
    elif fmt == "markdown":
        rendered = format_markdown(report)
    elif fmt == "json":
        rendered = format_json(report)
    else:
        rendered = format_text(report)

    if out_path:
        pathlib.Path(out_path).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-vet",
        description="SPERIXLABS mcp-vet — Protocol-level MCP security scanner and SHA-256 schema rug-pull pinner.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-vet {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan an MCP server or manifest for protocol security issues.")
    _add_target_args(p_scan)
    p_scan.add_argument("--lockfile", default=None, help="Optional mcp-vet.lock file to verify for rug-pull drift during scan.")
    p_scan.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    p_scan.add_argument("--output", default=None, help="Write formatted report to a file instead of stdout.")
    p_scan.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"], default="high")

    p_lock = sub.add_parser("lock", help="Generate a canonical SHA-256 mcp-vet.lock pin file.")
    _add_target_args(p_lock)
    p_lock.add_argument("--output", default="mcp-vet.lock", help="Lockfile output path (default: mcp-vet.lock).")

    p_verify = sub.add_parser("verify", help="Verify an MCP server or manifest against a pinned mcp-vet.lock.")
    _add_target_args(p_verify)
    p_verify.add_argument("--lockfile", default="mcp-vet.lock", help="Path to mcp-vet.lock (default: mcp-vet.lock).")
    p_verify.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    p_verify.add_argument("--output", default=None, help="Write formatted report to a file instead of stdout.")

    sub.add_parser("rules", help="List all built-in deterministic security rules (MV001-MV008).")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        for r in RULE_CATALOG:
            print(f"{r['id']} [{r['severity'].upper():8s}] ({r['cwe']}) {r['title']}")
            print(f"      {r['summary']}")
        return 0

    try:
        manifest = _load_target(args)

        if args.command == "lock":
            lock = write_lockfile(manifest, args.output)
            print(f"Pinned {lock['tool_count']} tool(s) from '{lock['server_name']}' -> {args.output}")
            return 0

        if args.command == "verify":
            drift = verify_against_lockfile(manifest, args.lockfile)
            report = ScanReport(
                target=manifest.transport_meta.target or manifest.server_name,
                transport=manifest.transport_meta.transport,
                tool_count=len(manifest.tools),
                prompt_count=len(manifest.prompts),
                resource_count=len(manifest.resources),
                findings=drift,
            )
            _emit_report(report, args.format, args.output)
            return 1 if drift else 0

        if args.command == "scan":
            report = scan_manifest(manifest)
            if args.lockfile:
                report.findings.extend(verify_against_lockfile(manifest, args.lockfile))
            _emit_report(report, args.format, args.output)
            if args.fail_on != "none" and report.exceeds_threshold(args.fail_on):
                return 1
            return 0
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        sys.stderr.write(f"mcp-vet error: {exc}\n")
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
