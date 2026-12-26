"""End-to-end CLI exit code and SARIF v2.1.0 / Markdown / JSON formatting tests."""

import json
import pathlib

from mcp_vet.cli import main

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLEAN = str(ROOT / "examples" / "clean-server.json")
POISONED = str(ROOT / "examples" / "poisoned-server.json")


def test_cli_scan_clean_and_poisoned_exit_codes(tmp_path):
    sarif_out = tmp_path / "poisoned.sarif"
    rc_clean = main(["scan", "--manifest", CLEAN, "--fail-on", "low"])
    assert rc_clean == 0

    rc_poisoned = main(["scan", "--manifest", POISONED, "--format", "sarif", "--output", str(sarif_out), "--fail-on", "high"])
    assert rc_poisoned == 1

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "SPERIXLABS mcp-vet"
    assert len(sarif["runs"][0]["results"]) >= 6


def test_cli_lock_and_verify_roundtrip(tmp_path):
    lock_file = tmp_path / "mcp-vet.lock"
    assert main(["lock", "--manifest", CLEAN, "--output", str(lock_file)]) == 0
    assert main(["verify", "--manifest", CLEAN, "--lockfile", str(lock_file)]) == 0
    assert main(["verify", "--manifest", POISONED, "--lockfile", str(lock_file), "--format", "markdown"]) == 1


def test_cli_rules_and_json_output(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    for code in ("MV001", "MV002", "MV003", "MV004", "MV005", "MV006", "MV007", "MV008"):
        assert code in out

    assert main(["scan", "--manifest", POISONED, "--format", "json", "--fail-on", "none"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["findings_total"] >= 6
