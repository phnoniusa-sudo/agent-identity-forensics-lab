"""Tests for the agentforensics command-line interface."""

from __future__ import annotations

import json
import pytest

from agentforensics.cli import main
from agentforensics.evidence import canonical_json, verify_chain, write_chain

from tests.conftest import happy_path_events, write_jsonl


def test_demo_writes_report_and_evidence(tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert "Analysis complete:" in captured.out
    assert "tasks: 2" in captured.out
    assert "events: 9" in captured.out
    assert "findings: 5" in captured.out
    assert "critical: 1" in captured.out
    assert "high: 2" in captured.out
    assert "medium: 2" in captured.out
    assert (out / "report.json").is_file()
    assert (out / "report.html").is_file()
    assert (out / "evidence.jsonl").is_file()
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["findings_total"] == 5
    ok, detail = verify_chain(out / "evidence.jsonl")
    assert ok is True
    assert detail == "verified 9 hash-linked records"


def test_analyze_happy_path(tmp_path, capsys):
    source = write_jsonl(tmp_path / "events.jsonl", happy_path_events())
    out = tmp_path / "review"
    assert main(["analyze", "--input", str(source), "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert "findings: 0" in captured.out
    assert "critical:" not in captured.out
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["source_file"] == "events.jsonl"
    assert report["summary"]["findings_total"] == 0
    assert (out / "report.html").is_file()
    ok, _ = verify_chain(out / "evidence.jsonl")
    assert ok is True


def test_analyze_missing_input_exits_2(tmp_path, capsys):
    assert main(["analyze", "--input", str(tmp_path / "missing.jsonl"), "--out", str(tmp_path / "out")]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("agentforensics:")


def test_analyze_invalid_input_exits_2(tmp_path, capsys):
    source = tmp_path / "bad.jsonl"
    source.write_text("{not-json\n", encoding="utf-8")
    assert main(["analyze", "--input", str(source), "--out", str(tmp_path / "out")]) == 2
    captured = capsys.readouterr()
    assert "invalid JSON" in captured.err


def test_verify_passes_with_exit_0(tmp_path, capsys):
    evidence = tmp_path / "evidence.jsonl"
    write_chain(happy_path_events(), evidence)
    assert main(["verify", "--input", str(evidence)]) == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == "PASS: verified 5 hash-linked records"
    assert captured.err == ""


def test_verify_fails_with_exit_1_on_tamper(tmp_path, capsys):
    evidence = tmp_path / "evidence.jsonl"
    write_chain(happy_path_events(), evidence)
    records = [json.loads(line) for line in evidence.read_text(encoding="utf-8").splitlines()]
    records[0]["event"]["summary"] = "tampered"
    evidence.write_text("".join(canonical_json(record) + "\n" for record in records), encoding="utf-8")
    assert main(["verify", "--input", str(evidence)]) == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL: ")
    assert "record hash mismatch" in captured.out


def test_verify_missing_file_exits_1(tmp_path, capsys):
    # verify_chain catches OSError and reports a failed verification, not a CLI input error.
    assert main(["verify", "--input", str(tmp_path / "missing.jsonl")]) == 1
    captured = capsys.readouterr()
    assert captured.out.startswith("FAIL: could not read valid evidence:")


def test_cli_requires_a_command():
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
