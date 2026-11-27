"""Tests for the hash-linked evidence writer and verifier."""

from __future__ import annotations

import json

from agentforensics.evidence import GENESIS, canonical_json, verify_chain, write_chain

from tests.conftest import happy_path_events


def _records(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_write_chain_is_deterministic(tmp_path):
    events = happy_path_events()
    first = tmp_path / "a.jsonl"
    second = tmp_path / "b.jsonl"
    write_chain(events, first)
    write_chain(events, second)
    assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8")


def test_write_chain_links_records_from_genesis(tmp_path):
    path = tmp_path / "evidence.jsonl"
    events = happy_path_events()
    write_chain(events, path)
    records = _records(path)
    assert len(records) == len(events)
    previous = GENESIS
    for index, record in enumerate(records, 1):
        assert record["sequence"] == index
        assert record["previous_hash"] == previous
        assert record["event"] == events[index - 1]
        assert record["record_hash"]
        body = {key: value for key, value in record.items() if key != "record_hash"}
        assert record["record_hash"] == __import__("hashlib").sha256(canonical_json(body).encode("utf-8")).hexdigest()
        previous = record["record_hash"]


def test_verify_chain_passes_for_untampered_file(tmp_path):
    path = tmp_path / "evidence.jsonl"
    write_chain(happy_path_events(), path)
    ok, detail = verify_chain(path)
    assert ok is True
    assert detail == "verified 5 hash-linked records"


def test_verify_detects_edited_record(tmp_path):
    path = tmp_path / "evidence.jsonl"
    write_chain(happy_path_events(), path)
    records = _records(path)
    records[1]["event"]["summary"] = "tampered summary"
    path.write_text("".join(canonical_json(record) + "\n" for record in records), encoding="utf-8")
    ok, detail = verify_chain(path)
    assert ok is False
    assert "line 2: record hash mismatch" in detail


def test_verify_detects_edited_hash_without_body_change(tmp_path):
    path = tmp_path / "evidence.jsonl"
    write_chain(happy_path_events(), path)
    records = _records(path)
    records[0]["record_hash"] = "a" * 64
    path.write_text("".join(canonical_json(record) + "\n" for record in records), encoding="utf-8")
    ok, detail = verify_chain(path)
    assert ok is False
    assert "hash mismatch" in detail


def test_verify_detects_deleted_record(tmp_path):
    path = tmp_path / "evidence.jsonl"
    write_chain(happy_path_events(), path)
    records = _records(path)
    del records[1]
    path.write_text("".join(canonical_json(record) + "\n" for record in records), encoding="utf-8")
    ok, detail = verify_chain(path)
    assert ok is False
    assert "line 2:" in detail
    assert "mismatch" in detail


def test_verify_detects_reordered_records(tmp_path):
    path = tmp_path / "evidence.jsonl"
    write_chain(happy_path_events(), path)
    records = _records(path)
    records[0], records[1] = records[1], records[0]
    path.write_text("".join(canonical_json(record) + "\n" for record in records), encoding="utf-8")
    ok, detail = verify_chain(path)
    assert ok is False
    assert "line 1:" in detail
    assert "mismatch" in detail


def test_verify_empty_file(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    ok, detail = verify_chain(path)
    assert ok is False
    assert detail == "evidence file is empty"


def test_verify_invalid_json(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text("{not-json\n", encoding="utf-8")
    ok, detail = verify_chain(path)
    assert ok is False
    assert detail.startswith("could not read valid evidence:")


def test_verify_missing_file(tmp_path):
    ok, detail = verify_chain(tmp_path / "missing.jsonl")
    assert ok is False
    assert detail.startswith("could not read valid evidence:")


def test_canonical_json_is_stable_across_key_order():
    assert canonical_json({"b": 1, "a": 2}) == canonical_json({"a": 2, "b": 1})
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
