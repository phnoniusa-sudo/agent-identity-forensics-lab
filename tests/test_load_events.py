"""Tests for JSONL event loading and validation."""

from __future__ import annotations

import pytest

from agentforensics.engine import InputError, load_events

from tests.conftest import action_event, happy_path_events, make_event, write_jsonl


def test_load_events_reads_valid_file(tmp_path):
    path = write_jsonl(tmp_path / "events.jsonl", happy_path_events())
    events = load_events(path)
    assert len(events) == 5
    assert [event["event_id"] for event in events] == [
        "evt-task",
        "evt-identity",
        "evt-grant",
        "evt-action",
        "evt-completed",
    ]


def test_load_events_skips_blank_lines(tmp_path):
    path = tmp_path / "events.jsonl"
    first, second = make_event(event_id="evt-a"), make_event(event_id="evt-b", timestamp="2026-11-27T09:00:01Z")
    path.write_text(
        "\n\n" + __import__("json").dumps(first) + "\n  \n" + __import__("json").dumps(second) + "\n\n",
        encoding="utf-8",
    )
    events = load_events(path)
    assert [event["event_id"] for event in events] == ["evt-a", "evt-b"]


def test_load_events_sorts_by_timestamp_then_event_id(tmp_path):
    events = [
        make_event(event_id="evt-later", timestamp="2026-11-27T10:00:00Z"),
        make_event(event_id="evt-b", timestamp="2026-11-27T09:00:00Z"),
        make_event(event_id="evt-a", timestamp="2026-11-27T09:00:00Z"),
    ]
    loaded = load_events(write_jsonl(tmp_path / "events.jsonl", events))
    assert [event["event_id"] for event in loaded] == ["evt-a", "evt-b", "evt-later"]


def test_load_events_rejects_invalid_json(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"event_id":"ok","timestamp":"2026-11-27T09:00:00Z","event_type":"task.created","task_id":"t"}\n{not-json\n', encoding="utf-8")
    with pytest.raises(InputError, match=r"line 2: invalid JSON"):
        load_events(path)


def test_load_events_rejects_non_object(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('["not","an","object"]\n', encoding="utf-8")
    with pytest.raises(InputError, match=r"line 1: each event must be a JSON object"):
        load_events(path)


@pytest.mark.parametrize("field", ["event_id", "timestamp", "event_type", "task_id"])
def test_load_events_rejects_missing_required_fields(tmp_path, field):
    event = make_event()
    del event[field]
    path = write_jsonl(tmp_path / "events.jsonl", [event])
    with pytest.raises(InputError, match=rf"line 1: missing required fields: {field}"):
        load_events(path)


@pytest.mark.parametrize("field", ["event_id", "timestamp", "event_type", "task_id"])
def test_load_events_rejects_empty_required_fields(tmp_path, field):
    event = make_event(**{field: ""})
    path = write_jsonl(tmp_path / "events.jsonl", [event])
    with pytest.raises(InputError, match=rf"line 1: missing required fields: {field}"):
        load_events(path)


def test_load_events_reports_all_missing_fields(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text("{}\n", encoding="utf-8")
    with pytest.raises(InputError, match="line 1: missing required fields: event_id, timestamp, event_type, task_id"):
        load_events(path)


def test_load_events_rejects_duplicate_event_ids(tmp_path):
    events = [make_event(event_id="evt-dup"), action_event(event_id="evt-dup", timestamp="2026-11-27T09:00:01Z")]
    path = write_jsonl(tmp_path / "events.jsonl", events)
    with pytest.raises(InputError, match=r"line 2: duplicate event_id 'evt-dup'"):
        load_events(path)


def test_load_events_rejects_empty_file(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    with pytest.raises(InputError, match="event file is empty"):
        load_events(path)


def test_load_events_rejects_whitespace_only_file(tmp_path):
    path = tmp_path / "blank.jsonl"
    path.write_text("\n  \n\n", encoding="utf-8")
    with pytest.raises(InputError, match="event file is empty"):
        load_events(path)


def test_load_events_raises_for_missing_file(tmp_path):
    with pytest.raises(OSError):
        load_events(tmp_path / "does-not-exist.jsonl")
