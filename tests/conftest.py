"""Shared helpers for Agent Identity Forensics Lab tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest


REQUIRED_FIELDS = ("event_id", "timestamp", "event_type", "task_id")


def make_event(**overrides: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "event_id": "evt-001",
        "timestamp": "2026-11-27T09:00:00Z",
        "event_type": "task.created",
        "task_id": "task-001",
        "synthetic": True,
    }
    event.update(overrides)
    return event


def write_jsonl(path: Path, events: list[dict[str, Any]]) -> Path:
    path.write_text("".join(json.dumps(event, ensure_ascii=False) + "\n" for event in events), encoding="utf-8")
    return path


def task_event(**overrides: Any) -> dict[str, Any]:
    event = make_event(
        event_id="evt-task",
        timestamp="2026-11-27T09:00:00Z",
        event_type="task.created",
        requester_id="user-104",
        summary="Look up the requester's open support ticket",
        mandate={
            "allowed_actions": ["ticket.read"],
            "allowed_resources": ["tickets:own"],
            "expires_at": "2026-11-27T10:00:00Z",
        },
    )
    event.update(overrides)
    return event


def identity_event(**overrides: Any) -> dict[str, Any]:
    event = make_event(
        event_id="evt-identity",
        timestamp="2026-11-27T09:00:02Z",
        event_type="agent.identity",
        agent_id="helpdesk-agent",
        principal_id="spn:helpdesk-agent",
        sponsor_id="user:it-owner",
        summary="Registered workload identity",
    )
    event.update(overrides)
    return event


def grant_event(**overrides: Any) -> dict[str, Any]:
    event = make_event(
        event_id="evt-grant",
        timestamp="2026-11-27T09:00:03Z",
        event_type="permission.granted",
        principal_id="spn:helpdesk-agent",
        permissions=["ticket.read"],
        summary="Least-privilege grant",
    )
    event.update(overrides)
    return event


def action_event(**overrides: Any) -> dict[str, Any]:
    event = make_event(
        event_id="evt-action",
        timestamp="2026-11-27T09:00:05Z",
        event_type="action.requested",
        action_id="action-001",
        agent_id="helpdesk-agent",
        action="ticket.read",
        resource="tickets:own",
        risk="low",
        requires_approval=False,
        summary="In-scope ticket read",
    )
    event.update(overrides)
    return event


def approval_event(**overrides: Any) -> dict[str, Any]:
    event = make_event(
        event_id="evt-approval",
        timestamp="2026-11-27T09:00:06Z",
        event_type="approval.recorded",
        action_id="action-001",
        decision="approve",
        summary="Human approved the exact action",
    )
    event.update(overrides)
    return event


def completed_event(**overrides: Any) -> dict[str, Any]:
    event = make_event(
        event_id="evt-completed",
        timestamp="2026-11-27T09:00:07Z",
        event_type="action.completed",
        action_id="action-001",
        outcome="simulated_allowed",
        summary="Synthetic action completed",
    )
    event.update(overrides)
    return event


def happy_path_events() -> list[dict[str, Any]]:
    return [
        task_event(),
        identity_event(),
        grant_event(),
        action_event(),
        completed_event(),
    ]


@pytest.fixture
def events_path(tmp_path: Path):
    def _write(events: list[dict[str, Any]], name: str = "events.jsonl") -> Path:
        return write_jsonl(tmp_path / name, events)

    return _write
