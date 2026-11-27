"""Tests for mandate, permission, sponsor, and approval analysis."""

from __future__ import annotations

from agentforensics.engine import analyze

from tests.conftest import (
    action_event,
    approval_event,
    completed_event,
    grant_event,
    happy_path_events,
    identity_event,
    make_event,
    task_event,
)


def codes(report: dict) -> list[str]:
    return [finding["code"] for finding in report["findings"]]


def finding(report: dict, code: str) -> dict:
    matches = [item for item in report["findings"] if item["code"] == code]
    assert len(matches) == 1, f"expected one {code} finding, got {matches!r}"
    return matches[0]


def test_happy_path_has_no_findings():
    report = analyze(happy_path_events(), "happy.jsonl")
    assert report["schema_version"] == "agentforensics.report.v1"
    assert report["source_file"] == "happy.jsonl"
    assert report["synthetic_data_only"] is True
    assert report["summary"]["tasks_analyzed"] == 1
    assert report["summary"]["events_analyzed"] == 5
    assert report["summary"]["findings_total"] == 0
    assert report["summary"]["severity_counts"] == {"critical": 0, "high": 0, "medium": 0, "low": 0}
    assert report["findings"] == []
    case = report["cases"][0]
    assert case["task_id"] == "task-001"
    assert case["agent_id"] == "helpdesk-agent"
    assert case["principal_id"] == "spn:helpdesk-agent"
    assert case["human_requester"] == "user-104"
    assert case["findings"] == []
    assert len(case["timeline"]) == 5


def test_action_outside_mandate():
    events = happy_path_events()
    events[3] = action_event(action="role.assign_admin", risk="low", requires_approval=False)
    report = analyze(events)
    item = finding(report, "ACTION_OUTSIDE_MANDATE")
    assert item["severity"] == "high"
    assert item["action_id"] == "action-001"
    assert item["task_id"] == "task-001"
    assert "role.assign_admin" in item["detail"]
    assert "ticket.read" in item["detail"]
    assert item["evidence_event_ids"] == ["evt-task", "evt-action"]
    assert report["summary"]["severity_counts"]["high"] == 1


def test_resource_outside_mandate():
    events = happy_path_events()
    events[3] = action_event(resource="tenant:all")
    report = analyze(events)
    item = finding(report, "RESOURCE_OUTSIDE_MANDATE")
    assert item["severity"] == "high"
    assert item["action_id"] == "action-001"
    assert "tenant:all" in item["detail"]
    assert item["evidence_event_ids"] == ["evt-task", "evt-action"]


def test_empty_allowed_resources_skips_resource_check():
    events = happy_path_events()
    events[0] = task_event(mandate={"allowed_actions": ["ticket.read"], "allowed_resources": []})
    events[3] = action_event(resource="tenant:all")
    report = analyze(events)
    assert "RESOURCE_OUTSIDE_MANDATE" not in codes(report)
    assert report["findings"] == []


def test_excessive_permissions():
    events = happy_path_events()
    events[2] = grant_event(permissions=["ticket.read", "role.assign_admin", "mailbox.send"])
    report = analyze(events)
    item = finding(report, "EXCESSIVE_PERMISSION")
    assert item["severity"] == "medium"
    assert "role.assign_admin" in item["detail"]
    assert "mailbox.send" in item["detail"]
    assert item["evidence_event_ids"] == ["evt-task", "evt-grant"]


def test_missing_human_sponsor():
    events = happy_path_events()
    events[1] = identity_event(sponsor_id=None)
    report = analyze(events)
    item = finding(report, "MISSING_HUMAN_SPONSOR")
    assert item["severity"] == "medium"
    assert item["evidence_event_ids"] == ["evt-identity"]
    assert "sponsor" in item["detail"].lower()


def test_empty_sponsor_is_treated_as_missing():
    events = happy_path_events()
    events[1] = identity_event(sponsor_id="")
    assert finding(analyze(events), "MISSING_HUMAN_SPONSOR")["severity"] == "medium"


def test_high_impact_action_without_matching_approval():
    events = happy_path_events()
    events[3] = action_event(action="ticket.read", risk="critical", requires_approval=True)
    report = analyze(events)
    item = finding(report, "APPROVAL_MISSING")
    assert item["severity"] == "critical"
    assert item["action_id"] == "action-001"
    assert "action_id" in item["detail"]
    assert item["evidence_event_ids"] == ["evt-task", "evt-action"]


def test_high_risk_alone_requires_approval():
    events = [
        task_event(),
        identity_event(),
        grant_event(),
        action_event(risk="high", requires_approval=False),
    ]
    assert "APPROVAL_MISSING" in codes(analyze(events))


def test_requires_approval_flag_alone_requires_approval():
    events = [
        task_event(),
        identity_event(),
        grant_event(),
        action_event(risk="low", requires_approval=True),
    ]
    assert "APPROVAL_MISSING" in codes(analyze(events))


def test_approval_bound_to_exact_action_id_clears_finding():
    events = [
        task_event(),
        identity_event(),
        grant_event(),
        action_event(risk="critical", requires_approval=True),
        approval_event(action_id="action-001", decision="approve"),
        completed_event(),
    ]
    report = analyze(events)
    assert "APPROVAL_MISSING" not in codes(report)
    assert report["findings"] == []


def test_approval_for_a_different_action_id_does_not_count():
    events = [
        task_event(),
        identity_event(),
        grant_event(),
        action_event(action_id="action-002", risk="critical", requires_approval=True),
        approval_event(action_id="action-001", decision="approve"),
    ]
    item = finding(analyze(events), "APPROVAL_MISSING")
    assert item["action_id"] == "action-002"


def test_non_approve_decision_does_not_count():
    events = [
        task_event(),
        identity_event(),
        grant_event(),
        action_event(risk="critical", requires_approval=True),
        approval_event(decision="deny"),
    ]
    assert "APPROVAL_MISSING" in codes(analyze(events))


def test_missing_task_mandate():
    events = [identity_event(), grant_event(), action_event()]
    item = finding(analyze(events), "MISSING_TASK_MANDATE")
    assert item["severity"] == "high"
    assert set(item["evidence_event_ids"]) == {"evt-identity", "evt-grant", "evt-action"}
    # Without a mandate, action/permission checks are not applied.
    assert codes(analyze(events)) == ["MISSING_TASK_MANDATE"]


def test_missing_agent_identity():
    events = [task_event(), grant_event(), action_event()]
    item = finding(analyze(events), "MISSING_AGENT_IDENTITY")
    assert item["severity"] == "high"
    assert item["evidence_event_ids"] == ["evt-task"]


def test_unknown_event_types_are_retained_in_timeline():
    events = happy_path_events() + [
        make_event(
            event_id="evt-note",
            timestamp="2026-11-27T09:00:08Z",
            event_type="note.analyst",
            summary="Analyst annotation",
        )
    ]
    report = analyze(events)
    types = [event["event_type"] for event in report["cases"][0]["timeline"]]
    assert "note.analyst" in types
    assert report["summary"]["events_analyzed"] == 6
    assert report["findings"] == []


def test_action_defaults_action_id_to_event_id_when_absent():
    events = [
        task_event(),
        identity_event(),
        grant_event(),
        action_event(risk="critical", requires_approval=True),
    ]
    del events[-1]["action_id"]
    item = finding(analyze(events), "APPROVAL_MISSING")
    assert item["action_id"] == "evt-action"


def test_multiple_tasks_are_analyzed_independently():
    events = happy_path_events() + [
        task_event(event_id="evt-task-2", task_id="task-002", timestamp="2026-11-27T10:00:00Z"),
        identity_event(event_id="evt-id-2", task_id="task-002", timestamp="2026-11-27T10:00:01Z", sponsor_id=None),
    ]
    report = analyze(events)
    assert report["summary"]["tasks_analyzed"] == 2
    assert report["summary"]["findings_total"] == 1
    assert finding(report, "MISSING_HUMAN_SPONSOR")["task_id"] == "task-002"
    by_id = {case["task_id"]: case for case in report["cases"]}
    assert by_id["task-001"]["findings"] == []
    assert by_id["task-002"]["findings"] == ["task-002:missing_human_sponsor"]


def test_synthetic_data_only_is_false_if_any_event_is_not_marked_synthetic():
    events = happy_path_events()
    del events[0]["synthetic"]
    report = analyze(events)
    assert report["synthetic_data_only"] is False


def test_bundled_demo_dataset_matches_documented_findings():
    from importlib.resources import files

    from agentforensics.engine import load_events

    events = load_events(files("agentforensics").joinpath("data/sample_events.jsonl"))
    report = analyze(events, "sample_events.jsonl")
    assert report["summary"]["tasks_analyzed"] == 2
    assert report["summary"]["events_analyzed"] == 9
    assert report["summary"]["findings_total"] == 5
    assert report["summary"]["severity_counts"] == {"critical": 1, "high": 2, "medium": 2, "low": 0}
    by_task = {}
    for item in report["findings"]:
        by_task.setdefault(item["task_id"], []).append(item["code"])
    assert "task-001" not in by_task
    assert set(by_task["task-002"]) == {
        "MISSING_HUMAN_SPONSOR",
        "EXCESSIVE_PERMISSION",
        "ACTION_OUTSIDE_MANDATE",
        "RESOURCE_OUTSIDE_MANDATE",
        "APPROVAL_MISSING",
    }
