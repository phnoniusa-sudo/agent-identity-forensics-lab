"""Tests for self-contained, XSS-safe HTML reports."""

from __future__ import annotations

from agentforensics.engine import analyze
from agentforensics.render import render_html

from tests.conftest import action_event, grant_event, happy_path_events, identity_event, task_event


PAYLOAD = "<script>alert('xss')</script>"


def test_render_html_is_self_contained(tmp_path):
    path = tmp_path / "report.html"
    render_html(analyze(happy_path_events(), "happy.jsonl"), path)
    html = path.read_text(encoding="utf-8")
    assert html.lstrip().lower().startswith("<!doctype html>")
    assert "<html" in html.lower()
    assert "<style>" in html
    assert "Agent Identity Forensics Lab Incident Report" in html
    lowered = html.lower()
    for marker in ("http://", "https://", "cdn.", "<link ", "<script src", "url("):
        assert marker not in lowered
    # No findings row is used on the happy path
    assert "No findings." in html
    assert "Synthetic demo data" in html
    assert "task-001" in html
    assert "helpdesk-agent" in html
    assert "spn:helpdesk-agent" in html
    assert "user-104" in html


def test_render_html_escapes_event_and_finding_values(tmp_path):
    events = [
        task_event(task_id=f"task-{PAYLOAD}", requester_id=PAYLOAD, summary=PAYLOAD),
        identity_event(
            task_id=f"task-{PAYLOAD}",
            agent_id=PAYLOAD,
            principal_id=PAYLOAD,
            summary=PAYLOAD,
        ),
        grant_event(task_id=f"task-{PAYLOAD}", summary=PAYLOAD, permissions=["ticket.read", "role.assign_admin"]),
        action_event(
            task_id=f"task-{PAYLOAD}",
            action=PAYLOAD,
            resource=PAYLOAD,
            summary=PAYLOAD,
        ),
    ]
    path = tmp_path / "report.html"
    render_html(analyze(events, "xss.jsonl"), path)
    html = path.read_text(encoding="utf-8")
    assert PAYLOAD not in html
    assert "<script>alert('xss')</script>" not in html
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html
    assert "Synthetic demo data" in html
    assert "Agent permissions exceed" in html


def test_render_html_marks_non_synthetic_input(tmp_path):
    events = happy_path_events()
    events[0]["synthetic"] = False
    path = tmp_path / "report.html"
    render_html(analyze(events), path)
    html = path.read_text(encoding="utf-8")
    assert "Review input provenance" in html
    assert "Synthetic demo data" not in html
