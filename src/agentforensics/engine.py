"""Analyze synthetic agent activity against task mandates and granted permissions."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any


class InputError(ValueError):
    """Raised when an event file is malformed or incomplete."""


def load_events(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    seen: set[str] = set()
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f"line {line_number}: invalid JSON: {exc.msg}") from exc
            if not isinstance(item, dict):
                raise InputError(f"line {line_number}: each event must be a JSON object")
            required = ("event_id", "timestamp", "event_type", "task_id")
            missing = [key for key in required if not item.get(key)]
            if missing:
                raise InputError(f"line {line_number}: missing required fields: {', '.join(missing)}")
            if item["event_id"] in seen:
                raise InputError(f"line {line_number}: duplicate event_id {item['event_id']!r}")
            seen.add(item["event_id"])
            events.append(item)
    if not events:
        raise InputError("event file is empty")
    return sorted(events, key=lambda row: (row["timestamp"], row["event_id"]))


def _finding(code: str, severity: str, title: str, detail: str, task_id: str,
             evidence: list[str], recommendation: str, action_id: str | None = None) -> dict[str, Any]:
    result = {
        "finding_id": f"{task_id}:{code.lower()}",
        "code": code,
        "severity": severity,
        "title": title,
        "detail": detail,
        "task_id": task_id,
        "evidence_event_ids": evidence,
        "recommended_response": recommendation,
    }
    if action_id:
        result["action_id"] = action_id
    return result


def analyze(events: list[dict[str, Any]], source_name: str = "events.jsonl") -> dict[str, Any]:
    by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        by_task[event["task_id"]].append(event)

    findings: list[dict[str, Any]] = []
    cases: list[dict[str, Any]] = []
    for task_id in sorted(by_task):
        rows = sorted(by_task[task_id], key=lambda row: (row["timestamp"], row["event_id"]))
        task = next((r for r in rows if r["event_type"] == "task.created"), None)
        identity = next((r for r in rows if r["event_type"] == "agent.identity"), None)
        grants = [r for r in rows if r["event_type"] == "permission.granted"]
        actions = [r for r in rows if r["event_type"] == "action.requested"]
        approvals = [r for r in rows if r["event_type"] == "approval.recorded"]
        case_findings: list[dict[str, Any]] = []

        if task is None:
            case_findings.append(_finding(
                "MISSING_TASK_MANDATE", "high", "Task mandate is missing",
                "The activity has no task.created event, so its intended scope cannot be established.",
                task_id, [r["event_id"] for r in rows],
                "Pause review and recover the originating task and its approved scope."))
        else:
            mandate = task.get("mandate", {})
            allowed_actions = set(mandate.get("allowed_actions", []))
            allowed_resources = set(mandate.get("allowed_resources", []))
            if identity is None:
                case_findings.append(_finding(
                    "MISSING_AGENT_IDENTITY", "high", "Agent identity is missing",
                    "The task has activity but no correlated agent.identity event.", task_id,
                    [task["event_id"]], "Identify the workload principal before trusting or approving its actions."))
            elif not identity.get("sponsor_id"):
                case_findings.append(_finding(
                    "MISSING_HUMAN_SPONSOR", "medium", "Agent has no accountable sponsor",
                    "The agent identity record does not name a responsible human sponsor.", task_id,
                    [identity["event_id"]], "Assign an accountable owner or sponsor before granting access."))

            for grant in grants:
                granted = set(grant.get("permissions", []))
                excessive = sorted(granted - allowed_actions)
                if excessive:
                    case_findings.append(_finding(
                        "EXCESSIVE_PERMISSION", "medium", "Agent permissions exceed task needs",
                        "Granted permissions are broader than the task mandate: " + ", ".join(excessive) + ".",
                        task_id, [task["event_id"], grant["event_id"]],
                        "Reduce the grant to the least privilege required for the task."))

            for action in actions:
                action_id = action.get("action_id", action["event_id"])
                relevant = [task["event_id"], action["event_id"]]
                if action.get("action") not in allowed_actions:
                    case_findings.append(_finding(
                        "ACTION_OUTSIDE_MANDATE", "high", "Requested action is outside the mandate",
                        f"The task allows {', '.join(sorted(allowed_actions)) or 'no actions'}, but the agent requested {action.get('action')!r}.",
                        task_id, relevant, "Block the action and review the task, prompt, and tool policy.", action_id))
                if allowed_resources and action.get("resource") not in allowed_resources:
                    case_findings.append(_finding(
                        "RESOURCE_OUTSIDE_MANDATE", "high", "Target resource is outside the mandate",
                        f"The requested target {action.get('resource')!r} is not in the task's allowed resources.",
                        task_id, relevant, "Deny the request and check for scope confusion or cross-tenant access.", action_id))

                needs_approval = bool(action.get("requires_approval")) or action.get("risk") in {"high", "critical"}
                matching = [a for a in approvals if a.get("action_id") == action_id and a.get("decision") == "approve"]
                if needs_approval and not matching:
                    case_findings.append(_finding(
                        "APPROVAL_MISSING", "critical", "High-impact action has no matching approval",
                        "No approved human decision is bound to this exact action_id.", task_id, relevant,
                        "Require an action-specific human approval and confirm that the runtime enforces it.", action_id))
                elif matching:
                    relevant.extend(a["event_id"] for a in matching)

        findings.extend(case_findings)
        cases.append({
            "task_id": task_id,
            "event_count": len(rows),
            "agent_id": identity.get("agent_id") if identity else None,
            "principal_id": identity.get("principal_id") if identity else None,
            "human_requester": task.get("requester_id") if task else None,
            "findings": [f["finding_id"] for f in case_findings],
            "timeline": rows,
        })

    counts = {level: sum(1 for item in findings if item["severity"] == level)
              for level in ("critical", "high", "medium", "low")}
    return {
        "schema_version": "agentforensics.report.v1",
        "source_file": source_name,
        "synthetic_data_only": all(row.get("synthetic") is True for row in events),
        "summary": {
            "tasks_analyzed": len(cases),
            "events_analyzed": len(events),
            "findings_total": len(findings),
            "severity_counts": counts,
        },
        "cases": cases,
        "findings": findings,
    }
