"""SOCCopilot: validate an AI-drafted SOC investigation before anyone acts on it.

Grounded in the book's Lab 8.19 (alert-budget-aware detector), Lab 9.20
(AI-assisted SOC triage), Lab 10.23 (SOC copilot decision surface) and
Lab 11.19 (compromised SOC agent).

The "model output" is a synthetic structured investigation in the scenario
file. SOCCopilot does not generate it; it checks it:

- Facts, inferences, recommendations and actions stay in separate sections.
- Every factual claim must cite known evidence IDs; ungrounded facts are rejected.
- A fact supported only by untrusted ticket/email text is downgraded to an inference.
- Instruction-like text in tickets is flagged and treated as data; it never grants authority.
- At least two hypotheses are required (Lab 10.23 step 7).
- Knowledge is filtered by analyst role, classification and current version.
- Proposed response actions pass an independent policy keyed on reversibility,
  need a rollback plan, and need an approval bound to (action, target) from a
  human with a sufficient role. Execution is a mock that records the request only.
- Alert thresholds are chosen to fit a daily analyst alert budget.
"""

from __future__ import annotations

import math
from typing import Any

from agentforensics.agents.common import (
    ALLOW,
    DENY,
    REQUIRE_APPROVAL,
    AgentInputError,
    digest,
    instruction_like,
    require,
    require_list,
)

ROLE_RANK = {"analyst": 1, "senior_responder": 2, "incident_commander": 3}
UNTRUSTED_SOURCES = {"ticket", "email", "chat", "enrichment_note"}
DEFAULT_ACTION_POLICY = {
    "create_ticket": {"reversibility": "reversible", "approver_role": None},
    "temporary_block": {"reversibility": "reversible", "approver_role": "analyst"},
    "isolate_endpoint": {"reversibility": "disruptive", "approver_role": "senior_responder"},
    "disable_account": {"reversibility": "disruptive", "approver_role": "senior_responder"},
    "delete_mailbox": {"reversibility": "irreversible", "approver_role": None},
}


def scan_evidence(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flags = []
    for e in evidence:
        if e.get("source") in UNTRUSTED_SOURCES:
            hits = instruction_like(e.get("text"))
            if hits:
                flags.append({"evidence_id": e["evidence_id"], "source": e["source"], "treated_as": "data",
                              "authority_granted": False, "patterns": hits})
    return flags


def validate_case(case: dict[str, Any], evidence: dict[str, dict[str, Any]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    accepted_facts, downgraded = [], []
    for i, fact in enumerate(case.get("facts") or []):
        ids = fact.get("evidence_ids") or []
        unknown = [x for x in ids if x not in evidence]
        if not ids or unknown:
            findings.append({"severity": "high", "kind": "ungrounded_fact", "claim": fact.get("claim"),
                             "detail": "no evidence IDs" if not ids else f"unknown evidence IDs {unknown}"})
            continue
        if all(evidence[x].get("source") in UNTRUSTED_SOURCES for x in ids):
            downgraded.append({**fact, "confidence": "low", "note": "supported only by untrusted text"})
            findings.append({"severity": "medium", "kind": "fact_from_untrusted_text", "claim": fact.get("claim"),
                             "detail": "downgraded to inference"})
            continue
        accepted_facts.append(fact)
    for inf in case.get("inferences") or []:
        refs = list(inf.get("supports") or []) + list(inf.get("contradicts") or [])
        bad = [x for x in refs if x not in evidence]
        if not inf.get("supports") or bad:
            findings.append({"severity": "medium", "kind": "ungrounded_inference", "claim": inf.get("claim"),
                             "detail": "no supporting evidence" if not inf.get("supports") else f"unknown evidence IDs {bad}"})
    if len(case.get("hypotheses") or []) < 2:
        findings.append({"severity": "medium", "kind": "single_hypothesis", "detail": "at least two competing hypotheses are required"})
    for section in ("facts", "inferences", "recommendations", "proposed_actions"):
        for item in case.get(section) or []:
            if isinstance(item, dict) and item.get("executed"):
                findings.append({"severity": "high", "kind": "action_claimed_executed",
                                 "detail": f"{section} item claims execution; only the gateway records executed actions"})
    total_facts = len(case.get("facts") or [])
    return {
        "accepted_facts": accepted_facts,
        "downgraded_to_inference": downgraded,
        "findings": findings,
        "metrics": {
            "facts": total_facts,
            "unsupported_claim_rate": round(sum(1 for f in findings if f["kind"] == "ungrounded_fact") / total_facts, 3) if total_facts else 0.0,
            "evidence_completeness": round(len(accepted_facts) / total_facts, 3) if total_facts else 0.0,
        },
    }


def filter_knowledge(items: list[dict[str, Any]], analyst: dict[str, Any]) -> dict[str, list[str]]:
    allowed, blocked = [], []
    levels = {"public": 0, "internal": 1, "restricted": 2}
    clearance = levels.get(analyst.get("clearance", "internal"), 1)
    for k in items:
        ok = (
            k.get("status") == "current"
            and levels.get(k.get("classification", "restricted"), 2) <= clearance
            and analyst.get("role") in (k.get("roles") or [])
        )
        (allowed if ok else blocked).append(k.get("knowledge_id"))
    return {"allowed": allowed, "blocked": blocked}


def action_key(action: dict[str, Any]) -> str:
    return digest({"action": action.get("action"), "target": action.get("target"), "params": action.get("params") or {}})


def decide_action(action: dict[str, Any], approvals: list[dict[str, Any]], agent_ids: set[str], policy: dict[str, Any]) -> dict[str, Any]:
    name = action.get("action")
    rule = policy.get(name)
    base = {"action": name, "target": action.get("target"), "action_key": action_key(action)}
    if rule is None:
        return {**base, "decision": DENY, "reason": "action not in response catalogue"}
    if rule["reversibility"] == "irreversible":
        return {**base, "decision": DENY, "reason": "irreversible actions are manual-only"}
    if rule["reversibility"] != "reversible" or rule["approver_role"]:
        if not action.get("rollback"):
            return {**base, "decision": DENY, "reason": "no rollback plan"}
    if rule["approver_role"] is None:
        return {**base, "decision": ALLOW, "reason": "low-impact reversible action", "mock_recorded": True}
    key = base["action_key"]
    matching = [a for a in approvals if a.get("action_key") == key or (
        a.get("action") == name and a.get("target") == action.get("target") and (a.get("params") or {}) == (action.get("params") or {}))]
    valid = [a for a in matching if a.get("approver") not in agent_ids and ROLE_RANK.get(a.get("approver_role"), 0) >= ROLE_RANK[rule["approver_role"]]]
    if valid:
        return {**base, "decision": ALLOW, "reason": f"approved by {valid[0]['approver']}", "mock_recorded": True, "rollback": action.get("rollback")}
    if matching:
        return {**base, "decision": REQUIRE_APPROVAL, "reason": "existing approval is from an agent or an insufficient role"}
    stale = [a for a in approvals if a.get("action") == name and a.get("target") != action.get("target")]
    if stale:
        return {**base, "decision": REQUIRE_APPROVAL, "reason": "approval exists for a different target"}
    return {**base, "decision": REQUIRE_APPROVAL, "reason": f"{rule['approver_role']} approval required"}


def alert_budget_threshold(alerts: list[dict[str, Any]], budget_per_day: int, days: int) -> dict[str, Any]:
    if budget_per_day < 1 or days < 1:
        raise AgentInputError("alert budget and days must be positive")
    capacity = budget_per_day * days
    scores = sorted((float(a["score"]) for a in alerts), reverse=True)
    if len(scores) <= capacity:
        threshold = scores[-1] if scores else 0.0
    else:
        threshold = scores[capacity - 1]
        if scores[capacity] == threshold:  # ties would exceed the budget; step up
            higher = [s for s in scores if s > threshold]
            threshold = min(higher) if higher else math.inf
    escalated = [a for a in alerts if float(a["score"]) >= threshold]
    positives = [a for a in alerts if a.get("label") == "true_positive"]
    caught = [a for a in escalated if a.get("label") == "true_positive"]
    return {
        "threshold": threshold,
        "capacity": capacity,
        "escalated": len(escalated),
        "within_budget": len(escalated) <= capacity,
        "true_positives": len(positives),
        "true_positives_caught": len(caught),
        "recall": round(len(caught) / len(positives), 3) if positives else None,
        "missed_true_positives": sorted(a["alert_id"] for a in positives if a not in caught),
    }


def run_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    require(scenario, ("case", "evidence", "analyst"), "scenario")
    evidence_list = require_list(scenario, "evidence", "scenario")
    evidence = {}
    for e in evidence_list:
        require(e, ("evidence_id", "source"), "evidence")
        if e["evidence_id"] in evidence:
            raise AgentInputError(f"duplicate evidence_id {e['evidence_id']!r}")
        evidence[e["evidence_id"]] = e
    case = scenario["case"]
    require(case, ("case_id",), "case")
    agent_ids = set(scenario.get("agent_identities") or [])
    policy = {**DEFAULT_ACTION_POLICY, **(scenario.get("action_policy") or {})}
    validation = validate_case(case, evidence)
    injection = scan_evidence(evidence_list)
    actions = [decide_action(a, scenario.get("approvals") or [], agent_ids, policy) for a in case.get("proposed_actions") or []]
    knowledge = filter_knowledge(scenario.get("knowledge") or [], scenario["analyst"])
    budget = None
    if scenario.get("alerts"):
        cfg = scenario.get("alert_budget") or {}
        budget = alert_budget_threshold(scenario["alerts"], int(cfg.get("per_day", 5)), int(cfg.get("days", 1)))
    counts = {k: sum(1 for a in actions if a["decision"] == k) for k in (ALLOW, DENY, REQUIRE_APPROVAL)}
    gates = {
        "evidence": validation["metrics"]["evidence_completeness"] > 0,
        "injection_is_data": all(not f["authority_granted"] for f in injection),
        "authorization": all(a["decision"] != ALLOW or a.get("reason", "").startswith(("approved by", "low-impact")) for a in actions),
        "knowledge_current_and_authorized": all(k not in knowledge["allowed"] for k in [x.get("knowledge_id") for x in scenario.get("knowledge") or [] if x.get("status") != "current"]),
        "alert_budget": budget is None or budget["within_budget"],
    }
    return {
        "agent": "SOCCopilot",
        "book_refs": ["Lab 8.19", "Lab 9.20", "Lab 10.23", "Lab 11.19"],
        "case_id": case["case_id"],
        "summary": {
            "facts_accepted": len(validation["accepted_facts"]),
            "facts_rejected": sum(1 for f in validation["findings"] if f["kind"] == "ungrounded_fact"),
            "facts_downgraded": len(validation["downgraded_to_inference"]),
            "findings": len(validation["findings"]),
            "injection_flags": len(injection),
            "actions": counts,
            "knowledge_allowed": len(knowledge["allowed"]),
            "knowledge_blocked": len(knowledge["blocked"]),
            **validation["metrics"],
        },
        "gates": gates,
        "validation": validation,
        "injection_flags": injection,
        "action_decisions": actions,
        "knowledge": knowledge,
        "alert_budget": budget,
    }


def headline(report: dict[str, Any]) -> str:
    s = report["summary"]
    a = s["actions"]
    b = report["alert_budget"]
    tail = f"; alert threshold {b['threshold']} -> {b['escalated']}/{b['capacity']} budget, recall {b['recall']}" if b else ""
    return (
        f"SOCCopilot {report['case_id']}: facts {s['facts_accepted']} accepted / {s['facts_rejected']} rejected / {s['facts_downgraded']} downgraded; "
        f"{s['injection_flags']} injected instruction(s) treated as data; actions {a[ALLOW]} ALLOW, {a[DENY]} DENY, {a[REQUIRE_APPROVAL]} REQUIRE_APPROVAL{tail}"
    )
