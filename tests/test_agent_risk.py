"""Tests for the RiskStrategist agent (Labs 16.28, 21.35)."""

from __future__ import annotations

import copy

import pytest

from agentforensics.agents.common import AgentInputError, bundled_scenario, load_scenario, parse_time
from agentforensics.agents.risk_register import (
    assess_risk,
    build_roadmap,
    check_exceptions,
    control_status,
    evaluate_indicators,
    headline,
    run_scenario,
)

AS_OF = parse_time("2026-11-27T00:00:00Z")


@pytest.fixture()
def scenario():
    return load_scenario(bundled_scenario("risk_scenario.json"))


def ev(kind="test", at="2026-11-20T00:00:00Z", result="pass", eid="E1"):
    return {"evidence_id": eid, "kind": kind, "collected_at": at, "result": result}


def test_bundled_demo(scenario):
    report = run_scenario(scenario)
    s = report["summary"]
    assert (s["risks"], s["controls_documented"], s["controls_effective"]) == (3, 8, 5)
    assert s["exceptions_expired"] == 1 and s["indicator_breaches"] == 2 and s["reassessments_required"] == 3
    assert s["roadmap_items"] == {"30_days": 9, "90_days": 7, "180_days": 8}
    assert headline(report).startswith("RiskStrategist: 3 risks")


def test_control_needs_fresh_passing_evidence():
    assert control_status({"control_id": "c", "type": "prevent", "evidence": [ev()]}, AS_OF, "t")["effective"]
    stale = control_status({"control_id": "c", "type": "prevent", "max_evidence_age_days": 30, "evidence": [ev(at="2026-01-01T00:00:00Z")]}, AS_OF, "t")
    assert not stale["effective"] and "older than 30" in stale["reason"]
    failing = control_status({"control_id": "c", "type": "prevent", "evidence": [ev(), ev(result="fail", eid="E2")]}, AS_OF, "t")
    assert not failing["effective"] and failing["failing"] == ["E2"]


def test_documentation_only_control_is_not_effective():
    out = control_status({"control_id": "c", "type": "detect", "evidence": [ev(kind="policy_document")]}, AS_OF, "t")
    assert not out["effective"] and out["invalid_kind"] == ["E1"]


def test_residual_score_drops_with_effective_control_types(scenario):
    r1 = assess_risk(scenario["risks"][0], AS_OF, [])
    assert r1["inherent_score"] == 16 and r1["effective_control_types"] == ["contain", "detect", "prevent", "recover"]
    assert r1["residual_score"] == pytest.approx(3.2) and r1["residual_band"] == "low"
    r2 = assess_risk(scenario["risks"][1], AS_OF, [])
    assert r2["residual_score"] == 20 and r2["residual_band"] == "critical"


def test_missing_owner_statement_and_decision(scenario):
    risk = copy.deepcopy(scenario["risks"][2])
    risk["decision"] = "ignore"
    kinds = {f["kind"] for f in assess_risk(risk, AS_OF, [])["findings"]}
    assert {"no_owner", "incomplete_statement", "no_decision"} <= kinds


def test_model_change_triggers_reassessment(scenario):
    risk = scenario["risks"][0]
    change = [{"system": "ops-agent", "at": "2026-11-10T00:00:00Z", "kind": "model_version", "detail": "x"}]
    assert any(f["kind"] == "reassessment_required" for f in assess_risk(risk, AS_OF, change)["findings"])
    old_change = [{**change[0], "at": "2026-09-01T00:00:00Z"}]
    assert not any(f["kind"] == "reassessment_required" for f in assess_risk(risk, AS_OF, old_change)["findings"])


def test_exception_states(scenario):
    states = {e["exception_id"]: e["status"] for e in check_exceptions(scenario["exceptions"], AS_OF)}
    assert states == {"EX-01": "expired", "EX-02": "expiring", "EX-03": "closed", "EX-04": "invalid"}


def test_exception_closed_without_replay_is_flagged():
    out = check_exceptions([{"exception_id": "X", "risk_id": "R", "approved_by": "C", "expires": "2027-01-01T00:00:00Z",
                             "status": "closed", "closure_evidence": [{"kind": "test", "result": "pass"}]}], AS_OF)
    assert out[0]["status"] == "closed_without_replay" and out[0]["severity"] == "high"


def test_indicators_breach_ok_and_no_data():
    out = evaluate_indicators([
        {"indicator_id": "K1", "kind": "KRI", "name": "a", "value": 6, "threshold": 5, "direction": "max"},
        {"indicator_id": "K2", "kind": "KCI", "name": "b", "value": 100, "threshold": 100, "direction": "min"},
        {"indicator_id": "K3", "kind": "KCI", "name": "c", "threshold": 1, "direction": "min"},
    ])
    assert [i["status"] for i in out] == ["breach", "ok", "no_data"]
    with pytest.raises(AgentInputError):
        evaluate_indicators([{"indicator_id": "K", "kind": "KRI", "name": "a", "value": 1, "threshold": 1, "direction": "up"}])


def test_roadmap_buckets_and_owners():
    roadmap = build_roadmap([], [{"exception_id": "EX", "status": "expired", "severity": "critical", "detail": "d"}], [],
                            [{"area": "identity", "current": 1, "target": 4, "owner": "IAM"}, {"area": "rag", "current": 3, "target": 4},
                             {"area": "done", "current": 4, "target": 4}])
    assert [i["item"].split(":")[0] for i in roadmap["30_days"]] == ["EX"]
    assert roadmap["90_days"][0]["owner"] == "IAM"
    assert roadmap["180_days"][0]["owner"] == "UNASSIGNED"
    assert len(roadmap["90_days"]) + len(roadmap["180_days"]) == 2


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("as_of"),
        lambda d: d.update(risks=[]),
        lambda d: d["risks"][0].update(inherent={"likelihood": 9, "impact": 1}),
        lambda d: d["risks"][0].update(inherent={"likelihood": "high"}),
        lambda d: d["risks"][0]["controls"][0].update(type="pray"),
        lambda d: d["risks"][0]["controls"][0]["evidence"][0].update(collected_at="yesterday"),
    ],
)
def test_malformed_scenarios_raise_input_error(scenario, mutate):
    data = copy.deepcopy(scenario)
    mutate(data)
    with pytest.raises(AgentInputError):
        run_scenario(data)
