"""RiskStrategist: an evidence-backed AI risk register as code, plus a 30/90/180-day roadmap.

Grounded in the book's Lab 16.28 (evidence-backed AI risk register), case study
16.29 ("Green Dashboard, Red Reality") and Lab 21.35 (180-day enterprise AI
security strategy).

Rules implemented:

- Each risk needs a statement (asset + failure + consequence), an owner, a
  decision (mitigate/avoid/accept/transfer) and controls.
- A control counts as effective only if it has passing evidence of an accepted
  kind (test, trace, config, replay) that is fresher than its max age. A control
  that is merely "documented" does not count.
- Residual risk = inherent likelihood x impact, reduced 20% for each control
  type (prevent, detect, contain, recover) with an effective control. This is an
  illustrative scoring rule, not a calibrated model.
- Exceptions must expire; expired or soon-expiring exceptions are flagged, and an
  exception can be closed only with replay evidence.
- KRIs and KCIs are compared with thresholds.
- A model, tool or provider change after the last assessment triggers reassessment.
- The roadmap places critical items, expired/expiring exceptions, indicator
  breaches and high findings on consequential systems in 30 days; other high
  findings and capability gaps of 2+ levels in 90 days; medium findings and
  smaller gaps in 180 days. Each item has an owner and the evidence that proves
  completion.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from agentforensics.agents.common import AgentInputError, parse_time, require, require_list

CONTROL_TYPES = ("prevent", "detect", "contain", "recover")
EVIDENCE_KINDS = {"test", "trace", "config", "replay"}
DECISIONS = {"mitigate", "avoid", "accept", "transfer"}
TIER_WEIGHT = {"assistive": 1, "sensitive": 2, "consequential": 3}


def band(score: float) -> str:
    if score >= 15:
        return "critical"
    if score >= 10:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def control_status(control: dict[str, Any], as_of, where: str) -> dict[str, Any]:
    require(control, ("control_id", "type"), where)
    if control["type"] not in CONTROL_TYPES:
        raise AgentInputError(f"{where}: control type must be one of {', '.join(CONTROL_TYPES)}")
    max_age = int(control.get("max_evidence_age_days", 90))
    fresh, stale, failing, invalid = [], [], [], []
    for ev in control.get("evidence") or []:
        require(ev, ("evidence_id", "kind", "collected_at", "result"), f"{where}.evidence")
        if ev["kind"] not in EVIDENCE_KINDS:
            invalid.append(ev["evidence_id"])
            continue
        age = (as_of - parse_time(ev["collected_at"], f"{where}.evidence.collected_at")).days
        if ev["result"] != "pass":
            failing.append(ev["evidence_id"])
        elif age > max_age:
            stale.append(ev["evidence_id"])
        else:
            fresh.append(ev["evidence_id"])
    effective = bool(fresh) and not failing
    if effective:
        reason = "fresh passing evidence"
    elif failing:
        reason = "evidence shows control failure"
    elif stale:
        reason = f"evidence older than {max_age} days"
    else:
        reason = "no execution evidence (documentation only)"
    return {"control_id": control["control_id"], "type": control["type"], "effective": effective, "reason": reason,
            "fresh": fresh, "stale": stale, "failing": failing, "invalid_kind": invalid}


def assess_risk(risk: dict[str, Any], as_of, changes: list[dict[str, Any]]) -> dict[str, Any]:
    rid = risk.get("risk_id", "?")
    where = f"risk {rid}"
    require(risk, ("risk_id", "inherent"), where)
    findings = []
    stmt = risk.get("statement") or {}
    missing_stmt = [k for k in ("asset", "failure", "consequence") if not stmt.get(k)]
    if missing_stmt:
        findings.append({"severity": "medium", "kind": "incomplete_statement", "detail": f"missing {', '.join(missing_stmt)}"})
    if not risk.get("owner"):
        findings.append({"severity": "high", "kind": "no_owner", "detail": "no accountable owner"})
    if risk.get("decision") not in DECISIONS:
        findings.append({"severity": "medium", "kind": "no_decision", "detail": "decision must be mitigate/avoid/accept/transfer"})
    inh = risk["inherent"]
    try:
        likelihood, impact = int(inh["likelihood"]), int(inh["impact"])
    except (KeyError, TypeError, ValueError) as exc:
        raise AgentInputError(f"{where}: inherent needs integer likelihood and impact") from exc
    if not (1 <= likelihood <= 5 and 1 <= impact <= 5):
        raise AgentInputError(f"{where}: likelihood and impact must be 1-5")
    controls = [control_status(c, as_of, f"{where}.controls[{i}]") for i, c in enumerate(risk.get("controls") or [])]
    covered = sorted({c["type"] for c in controls if c["effective"]})
    for t in CONTROL_TYPES:
        if t not in covered:
            findings.append({"severity": "high" if t in ("prevent", "contain") else "medium", "kind": "control_gap",
                             "detail": f"no effective {t} control"})
    for c in controls:
        if not c["effective"]:
            findings.append({"severity": "high" if c["failing"] else "medium", "kind": "ineffective_control",
                             "detail": f"{c['control_id']}: {c['reason']}"})
    inherent = likelihood * impact
    residual = round(inherent * (1 - 0.2 * len(covered)), 1)
    last = risk.get("last_assessed")
    triggers = []
    if last:
        last_dt = parse_time(last, f"{where}.last_assessed")
        for ch in changes:
            if ch.get("system") == risk.get("system") and parse_time(ch.get("at"), "change.at") > last_dt:
                triggers.append(f"{ch.get('kind', 'change')}: {ch.get('detail', '')}".strip())
    else:
        triggers.append("never assessed")
    if triggers:
        findings.append({"severity": "high", "kind": "reassessment_required", "detail": "; ".join(triggers)})
    return {
        "risk_id": rid,
        "system": risk.get("system"),
        "tier": risk.get("tier", "sensitive"),
        "owner": risk.get("owner"),
        "inherent_score": inherent,
        "inherent_band": band(inherent),
        "effective_control_types": covered,
        "residual_score": residual,
        "residual_band": band(residual),
        "controls": controls,
        "findings": findings,
    }


def check_exceptions(exceptions: list[dict[str, Any]], as_of, warn_days: int = 14) -> list[dict[str, Any]]:
    out = []
    for ex in exceptions:
        require(ex, ("exception_id", "risk_id", "approved_by"), "exception")
        if not ex.get("expires"):
            out.append({"exception_id": ex["exception_id"], "status": "invalid", "severity": "high", "detail": "exception has no expiry"})
            continue
        expires = parse_time(ex["expires"], f"exception {ex['exception_id']}.expires")
        if ex.get("status") == "closed":
            ok = any(e.get("kind") == "replay" and e.get("result") == "pass" for e in ex.get("closure_evidence") or [])
            out.append({"exception_id": ex["exception_id"], "status": "closed" if ok else "closed_without_replay",
                        "severity": "info" if ok else "high",
                        "detail": "closed with replay evidence" if ok else "closure lacks passing replay evidence"})
        elif expires <= as_of:
            out.append({"exception_id": ex["exception_id"], "status": "expired", "severity": "critical",
                        "detail": f"expired {(as_of - expires).days} day(s) ago; control still missing"})
        elif expires - as_of <= timedelta(days=warn_days):
            out.append({"exception_id": ex["exception_id"], "status": "expiring", "severity": "medium",
                        "detail": f"expires in {(expires - as_of).days} day(s)"})
        else:
            out.append({"exception_id": ex["exception_id"], "status": "active", "severity": "info", "detail": f"expires {ex['expires']}"})
    return out


def evaluate_indicators(indicators: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for ind in indicators:
        require(ind, ("indicator_id", "kind", "name", "threshold", "direction"), "indicator")
        if "value" not in ind:
            out.append({**_ind(ind), "status": "no_data", "severity": "medium"})
            continue
        value, threshold = float(ind["value"]), float(ind["threshold"])
        if ind["direction"] not in ("max", "min"):
            raise AgentInputError(f"indicator {ind['indicator_id']}: direction must be 'max' or 'min'")
        breached = value > threshold if ind["direction"] == "max" else value < threshold
        out.append({**_ind(ind), "value": value, "status": "breach" if breached else "ok", "severity": "high" if breached else "info"})
    return out


def _ind(ind: dict[str, Any]) -> dict[str, Any]:
    return {"indicator_id": ind["indicator_id"], "kind": ind["kind"], "name": ind["name"], "threshold": ind["threshold"], "direction": ind["direction"]}


def build_roadmap(risks: list[dict[str, Any]], exceptions: list[dict[str, Any]], indicators: list[dict[str, Any]],
                  capabilities: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    items: list[dict[str, Any]] = []
    for r in risks:
        weight = TIER_WEIGHT.get(r["tier"], 2)
        for f in r["findings"]:
            if f["severity"] in ("critical", "high"):
                horizon = 30 if (f["severity"] == "critical" or (weight == 3 and r["residual_band"] in ("critical", "high"))) else 90
                items.append({"horizon": horizon, "item": f"{r['risk_id']}: fix {f['kind']} ({f['detail']})", "owner": r["owner"] or "UNASSIGNED",
                              "evidence_of_done": "passing test or replay evidence attached to the control", "priority": weight * 10})
            elif f["severity"] == "medium":
                items.append({"horizon": 180, "item": f"{r['risk_id']}: fix {f['kind']} ({f['detail']})", "owner": r["owner"] or "UNASSIGNED",
                              "evidence_of_done": "updated register entry with evidence", "priority": weight * 3})
    for e in exceptions:
        if e["severity"] in ("critical", "high"):
            items.append({"horizon": 30, "item": f"{e['exception_id']}: {e['detail']}", "owner": "risk acceptance authority",
                          "evidence_of_done": "remediation plus replay evidence, or a re-approved time-bound exception", "priority": 40})
        elif e["status"] == "expiring":
            items.append({"horizon": 30, "item": f"{e['exception_id']}: {e['detail']} - remediate or renew", "owner": "risk acceptance authority",
                          "evidence_of_done": "remediation evidence before expiry", "priority": 25})
    for i in indicators:
        if i["status"] == "breach":
            items.append({"horizon": 30, "item": f"{i['indicator_id']} {i['name']} breached ({i['value']} vs {i['threshold']})",
                          "owner": "metric owner", "evidence_of_done": "indicator back within threshold for one review cycle", "priority": 30})
    for c in capabilities:
        require(c, ("area", "current", "target"), "capability")
        gap = int(c["target"]) - int(c["current"])
        if gap <= 0:
            continue
        items.append({"horizon": 90 if gap >= 2 else 180, "item": f"raise {c['area']} maturity {c['current']} -> {c['target']}",
                      "owner": c.get("owner") or "UNASSIGNED", "evidence_of_done": c.get("evidence") or "maturity reassessment with artifacts",
                      "priority": gap * 5})
    roadmap: dict[str, list[dict[str, Any]]] = {"30_days": [], "90_days": [], "180_days": []}
    for it in sorted(items, key=lambda x: (-x["priority"], x["item"])):
        roadmap[f"{it['horizon']}_days"].append({k: v for k, v in it.items() if k != "horizon"})
    return roadmap


def run_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    require(scenario, ("as_of",), "scenario")
    as_of = parse_time(scenario["as_of"], "scenario.as_of")
    changes = scenario.get("changes") or []
    risks = [assess_risk(r, as_of, changes) for r in require_list(scenario, "risks", "scenario")]
    exceptions = check_exceptions(scenario.get("exceptions") or [], as_of)
    indicators = evaluate_indicators(scenario.get("indicators") or [])
    roadmap = build_roadmap(risks, exceptions, indicators, scenario.get("capabilities") or [])
    documented = sum(len(r["controls"]) for r in risks)
    effective = sum(1 for r in risks for c in r["controls"] if c["effective"])
    return {
        "agent": "RiskStrategist",
        "book_refs": ["Lab 16.28", "16.29", "Lab 21.35"],
        "as_of": scenario["as_of"],
        "summary": {
            "risks": len(risks),
            "controls_documented": documented,
            "controls_effective": effective,
            "dashboard_vs_reality": f"{documented} documented controls, {effective} with fresh passing evidence",
            "residual_bands": {b: sum(1 for r in risks if r["residual_band"] == b) for b in ("critical", "high", "medium", "low")},
            "findings": sum(len(r["findings"]) for r in risks),
            "exceptions_expired": sum(1 for e in exceptions if e["status"] == "expired"),
            "indicator_breaches": sum(1 for i in indicators if i["status"] == "breach"),
            "reassessments_required": sum(1 for r in risks if any(f["kind"] == "reassessment_required" for f in r["findings"])),
            "roadmap_items": {k: len(v) for k, v in roadmap.items()},
        },
        "risks": risks,
        "exceptions": exceptions,
        "indicators": indicators,
        "roadmap": roadmap,
    }


def headline(report: dict[str, Any]) -> str:
    s = report["summary"]
    r = s["roadmap_items"]
    return (
        f"RiskStrategist: {s['risks']} risks, {s['controls_effective']}/{s['controls_documented']} controls evidenced; "
        f"{s['exceptions_expired']} expired exception(s), {s['indicator_breaches']} indicator breach(es), "
        f"{s['reassessments_required']} reassessment(s); roadmap 30d={r['30_days']} 90d={r['90_days']} 180d={r['180_days']}"
    )
