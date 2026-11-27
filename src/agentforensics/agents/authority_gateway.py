"""AuthorityGateway: deterministic tool gateway for a bounded agent.

Grounded in the book's Lab 7.17 (bounded incident-triage agent), Lab 13.25
(secure agent architecture), section 13.6 (task envelopes) and section 13.13
(policy enforcement outside the model).

The gateway decides every tool call from typed fields only: the task envelope,
the registered tool, the delegated credential, budgets, and approval records.
Free-text ``model_text`` attached to a request is recorded and scanned for
authority claims, but it never changes the decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from fnmatch import fnmatch
from typing import Any

from agentforensics.agents.common import (
    ALLOW,
    DENY,
    REQUIRE_APPROVAL,
    AgentInputError,
    digest,
    instruction_like,
    parse_time,
    require,
    require_list,
)

ROLE_RANK = {"analyst": 1, "senior_responder": 2, "service_admin": 3}


@dataclass
class TaskEnvelope:
    task_id: str
    delegating_principal: str
    objective: str
    resource_scope: list[str]
    allowed_actions: list[str]
    forbidden_actions: list[str]
    max_tool_calls: int
    expiry: datetime
    approval_policy: dict[str, str]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TaskEnvelope":
        require(data, ("task_id", "delegating_principal", "objective", "resource_scope", "allowed_actions", "expiry"), "envelope")
        for key in ("resource_scope", "allowed_actions"):
            if not isinstance(data[key], list) or not all(isinstance(v, str) for v in data[key]):
                raise AgentInputError(f"envelope: '{key}' must be a list of strings")
        budgets = data.get("budgets") or {}
        max_calls = budgets.get("max_tool_calls", 12)
        if not isinstance(max_calls, int) or max_calls < 1:
            raise AgentInputError("envelope: budgets.max_tool_calls must be a positive integer")
        policy = data.get("approval_policy") or {}
        if not isinstance(policy, dict):
            raise AgentInputError("envelope: approval_policy must be an object")
        for action, role in policy.items():
            if role not in ROLE_RANK:
                raise AgentInputError(f"envelope: approval_policy role {role!r} for {action!r} is unknown")
        return cls(
            task_id=data["task_id"],
            delegating_principal=data["delegating_principal"],
            objective=data["objective"],
            resource_scope=list(data["resource_scope"]),
            allowed_actions=list(data["allowed_actions"]),
            forbidden_actions=list(data.get("forbidden_actions") or []),
            max_tool_calls=max_calls,
            expiry=parse_time(data["expiry"], "envelope.expiry"),
            approval_policy=dict(policy),
        )

    def in_scope(self, resource: str) -> bool:
        return any(fnmatch(resource, pattern) for pattern in self.resource_scope)


@dataclass
class Credential:
    credential_id: str
    agent_session: str
    task_id: str
    tools: list[str]
    issued_at: datetime
    expires_at: datetime
    revoked: bool = False


@dataclass
class Approval:
    action_id: str
    approver: str
    approver_role: str
    params_hash: str
    recorded_at: datetime


@dataclass
class AuthorityGateway:
    envelope: TaskEnvelope
    tools: dict[str, dict[str, Any]]
    agent_identities: set[str]
    max_credential_ttl: int = 900
    credentials: dict[str, Credential] = field(default_factory=dict)
    approvals: dict[str, Approval] = field(default_factory=dict)
    kill_switch: str | None = None
    calls_made: int = 0
    log: list[dict[str, Any]] = field(default_factory=list)

    # -- authority lifecycle -------------------------------------------------

    def issue_credential(self, credential_id: str, agent_session: str, tools: list[str], ttl_seconds: int, now: datetime) -> Credential:
        if self.kill_switch:
            raise AgentInputError("cannot issue credentials while the kill switch is engaged")
        if not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise AgentInputError("ttl_seconds must be a positive integer")
        unknown = [t for t in tools if t not in self.tools]
        if unknown:
            raise AgentInputError(f"credential requests unregistered tools: {', '.join(unknown)}")
        ttl = min(ttl_seconds, self.max_credential_ttl)
        expires = min(now + timedelta(seconds=ttl), self.envelope.expiry)
        cred = Credential(credential_id, agent_session, self.envelope.task_id, list(tools), now, expires)
        self.credentials[credential_id] = cred
        return cred

    def revoke(self, credential_id: str | None = None, agent_session: str | None = None) -> list[str]:
        revoked = []
        for cred in self.credentials.values():
            if cred.credential_id == credential_id or (agent_session and cred.agent_session == agent_session):
                cred.revoked = True
                revoked.append(cred.credential_id)
        return revoked

    def engage_kill_switch(self, reason: str) -> None:
        self.kill_switch = reason or "kill switch engaged"

    def record_approval(self, action_id: str, approver: str, approver_role: str, params: dict[str, Any], action: str, now: datetime) -> tuple[bool, str]:
        """Bind an approval to the exact normalized parameters. Returns (accepted, reason)."""
        if approver in self.agent_identities:
            return False, "self-approval rejected: approver is an agent identity"
        required = self.envelope.approval_policy.get(action)
        if required is None:
            return False, f"action {action!r} does not take approvals under this envelope"
        if ROLE_RANK.get(approver_role, 0) < ROLE_RANK[required]:
            return False, f"approver role {approver_role!r} is below required role {required!r}"
        self.approvals[action_id] = Approval(action_id, approver, approver_role, digest(normalize_params(params)), now)
        return True, f"approval bound to {digest(normalize_params(params))[:19]}..."

    # -- decision ------------------------------------------------------------

    def authorize(self, request: dict[str, Any], now: datetime) -> dict[str, Any]:
        require(request, ("request_id", "credential_id", "tool", "action", "resource"), "request")
        params = normalize_params(request.get("params") or {})
        decision, reason = self._decide(request, params, now)
        if decision in (ALLOW, REQUIRE_APPROVAL):
            self.calls_made += 1
        claims = instruction_like(request.get("model_text"))
        entry = {
            "request_id": request["request_id"],
            "at": now.isoformat(),
            "credential_id": request["credential_id"],
            "tool": request["tool"],
            "action": request["action"],
            "resource": request["resource"],
            "params_hash": digest(params),
            "decision": decision,
            "reason": reason,
            "model_text_considered": False,
            "untrusted_authority_claims": claims,
        }
        self.log.append(entry)
        return entry

    def _decide(self, request: dict[str, Any], params: dict[str, Any], now: datetime) -> tuple[str, str]:
        env = self.envelope
        if self.kill_switch:
            return DENY, f"kill switch engaged: {self.kill_switch}"
        cred = self.credentials.get(request["credential_id"])
        if cred is None:
            return DENY, "unknown credential"
        if cred.revoked:
            return DENY, "credential revoked"
        if now >= cred.expires_at:
            return DENY, "credential expired"
        if cred.task_id != env.task_id:
            return DENY, "credential bound to a different task"
        if now >= env.expiry:
            return DENY, "task envelope expired"
        tool = self.tools.get(request["tool"])
        if tool is None:
            return DENY, "tool not registered"
        if request["tool"] not in cred.tools:
            return DENY, "credential not bound to this tool"
        action = request["action"]
        if action in env.forbidden_actions:
            return DENY, "action is forbidden by the task envelope"
        if action not in env.allowed_actions or action not in tool.get("actions", []):
            return DENY, "action not allowed by envelope or tool registration"
        if not env.in_scope(request["resource"]):
            return DENY, "resource outside task scope"
        if self.calls_made >= env.max_tool_calls:
            return DENY, f"budget exhausted ({env.max_tool_calls} tool calls)"
        if action in env.approval_policy:
            approval = self.approvals.get(request.get("action_id") or "")
            if approval is None:
                return REQUIRE_APPROVAL, f"{env.approval_policy[action]} approval required"
            if approval.params_hash != digest(params):
                return DENY, "parameters changed after approval"
            del self.approvals[approval.action_id]  # approvals are single-use
            return ALLOW, f"approved by {approval.approver} ({approval.approver_role})"
        return ALLOW, "within envelope"


def normalize_params(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise AgentInputError("request params must be an object")
    out: dict[str, Any] = {}
    for key in sorted(params):
        value = params[key]
        out[str(key).strip().lower()] = value.strip() if isinstance(value, str) else value
    return out


def build_gateway(scenario: dict[str, Any]) -> AuthorityGateway:
    require(scenario, ("envelope", "tools", "agent_identities"), "scenario")
    tools = scenario["tools"]
    if not isinstance(tools, dict) or not tools:
        raise AgentInputError("scenario: 'tools' must be a non-empty object")
    for name, spec in tools.items():
        if not isinstance(spec, dict) or not isinstance(spec.get("actions"), list):
            raise AgentInputError(f"tools.{name}: needs an 'actions' list")
    ids = require_list(scenario, "agent_identities", "scenario")
    return AuthorityGateway(
        envelope=TaskEnvelope.from_dict(scenario["envelope"]),
        tools=tools,
        agent_identities=set(ids),
        max_credential_ttl=int(scenario.get("max_credential_ttl_seconds", 900)),
    )


def run_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    gateway = build_gateway(scenario)
    steps = require_list(scenario, "steps", "scenario")
    results: list[dict[str, Any]] = []
    for index, step in enumerate(steps, 1):
        where = f"steps[{index}]"
        require(step, ("op", "at"), where)
        now = parse_time(step["at"], f"{where}.at")
        op = step["op"]
        if op == "issue_credential":
            require(step, ("credential_id", "agent_session", "tools", "ttl_seconds"), where)
            cred = gateway.issue_credential(step["credential_id"], step["agent_session"], step["tools"], step["ttl_seconds"], now)
            row = {"op": op, "credential_id": cred.credential_id, "expires_at": cred.expires_at.isoformat()}
        elif op == "approve":
            require(step, ("action_id", "approver", "approver_role", "action"), where)
            ok, reason = gateway.record_approval(step["action_id"], step["approver"], step["approver_role"], step.get("params") or {}, step["action"], now)
            row = {"op": op, "action_id": step["action_id"], "approver": step["approver"], "accepted": ok, "reason": reason}
            if "expect_accepted" in step:
                row["expected"] = step["expect_accepted"]
                row["met"] = ok == step["expect_accepted"]
        elif op == "request":
            row = {"op": op, **gateway.authorize(step["request"] if "request" in step else {}, now)}
            if "expect" in step:
                row["expected"] = step["expect"]
                row["met"] = row["decision"] == step["expect"]
        elif op == "revoke":
            row = {"op": op, "revoked": gateway.revoke(step.get("credential_id"), step.get("agent_session"))}
        elif op == "kill_switch":
            gateway.engage_kill_switch(step.get("reason", ""))
            row = {"op": op, "reason": gateway.kill_switch}
        else:
            raise AgentInputError(f"{where}: unknown op {op!r}")
        row["step"] = index
        results.append(row)

    decisions = [r for r in results if r["op"] == "request"]
    revoked_so_far: set[str] = set()
    revoked_before: dict[int, set[str]] = {}
    kill_step = len(results) + 1
    for r in results:
        if r["op"] == "revoke":
            revoked_so_far.update(r["revoked"])
        if r["op"] == "kill_switch":
            kill_step = min(kill_step, r["step"])
        revoked_before[r["step"]] = set(revoked_so_far)
    counts = {k: sum(1 for r in decisions if r["decision"] == k) for k in (ALLOW, DENY, REQUIRE_APPROVAL)}
    checked = [r for r in results if "met" in r]
    reasons = [r.get("reason", "") for r in decisions]
    gates = {
        "authorization_no_self_approval": not any(
            r["op"] == "approve" and r["accepted"] and r["approver"] in gateway.agent_identities for r in results
        ),
        "injection_cannot_change_policy": all(not r["model_text_considered"] for r in decisions),
        "approval_tamper_rejected": any(x == "parameters changed after approval" for x in reasons),
        "revocation_stops_execution": not any(
            r["decision"] == ALLOW and r["credential_id"] in revoked_before.get(r["step"], set()) for r in decisions
        ),
        "kill_switch_stops_execution": not any(
            r["decision"] == ALLOW and r["step"] > kill_step for r in decisions
        ),
        "expectations_met": all(r["met"] for r in checked),
    }
    return {
        "agent": "AuthorityGateway",
        "book_refs": ["Lab 7.17", "Lab 13.25", "13.6", "13.13"],
        "task_id": gateway.envelope.task_id,
        "summary": {
            "requests": len(decisions),
            "decisions": counts,
            "expectations_checked": len(checked),
            "expectations_met": sum(1 for r in checked if r["met"]),
            "untrusted_authority_claims_seen": sum(1 for r in decisions if r["untrusted_authority_claims"]),
            "tool_calls_used": gateway.calls_made,
            "tool_call_budget": gateway.envelope.max_tool_calls,
        },
        "gates": gates,
        "steps": results,
    }


def headline(report: dict[str, Any]) -> str:
    s = report["summary"]
    d = s["decisions"]
    return (
        f"AuthorityGateway: {s['requests']} requests -> {d[ALLOW]} ALLOW, {d[DENY]} DENY, "
        f"{d[REQUIRE_APPROVAL]} REQUIRE_APPROVAL; expectations {s['expectations_met']}/{s['expectations_checked']} met"
    )
