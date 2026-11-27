"""SupplyChainSentinel: AI bill of materials, provenance and recall for a synthetic release pipeline.

Grounded in the book's Lab 17.26 (trace and revoke a compromised AI artifact)
and case study 17.27 ("The Model Name Stayed the Same").

Rules implemented:

- AI BOM inventory of model, adapter, dataset, prompt, container and eval set,
  each with a synthetic content digest and parent links (lineage graph).
- Mock build attestations: an HMAC over ``artifact_id|digest|builder`` with a
  lab-only key. This demonstrates the check; it is not a signing service.
- Promotion gates: required artifact types present, digests match content,
  attestations verify, no compromised or revoked artifact, evaluation passed.
- Blast radius: every descendant artifact, release and deployment of a
  compromised artifact.
- Recall: revoke affected releases, restore the newest known-good predecessor,
  verify the running state matches the approved inventory.
- Alias drift: compare a provider alias's observed resolution with the pinned version.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

from agentforensics.agents.common import AgentInputError, digest, hmac_sign, hmac_verify, require, require_list

REQUIRED_TYPES = ("model", "adapter", "dataset", "prompt", "container", "eval_set")


def attestation_message(artifact_id: str, artifact_digest: str, builder: str) -> str:
    return f"{artifact_id}|{artifact_digest}|{builder}"


@dataclass
class SupplyChainSentinel:
    artifacts: dict[str, dict[str, Any]]
    releases: dict[str, dict[str, Any]]
    deployments: dict[str, str]
    attestations: dict[str, dict[str, Any]]
    attestation_key: str
    trusted_builders: set[str]
    compromised: set[str] = field(default_factory=set)
    revoked_releases: set[str] = field(default_factory=set)
    events: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_scenario(cls, scenario: dict[str, Any]) -> "SupplyChainSentinel":
        artifacts: dict[str, dict[str, Any]] = {}
        for a in require_list(scenario, "artifacts", "scenario"):
            require(a, ("artifact_id", "type", "content"), "artifact")
            if a["artifact_id"] in artifacts:
                raise AgentInputError(f"duplicate artifact_id {a['artifact_id']!r}")
            item = dict(a)
            item.setdefault("parents", [])
            item.setdefault("digest", digest(a["content"]))
            artifacts[a["artifact_id"]] = item
        for a in artifacts.values():
            missing = [p for p in a["parents"] if p not in artifacts]
            if missing:
                raise AgentInputError(f"artifact {a['artifact_id']}: unknown parents {missing}")
        releases = {}
        for r in require_list(scenario, "releases", "scenario"):
            require(r, ("release_id", "artifacts"), "release")
            unknown = [x for x in r["artifacts"] if x not in artifacts]
            if unknown:
                raise AgentInputError(f"release {r['release_id']}: unknown artifacts {unknown}")
            releases[r["release_id"]] = dict(r)
        deployments = dict(scenario.get("deployments") or {})
        for env, rel in deployments.items():
            if rel not in releases:
                raise AgentInputError(f"deployment {env}: unknown release {rel!r}")
        att = {}
        for x in scenario.get("attestations") or []:
            require(x, ("artifact_id", "digest", "builder", "signature"), "attestation")
            att[x["artifact_id"]] = x
        key = scenario.get("attestation_key")
        if not isinstance(key, str) or not key:
            raise AgentInputError("scenario: attestation_key (lab-only HMAC key) is required")
        return cls(artifacts, releases, deployments, att, key, set(scenario.get("trusted_builders") or []))

    # -- graph ---------------------------------------------------------------

    def children(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {a: [] for a in self.artifacts}
        for a in self.artifacts.values():
            for p in a["parents"]:
                out[p].append(a["artifact_id"])
        return out

    def descendants(self, artifact_id: str) -> list[str]:
        kids = self.children()
        seen, queue = {artifact_id}, deque([artifact_id])
        while queue:
            for child in kids[queue.popleft()]:
                if child not in seen:
                    seen.add(child)
                    queue.append(child)
        return sorted(seen)

    def closure(self, release_id: str) -> set[str]:
        """All artifacts in a release plus their ancestors."""
        seen: set[str] = set()
        stack = list(self.releases[release_id]["artifacts"])
        while stack:
            a = stack.pop()
            if a not in seen:
                seen.add(a)
                stack.extend(self.artifacts[a]["parents"])
        return seen

    # -- verification --------------------------------------------------------

    def verify_artifact(self, artifact_id: str) -> list[str]:
        a = self.artifacts[artifact_id]
        problems = []
        if a["digest"] != digest(a["content"]):
            problems.append("digest does not match content")
        att = self.attestations.get(artifact_id)
        if att is None:
            problems.append("missing attestation")
        else:
            if att["digest"] != a["digest"]:
                problems.append("attestation digest mismatch")
            if att["builder"] not in self.trusted_builders:
                problems.append(f"untrusted builder {att['builder']!r}")
            if not hmac_verify(self.attestation_key, attestation_message(artifact_id, att["digest"], att["builder"]), att["signature"]):
                problems.append("attestation signature invalid")
        if artifact_id in self.compromised:
            problems.append("artifact marked compromised")
        return problems

    def promotion_gate(self, release_id: str) -> dict[str, Any]:
        if release_id not in self.releases:
            raise AgentInputError(f"unknown release {release_id!r}")
        rel = self.releases[release_id]
        closure = self.closure(release_id)
        types = {self.artifacts[a]["type"] for a in closure}
        reasons = [f"missing artifact type: {t}" for t in REQUIRED_TYPES if t not in types]
        for a in sorted(closure):
            reasons += [f"{a}: {p}" for p in self.verify_artifact(a)]
        if release_id in self.revoked_releases:
            reasons.append("release revoked")
        if not rel.get("eval_passed", False):
            reasons.append("security/quality evaluation not passed")
        return {"release_id": release_id, "promotable": not reasons, "reasons": reasons}

    def promote(self, release_id: str, env: str) -> dict[str, Any]:
        gate = self.promotion_gate(release_id)
        if gate["promotable"]:
            self.deployments[env] = release_id
        self.events.append({"event": "promote", "release_id": release_id, "env": env, "allowed": gate["promotable"]})
        return {**gate, "env": env}

    # -- incident ------------------------------------------------------------

    def blast_radius(self, artifact_id: str) -> dict[str, Any]:
        if artifact_id not in self.artifacts:
            raise AgentInputError(f"unknown artifact {artifact_id!r}")
        affected = set(self.descendants(artifact_id))
        releases = sorted(r for r in self.releases if self.closure(r) & affected)
        deployments = sorted(env for env, rel in self.deployments.items() if rel in releases)
        return {"artifact_id": artifact_id, "affected_artifacts": sorted(affected), "affected_releases": releases, "affected_deployments": deployments}

    def mark_compromised(self, artifact_id: str) -> dict[str, Any]:
        radius = self.blast_radius(artifact_id)
        self.compromised.add(artifact_id)
        self.events.append({"event": "compromised", **radius})
        return radius

    def recall(self, artifact_id: str) -> dict[str, Any]:
        radius = self.blast_radius(artifact_id)
        self.revoked_releases.update(radius["affected_releases"])
        restored, unresolved = {}, []
        for env in radius["affected_deployments"]:
            candidate = self.releases[self.deployments[env]].get("predecessor")
            while candidate and not self.promotion_gate(candidate)["promotable"]:
                candidate = self.releases[candidate].get("predecessor")
            if candidate:
                self.deployments[env] = candidate
                restored[env] = candidate
            else:
                self.deployments.pop(env)
                unresolved.append(env)
        self.events.append({"event": "recall", "revoked": radius["affected_releases"], "restored": restored, "unresolved": unresolved})
        return {"revoked_releases": radius["affected_releases"], "restored": restored, "unresolved": unresolved}

    def verify_running_state(self, approved: dict[str, str]) -> dict[str, Any]:
        mismatches = {env: {"running": self.deployments.get(env), "approved": rel} for env, rel in approved.items() if self.deployments.get(env) != rel}
        unsafe = {env: rel for env, rel in self.deployments.items() if not self.promotion_gate(rel)["promotable"]}
        return {"matches": not mismatches and not unsafe, "mismatches": mismatches, "unsafe_running": unsafe}


def alias_drift(aliases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for a in aliases:
        require(a, ("alias", "pinned_version", "observed_version"), "alias")
        if a["pinned_version"] != a["observed_version"]:
            findings.append({
                "alias": a["alias"],
                "pinned_version": a["pinned_version"],
                "observed_version": a["observed_version"],
                "action": "record resolved version, re-run evaluation and reassess risk before continued use",
            })
    return findings


def sign_attestation(key: str, artifact_id: str, artifact_digest: str, builder: str) -> dict[str, str]:
    """Helper used by fixtures and tests to create a mock attestation."""
    return {"artifact_id": artifact_id, "digest": artifact_digest, "builder": builder,
            "signature": hmac_sign(key, attestation_message(artifact_id, artifact_digest, builder))}


def run_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    s = SupplyChainSentinel.from_scenario(scenario)
    initial_gates = {r: s.promotion_gate(r) for r in sorted(s.releases)}
    promotions = [s.promote(p["release_id"], p["env"]) for p in scenario.get("promotions") or []]
    incident = scenario.get("incident") or {}
    radius = recall = verification = None
    if incident.get("compromised_artifact"):
        radius = s.mark_compromised(incident["compromised_artifact"])
        recall = s.recall(incident["compromised_artifact"])
        verification = s.verify_running_state(incident.get("approved_state") or {})
    drift = alias_drift(scenario.get("aliases") or [])
    blocked_after = [s.promote(r, "prod-retry") for r in (radius or {}).get("affected_releases", [])]
    gates = {
        "inventory": all(not [x for x in g["reasons"] if x.startswith("missing artifact type")] for g in initial_gates.values()),
        "lineage": bool(radius and radius["affected_artifacts"]),
        "promotion": all(not p["promotable"] for p in promotions if initial_gates[p["release_id"]]["reasons"]),
        "revocation": all(not p["promotable"] for p in blocked_after),
        "recovery": bool(recall and not recall["unresolved"]),
        "verification": bool(verification and verification["matches"]),
        "drift_check_ran": isinstance(scenario.get("aliases"), list),
    }
    return {
        "agent": "SupplyChainSentinel",
        "book_refs": ["Lab 17.26", "17.27"],
        "summary": {
            "artifacts": len(s.artifacts),
            "releases": len(s.releases),
            "promotions_attempted": len(promotions),
            "promotions_blocked": sum(1 for p in promotions if not p["promotable"]),
            "affected_artifacts": len((radius or {}).get("affected_artifacts", [])),
            "affected_releases": len((radius or {}).get("affected_releases", [])),
            "affected_deployments": len((radius or {}).get("affected_deployments", [])),
            "alias_drift_findings": len(drift),
        },
        "gates": gates,
        "initial_gates": initial_gates,
        "promotions": promotions,
        "blast_radius": radius,
        "recall": recall,
        "running_state": verification,
        "alias_drift": drift,
        "events": s.events,
    }


def headline(report: dict[str, Any]) -> str:
    s = report["summary"]
    passed = sum(1 for v in report["gates"].values() if v)
    return (
        f"SupplyChainSentinel: {s['artifacts']} artifacts, {s['promotions_blocked']}/{s['promotions_attempted']} promotions blocked; "
        f"compromise reaches {s['affected_artifacts']} artifacts, {s['affected_releases']} releases, {s['affected_deployments']} deployments; "
        f"{s['alias_drift_findings']} alias drift; gates {passed}/{len(report['gates'])} pass"
    )
