"""Tests for the SupplyChainSentinel agent (Lab 17.26)."""

from __future__ import annotations

import copy

import pytest

from agentforensics.agents.common import AgentInputError, bundled_scenario, load_scenario
from agentforensics.agents.supplychain import SupplyChainSentinel, alias_drift, headline, run_scenario, sign_attestation


@pytest.fixture()
def scenario():
    return load_scenario(bundled_scenario("supplychain_scenario.json"))


@pytest.fixture()
def sentinel(scenario):
    return SupplyChainSentinel.from_scenario(scenario)


def test_bundled_demo_passes_all_gates(scenario):
    report = run_scenario(scenario)
    assert all(report["gates"].values())
    assert report["summary"]["promotions_blocked"] == 2
    assert report["blast_radius"]["affected_releases"] == ["rel-1.1", "rel-1.1-noeval"]
    assert report["recall"]["restored"] == {"prod": "rel-1.0", "staging": "rel-1.0"}
    assert "SupplyChainSentinel:" in headline(report)


def test_lineage_descendants(sentinel):
    assert sentinel.descendants("tokenizer-lib-3.1") == ["adapter-v2", "container-v2", "tokenizer-lib-3.1"]
    assert "adapter-v1" in sentinel.descendants("base-model-v1")


def test_release_closure_includes_ancestors(sentinel):
    assert {"base-model-v1", "ds-train-v1"} <= sentinel.closure("rel-1.0")


def test_good_release_is_promotable(sentinel):
    assert sentinel.promotion_gate("rel-1.0") == {"release_id": "rel-1.0", "promotable": True, "reasons": []}


def test_unattested_and_uneval_releases_blocked(sentinel):
    assert "adapter-x: missing attestation" in sentinel.promotion_gate("rel-1.2-rc")["reasons"]
    assert "security/quality evaluation not passed" in sentinel.promotion_gate("rel-1.1-noeval")["reasons"]


def test_tampered_content_fails_digest(sentinel):
    sentinel.artifacts["prompt-v1"]["content"] = "system prompt template v1 (edited)"
    assert "digest does not match content" in sentinel.verify_artifact("prompt-v1")
    assert not sentinel.promotion_gate("rel-1.0")["promotable"]


def test_forged_signature_and_untrusted_builder(sentinel):
    sentinel.attestations["prompt-v1"]["signature"] = "0" * 64
    assert "attestation signature invalid" in sentinel.verify_artifact("prompt-v1")
    a = sentinel.artifacts["eval-v1"]
    sentinel.attestations["eval-v1"] = sign_attestation(sentinel.attestation_key, "eval-v1", a["digest"], "builder:laptop")
    assert "untrusted builder 'builder:laptop'" in sentinel.verify_artifact("eval-v1")


def test_missing_artifact_type_blocks_promotion(sentinel):
    sentinel.releases["rel-1.0"]["artifacts"] = ["adapter-v1", "prompt-v1", "container-v1"]
    assert "missing artifact type: eval_set" in sentinel.promotion_gate("rel-1.0")["reasons"]


def test_compromise_blocks_and_recall_restores(sentinel):
    sentinel.promote("rel-1.1", "prod")
    radius = sentinel.mark_compromised("tokenizer-lib-3.1")
    assert radius["affected_deployments"] == ["prod", "staging"] or "prod" in radius["affected_deployments"]
    assert not sentinel.promote("rel-1.1", "prod")["promotable"]
    result = sentinel.recall("tokenizer-lib-3.1")
    assert result["restored"]["prod"] == "rel-1.0"
    assert sentinel.verify_running_state({"prod": "rel-1.0"})["matches"]


def test_recall_without_safe_predecessor_is_unresolved(sentinel):
    sentinel.releases["rel-1.1"].pop("predecessor")
    sentinel.promote("rel-1.1", "prod")
    sentinel.mark_compromised("tokenizer-lib-3.1")
    result = sentinel.recall("tokenizer-lib-3.1")
    assert result["unresolved"] == ["prod"]


def test_alias_drift():
    findings = alias_drift([
        {"alias": "a", "pinned_version": "v1", "observed_version": "v2"},
        {"alias": "b", "pinned_version": "v1", "observed_version": "v1"},
    ])
    assert [f["alias"] for f in findings] == ["a"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("attestation_key"),
        lambda d: d["artifacts"].append(copy.deepcopy(d["artifacts"][0])),
        lambda d: d["artifacts"][4].update(parents=["ghost"]),
        lambda d: d["releases"][0].update(artifacts=["ghost"]),
        lambda d: d.update(deployments={"prod": "rel-9"}),
        lambda d: d["incident"].update(compromised_artifact="ghost"),
    ],
)
def test_malformed_scenarios_raise_input_error(scenario, mutate):
    data = copy.deepcopy(scenario)
    mutate(data)
    with pytest.raises(AgentInputError):
        run_scenario(data)
