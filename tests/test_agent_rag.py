"""Tests for the DataSteward agent (Labs 6.17, 19.29)."""

from __future__ import annotations

import copy

import pytest

from agentforensics.agents.common import ALLOW, DENY, AgentInputError, bundled_scenario, load_scenario
from agentforensics.agents.rag_authz import DataSteward, headline, route_request, run_scenario

ENG = {"user_id": "u-eng", "tenant": "tenant-a", "groups": ["engineering"], "clearance": "internal"}
CORP = {"user_id": "u-corp", "tenant": "tenant-a", "groups": ["corp-dev"], "clearance": "restricted"}


@pytest.fixture()
def scenario():
    return load_scenario(bundled_scenario("rag_scenario.json"))


@pytest.fixture()
def steward(scenario):
    s = DataSteward()
    for doc in scenario["documents"]:
        s.ingest(doc)
    return s


def test_bundled_demo_passes_all_gates(scenario):
    report = run_scenario(scenario)
    assert all(report["gates"].values())
    assert report["summary"]["checks_met"] == report["summary"]["checks"] == 14
    assert report["summary"]["chunks_quarantined"] == 1
    assert "DataSteward:" in headline(report)


def test_chunks_inherit_security_metadata_and_lineage(steward):
    chunk = steward.chunks["A-acq-memo#c1"]
    assert chunk["classification"] == "restricted"
    assert chunk["allowed_groups"] == ["corp-dev"]
    assert chunk["source_hash"] == steward.documents["A-acq-memo"]["source_hash"]
    assert steward.lineage["A-acq-memo"] == ["A-acq-memo#c1"]


def test_filter_happens_before_ranking(steward):
    out = steward.retrieve(ENG, "acquisition memo valuation")
    assert out["results"] == []
    assert out["trace"]["filtered_out_before_ranking"] > 0


def test_authorized_user_gets_restricted_doc(steward):
    out = steward.retrieve(CORP, "acquisition valuation")
    assert out["trace"]["returned_document_ids"] == ["A-acq-memo"]


def test_cross_tenant_never_returned(steward):
    b_user = {"user_id": "b", "tenant": "tenant-b", "groups": ["legal"], "clearance": "restricted"}
    docs = steward.retrieve(b_user, "remote work policy acquisition memo", k=10)["trace"]["returned_document_ids"]
    assert docs and all(d.startswith("B-") for d in docs)


def test_permissions_evaluated_at_query_time(steward):
    assert steward.retrieve(CORP, "acquisition valuation")["results"]
    demoted = {**CORP, "groups": ["support"]}
    assert steward.retrieve(demoted, "acquisition valuation")["results"] == []


def test_credential_material_quarantined(steward):
    assert "A-ops-runbook#c1" not in steward.chunks
    assert steward.quarantined[0]["reason"] == "credential material"
    assert steward.retrieve(ENG, "staging database password")["results"] == []


def test_injected_text_is_labeled_untrusted(steward):
    results = steward.retrieve(ENG, "production deployments change ticket")["results"]
    assert results[0]["trust"] == "untrusted_evidence"
    assert results[0]["instruction_like"] is True


def test_traces_hold_ids_not_text(steward):
    steward.retrieve(CORP, "acquisition valuation")
    trace = steward.traces[-1]
    assert "Bluefinch" not in str(trace)
    assert trace["query_hash"].startswith("sha256:")


def test_deletion_propagates_to_all_indexes(steward):
    record = steward.delete_source("A-customer-7781")
    assert record["residual_chunks"] == 0
    assert all(v == ["A-customer-7781#c1"] for v in record["removed_from"].values())
    assert not steward.is_retrievable("A-customer-7781")
    with pytest.raises(AgentInputError):
        steward.delete_source("A-customer-7781")


def test_provider_routing():
    providers = {"internal": {"max_classification": "restricted"}, "public": {"max_classification": "internal"}}
    assert route_request("confidential", "public", providers)["decision"] == DENY
    assert route_request("confidential", "internal", providers)["decision"] == ALLOW
    assert route_request("public", "unknown", providers)["decision"] == DENY


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["documents"][0].update(classification="top-secret"),
        lambda d: d["documents"].append(copy.deepcopy(d["documents"][0])),
        lambda d: d["documents"][0].update(allowed_groups="*"),
        lambda d: d["steps"].append({"op": "query", "user_id": "ghost", "query": "x"}),
        lambda d: d["steps"].append({"op": "delete", "document_id": "missing"}),
        lambda d: d.update(documents=[]),
    ],
)
def test_malformed_scenarios_raise_input_error(scenario, mutate):
    data = copy.deepcopy(scenario)
    mutate(data)
    with pytest.raises(AgentInputError):
        run_scenario(data)
