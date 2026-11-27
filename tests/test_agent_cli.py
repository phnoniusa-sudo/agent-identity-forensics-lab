"""CLI tests for the five rule-based agents."""

from __future__ import annotations

import json

import pytest

from agentforensics.agents.common import bundled_scenario
from agentforensics.cli import main


@pytest.mark.parametrize(
    "key,prefix",
    [("gateway", "AuthorityGateway:"), ("rag", "DataSteward:"), ("supplychain", "SupplyChainSentinel:"),
     ("soc", "SOCCopilot SOC-0107:"), ("risk", "RiskStrategist:")],
)
def test_agent_demo_and_run(key, prefix, tmp_path, capsys):
    out = tmp_path / f"{key}.json"
    assert main([key, "demo", "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert text.startswith(prefix)
    assert "FAIL" not in text
    assert json.loads(out.read_text(encoding="utf-8"))["agent"]
    assert main([key, "run", "--input", str(bundled_scenario(f"{key}_scenario.json"))]) == 0


def test_agents_listing(capsys):
    assert main(["agents"]) == 0
    assert "SupplyChainSentinel" in capsys.readouterr().out


def test_agent_run_bad_input_exits_2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    assert main(["gateway", "run", "--input", str(bad)]) == 2
    assert "scenario must be a JSON object" in capsys.readouterr().err
    assert main(["risk", "run", "--input", str(tmp_path / "missing.json")]) == 2


def test_agent_run_exits_1_when_a_gate_fails(tmp_path, capsys):
    data = json.loads(bundled_scenario("gateway_scenario.json").read_text(encoding="utf-8"))
    data["steps"][1]["expect"] = "DENY"  # deliberately wrong expectation
    path = tmp_path / "gw.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert main(["gateway", "run", "--input", str(path)]) == 1
    assert "gate expectations_met: FAIL" in capsys.readouterr().out
