"""Command-line interface for the Agent Identity Forensics Lab offline MVP."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from importlib.resources import files
from pathlib import Path
from typing import Sequence

from agentforensics import __version__
from agentforensics.agents import AGENTS
from agentforensics.engine import InputError, analyze, load_events
from agentforensics.evidence import verify_chain, write_chain
from agentforensics.render import render_html


def _run_analysis(input_path: Path, out_dir: Path) -> int:
    events = load_events(input_path)
    report = analyze(events, input_path.name)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_chain(events, out_dir / "evidence.jsonl")
    render_html(report, out_dir / "report.html")
    summary = report["summary"]
    print(f"Analysis complete: {out_dir.resolve()}")
    print(f"  tasks: {summary['tasks_analyzed']}  events: {summary['events_analyzed']}  findings: {summary['findings_total']}")
    print(f"  report: {out_dir / 'report.html'}")
    print(f"  evidence: {out_dir / 'evidence.jsonl'}")
    for level, count in summary["severity_counts"].items():
        if count:
            print(f"  {level}: {count}")
    return 0


AGENT_HELP = {
    "gateway": "AuthorityGateway: task envelopes, policy outside the model, approval binding, revocation",
    "rag": "DataSteward: permission-aware retrieval, lineage, deletion propagation, provider routing",
    "supplychain": "SupplyChainSentinel: AI BOM, attestation, promotion gates, blast radius, recall",
    "soc": "SOCCopilot: evidence-grounded case review, untrusted ticket text, approval-gated actions",
    "risk": "RiskStrategist: evidence-backed risk register, exceptions, KRI/KCI, 30/90/180-day roadmap",
}


def _run_agent(key: str, mode: str, input_path: Path | None, out: Path | None) -> int:
    from importlib import import_module

    from agentforensics.agents.common import bundled_scenario, load_scenario, write_report

    module_name, _ = AGENTS[key]
    module = import_module(f"agentforensics.agents.{module_name}")
    path = bundled_scenario(f"{key}_scenario.json") if mode == "demo" else input_path
    report = module.run_scenario(load_scenario(path))
    print(module.headline(report))
    for gate, ok in (report.get("gates") or {}).items():
        print(f"  gate {gate}: {'PASS' if ok else 'FAIL'}")
    if out is not None:
        write_report(report, out)
        print(f"  report: {out}")
    return 0 if all((report.get("gates") or {}).values()) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentforensics", description="Offline AI-agent identity and authorization review")
    parser.add_argument("--version", action="version", version=f"agentforensics {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="analyze the bundled synthetic incident dataset")
    demo.add_argument("--out", type=Path, default=Path("runs/demo"), help="output folder (default: runs/demo)")

    run = sub.add_parser("analyze", help="analyze a JSONL event file")
    run.add_argument("--input", required=True, type=Path, help="path to a JSONL event file")
    run.add_argument("--out", type=Path, default=Path("runs/latest"), help="output folder")

    verify = sub.add_parser("verify", help="verify a generated hash-linked evidence file")
    verify.add_argument("--input", required=True, type=Path, help="path to evidence.jsonl")

    sub.add_parser("agents", help="list the rule-based defensive agents")
    for key, help_text in AGENT_HELP.items():
        agent = sub.add_parser(key, help=help_text, description=help_text)
        modes = agent.add_subparsers(dest="mode", required=True)
        a_demo = modes.add_parser("demo", help="run the bundled synthetic scenario")
        a_demo.add_argument("--out", type=Path, default=None, help="optional path for the JSON report")
        a_run = modes.add_parser("run", help="run a scenario JSON file")
        a_run.add_argument("--input", required=True, type=Path, help="path to a scenario JSON file")
        a_run.add_argument("--out", type=Path, default=None, help="optional path for the JSON report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "demo":
            sample = Path(str(files("agentforensics").joinpath("data/sample_events.jsonl")))
            return _run_analysis(sample, args.out)
        if args.command == "analyze":
            return _run_analysis(args.input, args.out)
        if args.command == "agents":
            for key, (module_name, name) in AGENTS.items():
                print(f"{key:12} {name:20} agentforensics.agents.{module_name}")
            return 0
        if args.command in AGENTS:
            return _run_agent(args.command, args.mode, getattr(args, "input", None), args.out)
        ok, detail = verify_chain(args.input)
        print(("PASS: " if ok else "FAIL: ") + detail)
        return 0 if ok else 1
    except (InputError, OSError) as exc:
        print(f"agentforensics: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
