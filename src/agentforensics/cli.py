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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "demo":
            sample = Path(str(files("agentforensics").joinpath("data/sample_events.jsonl")))
            return _run_analysis(sample, args.out)
        if args.command == "analyze":
            return _run_analysis(args.input, args.out)
        ok, detail = verify_chain(args.input)
        print(("PASS: " if ok else "FAIL: ") + detail)
        return 0 if ok else 1
    except (InputError, OSError) as exc:
        print(f"agentforensics: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
