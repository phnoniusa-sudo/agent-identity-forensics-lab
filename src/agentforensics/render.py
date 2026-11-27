"""Render a self-contained HTML incident report."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any


def render_html(report: dict[str, Any], path: Path) -> None:
    summary = report["summary"]
    cards = "".join(
        f'<div class="card"><span>{html.escape(level.title())}</span><strong>{count}</strong></div>'
        for level, count in summary["severity_counts"].items()
    )
    findings = []
    for item in report["findings"]:
        refs = ", ".join(item["evidence_event_ids"])
        findings.append(
            "<tr>"
            f"<td><b class='{html.escape(item['severity'])}'>{html.escape(item['severity'].upper())}</b></td>"
            f"<td>{html.escape(item['title'])}<small>{html.escape(item['code'])}</small></td>"
            f"<td>{html.escape(item['detail'])}<small>Evidence: {html.escape(refs)}</small></td>"
            f"<td>{html.escape(item['recommended_response'])}</td></tr>"
        )
    timelines = []
    for case in report["cases"]:
        events = "".join(
            "<li>"
            f"<time>{html.escape(event['timestamp'])}</time> "
            f"<b>{html.escape(event['event_type'])}</b> — {html.escape(event.get('summary', ''))}"
            f"<small>{html.escape(event['event_id'])}</small></li>"
            for event in case["timeline"]
        )
        timelines.append(
            f"<section><h3>Task {html.escape(case['task_id'])}</h3>"
            f"<p>Requester: {html.escape(str(case['human_requester'] or 'unknown'))} · "
            f"Agent: {html.escape(str(case['agent_id'] or 'unknown'))} · "
            f"Principal: {html.escape(str(case['principal_id'] or 'unknown'))}</p>"
            f"<ol>{events}</ol></section>"
        )
    data_label = "Synthetic demo data" if report["synthetic_data_only"] else "Review input provenance"
    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Identity Forensics Lab Incident Report</title><style>
:root{{--ink:#17212b;--muted:#64748b;--line:#dbe3ec;--paper:#f4f7fb;--blue:#185adb}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1100px;margin:36px auto;padding:0 20px}}header{{background:#10223d;color:white;padding:28px;border-radius:18px}}
header p{{color:#cbd8eb;margin-bottom:0}}.tag{{display:inline-block;border:1px solid #8ba7d5;border-radius:999px;padding:4px 10px;font-size:12px}}
.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}}.card,section,.panel{{background:white;border:1px solid var(--line);border-radius:14px;padding:16px}}
.card span{{display:block;color:var(--muted)}}.card strong{{font-size:28px}}.critical{{color:#b42318}}.high{{color:#d97706}}.medium{{color:#8a6100}}.low{{color:#2563eb}}
table{{width:100%;border-collapse:collapse;background:white}}th,td{{text-align:left;vertical-align:top;padding:12px;border-bottom:1px solid var(--line)}}th{{color:var(--muted);font-size:12px;text-transform:uppercase}}
small{{display:block;color:var(--muted);font-size:12px;margin-top:4px}}section{{margin:12px 0}}ol{{padding-left:24px}}li{{padding:8px 0;border-bottom:1px solid #edf1f5}}time{{color:var(--muted);font-variant-numeric:tabular-nums}}
.note{{color:var(--muted);font-size:13px}}@media(max-width:720px){{.cards{{grid-template-columns:repeat(2,1fr)}}.table-wrap{{overflow:auto}}}}
</style></head><body><main>
<header><span class="tag">{html.escape(data_label)}</span><h1>Agent Identity Forensics Lab Incident Report</h1>
<p>Identity, mandate, permission, approval, and tool-action review</p></header>
<div class="cards">{cards}</div>
<div class="panel"><b>Run summary:</b> {summary['tasks_analyzed']} tasks · {summary['events_analyzed']} events · {summary['findings_total']} findings</div>
<h2>Findings</h2><div class="table-wrap"><table><thead><tr><th>Severity</th><th>Finding</th><th>Why it was flagged</th><th>Suggested response</th></tr></thead>
<tbody>{''.join(findings) or '<tr><td colspan="4">No findings.</td></tr>'}</tbody></table></div>
<h2>Activity timelines</h2>{''.join(timelines)}
<p class="note">Agent Identity Forensics Lab is an offline prototype. This report is not a production security assessment or proof of compliance. No cloud tenant was accessed and no remediation was applied.</p>
</main></body></html>"""
    path.write_text(doc, encoding="utf-8")
