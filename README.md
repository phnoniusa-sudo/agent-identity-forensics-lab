# Agent Identity Forensics Lab

**An offline workbench for reconstructing AI-agent identity, authority, approvals, and tool actions during an incident review.**

Agent Identity Forensics Lab analyzes synthetic JSONL events and turns them into an explainable incident timeline, findings, and a hash-linked evidence file. It asks whether an agent's requested action fits the task mandate, whether its permissions are broader than the task needs, and whether a high-impact action has an approval bound to that exact action.

The MVP is local-only. It uses synthetic data, makes no network calls, accesses no cloud tenant, and performs no remediation. It complements [AgentProof](https://github.com/phnoniusa-sudo/agentproof): AgentProof demonstrates agent controls and detection coverage; Agent Identity Forensics Lab reconstructs the identity and authorization trail for an incident.

## Quick start

Requires Python 3.10 or newer. No runtime dependencies are required.

```bash
git clone https://github.com/phnoniusa-sudo/agent-identity-forensics-lab.git
cd agent-identity-forensics-lab
python -m venv .venv
```

Activate the environment:

```bash
# macOS / Linux
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Install and run the bundled demo:

```bash
python -m pip install -e .
agentforensics demo
```

Open `runs/demo/report.html` in a browser. The demo includes one ordinary read-only task and one simulated attempted privilege change. The incident action is marked as blocked by the demo policy; no real system action occurs.

## Commands

```bash
# Analyze the bundled synthetic scenario
agentforensics demo --out runs/demo

# Analyze your own JSONL file that follows the event format below
agentforensics analyze --input path/to/events.jsonl --out runs/my-review

# Verify the generated evidence chain
agentforensics verify --input runs/demo/evidence.jsonl
```

Each analysis produces:

- `report.json` — machine-readable summary, cases, timelines, and findings
- `report.html` — a self-contained incident report for review or screenshots
- `evidence.jsonl` — source events wrapped in a deterministic SHA-256 hash chain

The hash chain makes edits detectable when verifying the file. It is not a digital signature, remote anchor, or protection against an attacker who can rewrite the complete file and recompute every hash.

## What the analyzer checks

- Whether an action is listed in the task's allowed actions
- Whether the requested resource is within the task's allowed resources
- Whether granted permissions exceed the action set needed by the task
- Whether an agent identity has an accountable human sponsor
- Whether a high-impact action has an approval for the exact `action_id`

Findings include a severity, explanation, evidence event IDs, and a suggested response. Suggestions are informational; the tool does not revoke permissions or disable identities.

## Input format

The input is newline-delimited JSON. Every event needs `event_id`, `timestamp`, `event_type`, and `task_id`. See [`src/agentforensics/data/sample_events.jsonl`](src/agentforensics/data/sample_events.jsonl) for complete examples.

Supported event types in the MVP:

- `task.created` — requester and mandate (`allowed_actions`, `allowed_resources`, expiry)
- `agent.identity` — agent ID, workload principal, and human sponsor
- `permission.granted` — permissions associated with a principal
- `action.requested` — action, resource, risk, and approval requirement
- `approval.recorded` — optional approval decision tied to an exact `action_id`
- `action.completed` — observed outcome; the demo uses simulated outcomes only

Unknown event types are retained in the timeline. The MVP expects normalized events; it does not yet ingest Microsoft Graph or other vendor exports directly.

## Repository layout

```text
src/agentforensics/
  cli.py             CLI commands
  engine.py          mandate and permission analysis
  evidence.py        hash-linked evidence writer and verifier
  render.py          self-contained HTML report
  data/              synthetic demonstration events
```

## Safety and scope

- All bundled names, identities, tasks, and actions are fictional.
- No credentials, real tenant data, or external endpoints are needed.
- The simulated containment recommendation does not execute.
- This is a portfolio MVP, not a production IAM product, security assessment, or compliance certification.
- The permission comparison is intentionally simple and exact-match; production policy evaluation needs provider-specific semantics, delegated scopes, resource conditions, and human review.

## Project pitch

> Agent Identity Forensics Lab correlates synthetic AI-agent identities, task mandates, permissions, approvals, and tool actions into an explainable incident timeline, then produces a locally verifiable evidence package without connecting to a production tenant.

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md) — development setup, tests, style, and pull requests
- [SECURITY.md](SECURITY.md) — supported versions, private vulnerability reporting, and how the tool handles untrusted input

## License

MIT. See [`LICENSE`](LICENSE).
