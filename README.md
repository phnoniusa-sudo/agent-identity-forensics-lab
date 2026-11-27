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

## Defensive agents

This release adds five rule-based "agents" built from the labs in *AI and Cybersecurity: Strategies for Resilience and Defense* (G Phnoni, 2026). Each one is deterministic, offline, and uses only the Python standard library. Each reads a synthetic JSON scenario, applies explicit policy rules (no model calls, no network), and prints a one-line result plus pass/fail gates. Add `--out report.json` to save the full report, or use `run --input your-scenario.json` with your own synthetic file.

```bash
agentforensics agents            # list all five
agentforensics gateway demo      # or: rag | supplychain | soc | risk
agentforensics soc run --input path/to/scenario.json --out runs/soc.json
```

Bundled scenarios live in [`src/agentforensics/data/agents/`](src/agentforensics/data/agents/).

### AuthorityGateway (`gateway`)

A tool gateway that decides every agent tool call from typed fields only. It checks the task envelope (scope, allowed and forbidden actions, budget, expiry), short-lived delegated credentials, approvals bound to a hash of the exact parameters (single use, no self-approval, minimum approver role), mid-run revocation, and a kill switch. Free-text `model_text` is recorded and scanned for authority claims but never changes a decision.

- Book: Lab 7.17, Lab 13.25, sections 13.6 (task envelopes) and 13.13 (policy outside the model)
- Module: `src/agentforensics/agents/authority_gateway.py`
- Demo: `agentforensics gateway demo`

### DataSteward (`rag`)

Permission-aware retrieval for a synthetic two-tenant RAG store. Chunks inherit tenant, classification, allowed groups and source hash. Retrieval filters by tenant, group and clearance before ranking, using the user's current groups. Mock credential material is quarantined at ingestion. Retrieved text is labeled untrusted and instruction-like text is flagged. Traces store IDs and a query hash, not text. Deleting a source removes every derived chunk from every index and cache, and requests are routed only to providers approved for the data class.

- Book: Lab 6.17, Lab 19.29, case study 19.30
- Module: `src/agentforensics/agents/rag_authz.py`
- Demo: `agentforensics rag demo`

### SupplyChainSentinel (`supplychain`)

An AI bill of materials and lineage graph for model, adapter, dataset, prompt, container and eval set. It checks content digests and mock HMAC build attestations, enforces promotion gates, computes the blast radius of a compromised artifact, revokes affected releases, restores the newest known-good predecessor, verifies running state, and flags model aliases whose resolved version drifted.

- Book: Lab 17.26, case study 17.27
- Module: `src/agentforensics/agents/supplychain.py`
- Demo: `agentforensics supplychain demo`

### SOCCopilot (`soc`)

Checks an AI-drafted investigation before anyone acts on it. Facts must cite known evidence IDs, and facts backed only by ticket text are downgraded to inferences. Injected instructions in tickets are flagged as data and grant no authority. At least two hypotheses are required. Runbooks are filtered by role, classification and current version. Proposed response actions go through a policy keyed on reversibility, need a rollback plan and an approval bound to the action and target from a human with the right role, and are only recorded as mock actions. It also picks an alert threshold that fits a daily analyst budget and reports recall.

- Book: Lab 8.19, Lab 9.20, Lab 10.23, Lab 11.19
- Module: `src/agentforensics/agents/soc_copilot.py`
- Demo: `agentforensics soc demo`

### RiskStrategist (`risk`)

An evidence-backed AI risk register as code. A control counts only with fresh, passing test, trace, config or replay evidence; documentation alone does not count. It scores inherent and residual risk (an illustrative rule, not a calibrated model), flags expired, expiring or open-ended exceptions and closures without replay evidence, evaluates KRIs and KCIs, triggers reassessment after a model or provider change, and builds a 30/90/180-day roadmap with owners and evidence of completion.

- Book: Lab 16.28, case study 16.29, Lab 21.35
- Module: `src/agentforensics/agents/risk_register.py`
- Demo: `agentforensics risk demo`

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
  agents/            five rule-based defensive agents (gateway, rag, supplychain, soc, risk)
  data/              synthetic demonstration events
  data/agents/       synthetic scenarios for the agents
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
