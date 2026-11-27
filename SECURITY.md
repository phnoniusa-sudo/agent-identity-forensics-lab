# Security Policy

Agent Identity Forensics Lab is an offline workbench for reviewing synthetic AI-agent activity. Please report security issues privately, and please do not send the tool real secrets or production data.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |
| < 0.1   | No        |

`0.1.x` is the current and only supported line.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's private vulnerability reporting and security advisories on this repository:

- [Draft a private security advisory](https://github.com/phnoniusa-sudo/agent-identity-forensics-lab/security/advisories/new)
- Or open the repo's **Security** tab, choose **Advisories**, then **Report a vulnerability**

Do not open a public issue, pull request, or discussion for a vulnerability. Do not include real credentials, tenant data, or PII in the report; use a minimal synthetic reproducer.

Please include the version or commit, the command you ran, a synthetic input that triggers the problem, and what you expected instead. We will acknowledge the report and follow up through the advisory.

## Handling untrusted inputs

Treat every caller-supplied file as untrusted. That includes JSONL event files passed to `analyze` and evidence files passed to `verify`. The bundled demo dataset is synthetic and shipped with the package; anything you point `--input` at is not.

### Treat JSONL event files as untrusted

`load_events` in `engine.py` reads the file as UTF-8 text and parses each non-empty line with `json.loads`. The analyzer then consumes those objects as-is. A file from an incident export, a colleague, or a generated fixture can contain hostile or malformed content. Do not assume it is well-formed just because analysis produced a report.

### Validation that exists

Event loading raises `InputError` (and the CLI exits `2`) when:

- A line is not valid JSON
- A line is valid JSON but not an object
- An object is missing any of the required fields `event_id`, `timestamp`, `event_type`, or `task_id` (empty values are treated as missing)
- An `event_id` is repeated in the same file
- The file contains no events (including a file that is empty or only blank lines)

The evidence verifier in `evidence.py` recomputes each record's SHA-256 hash over the canonical JSON body, checks that `sequence` increases from 1, and checks that `previous_hash` matches the prior record (or the genesis value on the first record). A mismatch, an empty evidence file, or a JSON / I/O error that the verifier catches is reported as `FAIL` and the CLI exits `1`.

HTML rendering in `render.py` passes finding text, evidence event IDs, timeline fields (`timestamp`, `event_type`, `summary`, `event_id`), and case identifiers (task, requester, agent, principal) through `html.escape` before interpolation.

### What is not validated

The loader does **not** check:

- That `timestamp` is an ISO-8601 string, or that all timestamps are the same type
- That `event_id` or other identifiers are strings (only that they are truthy and that `event_id` can be stored in a set)
- That `event_type` is one of the documented types; unknown types are kept in the timeline
- The types or shape of optional or nested fields such as `mandate`, `allowed_actions`, `allowed_resources`, `permissions`, `action`, `resource`, `risk`, `requires_approval`, `action_id`, `decision`, or `sponsor_id`
- Field lengths, character sets, or a formal event schema
- Semantic consistency beyond the analyzer checks listed in the README (mandate, resource scope, excess permissions, human sponsor, and action-bound approval)

If those nested values have unexpected types, analysis may raise `AttributeError` or `TypeError` instead of `InputError`, or it may produce misleading findings. For example, a string `allowed_actions` is expanded into a set of characters.

### Size and resource limits to apply yourself

The tool does not enforce a maximum file size, line length, event count, or memory budget. It loads the whole input, keeps derived copies for analysis, evidence, and the HTML report, and can exhaust memory or CPU on a large or hostile file. Before running it on anything other than a small synthetic fixture, apply your own limits (file size, line length, and number of events) and run it in an isolated environment, as described below.

### HTML reports

The HTML report is a self-contained file with inline CSS and no remote scripts or stylesheets. Open `report.html` from a local path in a browser for review or screenshots. Do not publish it as a shared website, serve it to other users, or treat it as a hardened web application.

Escaping reduces the risk of injected markup in the rendered fields listed above. Summary counts in the header cards are integers produced by the analyzer, not raw event strings. Residual risk remains if you open a report built from untrusted events in a browser profile that you also use for everyday browsing, so prefer a local, isolated view.

### Path handling for `--out`

`--out` is accepted as a filesystem path with no sandbox. The CLI creates that directory and any missing parents (`mkdir(parents=True, exist_ok=True)`) and overwrites `report.json`, `report.html`, and `evidence.jsonl` inside it. It does not confine the path to the current working directory, reject `..` components, or block absolute paths. Point `--out` only at a dedicated folder you are willing to have created and overwritten. The same unsandboxed path handling applies to `--input`.

### Evidence hash chain

The hash chain makes edits detectable when verifying the file. It is not a digital signature, remote anchor, or protection against an attacker who can rewrite the complete file and recompute every hash.

`verify` only tells you whether the file is internally consistent with the chain algorithm in this tool. A passing result is not authenticity, provenance, or non-repudiation.

### Never feed it real secrets or PII

Do not pass credentials, access tokens, real tenant exports, personal data, or other sensitive records to `analyze`, `demo`, or `verify`. Events are copied into `report.json`, `report.html`, and `evidence.jsonl`. Those outputs are plain local files; the tool does not redact or encrypt them.

### Run it in an isolated environment

Run the tool in a virtual environment or other isolated working directory, on synthetic fixtures, with `--out` aimed at a disposable folder. It needs no network access, no cloud credentials, and no production tenant. Do not run it against files you cannot inspect, and do not grant the process write access to directories you care about beyond the chosen output folder.

### The tool takes no remediation actions

Findings include a suggested response, but the suggestion is informational only. The tool does not revoke permissions, disable identities, call external APIs, or otherwise change any system under review. The bundled demo marks one simulated action as blocked by demo policy; that label is data in the synthetic fixture, not an action the tool performs.

### Defensive agents (`gateway`, `rag`, `supplychain`, `soc`, `risk`)

The five agents under `src/agentforensics/agents/` read a single JSON scenario file passed with `run --input`; treat it as untrusted in the same way as event files. Required top-level and per-item fields are checked and raise `InputError` (CLI exit `2`), and timestamps must be ISO-8601. Deeper nested values are not fully schema-validated. The commands exit `1` when any reported gate fails. `--out` writes one JSON report with the same unsandboxed path handling described above.

Limits to keep in mind:

- The agents take no real actions. "Allowed" or "executed" actions are recorded as mock decisions only; nothing is isolated, blocked, deleted or revoked outside the in-memory scenario.
- SupplyChainSentinel's attestations are HMAC-SHA256 mocks with a lab-only key stored in the bundled scenario. They show the verification step; they are not signatures, and anyone with the scenario file can forge them.
- Detection of instruction-like text and credential material uses a short list of regular expressions. It labels obvious cases in synthetic data and will miss paraphrased or encoded content; it is not a prompt-injection or secret-scanning product.
- DataSteward's retrieval score is token overlap, not embeddings, and its classification and group model is deliberately simple.
- RiskStrategist's residual score (20% reduction per effective control type) is an illustrative rule, not a calibrated risk model.

## Known limitations

The following input-handling gaps are documented rather than treated as silent guarantees. They are limitations of the current MVP, not protections.

- There are no built-in size, line-length, or event-count limits.
- Optional and nested fields are not schema-validated, so malformed values can crash analysis or distort findings instead of failing as `InputError`.
- `verify_chain` catches `OSError`, `json.JSONDecodeError`, and `TypeError`, but a JSON line that is not an object (for example a JSON array) raises an uncaught `AttributeError` instead of a clean `FAIL`.
- `--out` and `--input` are not sandboxed and can overwrite or read any path the process can access.
- Required-field checks use truthiness, so a present but empty value is rejected, while a non-string truthy value may be accepted.

## Out of scope

This project does not claim, and does not provide:

- A production IAM, IGA, or SIEM product
- A security assessment, penetration test, audit, or compliance certification
- Ingestion of Microsoft Graph, Entra, or other vendor exports
- Authentication, authorization, or sandboxing of the operator's environment
- Encryption, digital signatures, timestamp authorities, or remote evidence anchors
- Redaction of secrets or PII
- Detection or blocking of attacks at runtime
- Remediation, containment, or any change to a live system
- Production-grade policy evaluation (the permission comparison is exact-match only)
- A hosted or multi-user web service

See the README's safety and scope notes for the same boundaries.
