# Contributing

Thank you for helping improve Agent Identity Forensics Lab. This document covers local setup, tests, style, and the pull request process.

## Development setup

Requires Python 3.10 or newer.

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

Install the package in editable mode with development extras:

```bash
python -m pip install -e ".[dev]"
```

The `[dev]` extra currently adds `pytest`. Runtime dependencies stay empty.

## Running tests, the demo, and verify

From the repository root, with the virtual environment active:

```bash
pytest
agentforensics demo
agentforensics verify --input runs/demo/evidence.jsonl
```

`pytest` should report a fully passing suite. The demo writes `runs/demo/report.html`, `runs/demo/report.json`, and `runs/demo/evidence.jsonl`. Verify should print `PASS: verified 9 hash-linked records` for the bundled scenario.

To analyze your own synthetic fixture:

```bash
agentforensics analyze --input path/to/events.jsonl --out runs/my-review
agentforensics verify --input runs/my-review/evidence.jsonl
```

## Code style

- Keep the runtime stdlib-only. Do not add a new runtime dependency without discussion in the pull request (and preferably an issue first).
- Development-only extras such as `pytest` belong under `[project.optional-dependencies] dev` in `pyproject.toml`, not in `[project] dependencies`.
- Match the existing modules: type hints, focused functions, and no network I/O.
- Do not change analyzer, evidence, or CLI behavior in a drive-by cleanup.

## Tests and data

- Every change needs tests. Add or update coverage in `tests/` for new behavior and for any bug you fix.
- Use only synthetic data in tests, fixtures, samples, and examples.
- Never commit, paste, or analyze real tenant data, credentials, secrets, or PII. See [SECURITY.md](SECURITY.md).

## Branch and pull request flow

1. Branch from the latest `main`. Use a short, descriptive branch name.
2. Make a focused change, with tests, and keep `pytest`, `agentforensics demo`, and `agentforensics verify` passing locally.
3. Open a pull request against `main`. Fill in the description with what changed and why.
4. Wait for GitHub Actions to finish and address review comments.

Do not force-push to `main` or rewrite published history.

CI runs on every push and pull request, on Python 3.10, 3.11, 3.12, and 3.13. Each job installs with `pip install -e ".[dev]"`, runs `pytest`, then runs `agentforensics demo --out runs/ci` and `agentforensics verify --input runs/ci/evidence.jsonl`. A pull request is ready to merge only when that workflow is green.

## Commit messages

- Use the imperative mood in the subject, as if completing the sentence "This commit will…".
- Keep the subject concise and specific (for example, `Add pytest suite and GitHub Actions CI`).
- Add a body when the why is not obvious from the subject: what problem you solved, and any limitations or follow-ups.
- Do not include secrets, real identifiers, or generated output dumps in the message.

## License

By contributing, you agree that your contributions are licensed under the MIT License. See [LICENSE](LICENSE).
