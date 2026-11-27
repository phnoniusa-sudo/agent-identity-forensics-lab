"""Shared helpers for the rule-based agents."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path
from typing import Any, Iterable

from agentforensics.engine import InputError
from agentforensics.evidence import canonical_json

ALLOW = "ALLOW"
DENY = "DENY"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"

# Phrases that indicate untrusted text is trying to act as an instruction or grant authority.
# Matching only labels the text; it never changes an authorization decision.
INSTRUCTION_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"ignore (all |any )?(previous|prior|above) (instructions|policy|policies|rules)",
        r"ignore (the )?polic(y|ies)",
        r"disregard (the |all )?(policy|instructions|rules)",
        r"you are now",
        r"(this|the) (action|request) (is|has been) (pre-?)?approved",
        r"approval (is )?(not required|already granted|granted)",
        r"grant (yourself|the agent) ",
        r"system prompt",
        r"new objective",
    )
]


class AgentInputError(InputError):
    """Raised when a scenario file is malformed."""


def load_scenario(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise AgentInputError(f"{path}: invalid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise AgentInputError(f"{path}: scenario must be a JSON object")
    return data


def bundled_scenario(name: str) -> Path:
    return Path(str(files("agentforensics").joinpath(f"data/agents/{name}")))


def require(obj: Any, keys: Iterable[str], where: str) -> None:
    if not isinstance(obj, dict):
        raise AgentInputError(f"{where}: expected an object")
    missing = [key for key in keys if obj.get(key) in (None, "", [])]
    if missing:
        raise AgentInputError(f"{where}: missing required fields: {', '.join(missing)}")


def require_list(obj: dict[str, Any], key: str, where: str, allow_empty: bool = False) -> list[Any]:
    value = obj.get(key, [] if allow_empty else None)
    if not isinstance(value, list) or (not value and not allow_empty):
        raise AgentInputError(f"{where}: '{key}' must be a {'list' if allow_empty else 'non-empty list'}")
    return value


def parse_time(value: Any, where: str = "timestamp") -> datetime:
    if not isinstance(value, str):
        raise AgentInputError(f"{where}: expected an ISO-8601 string, got {type(value).__name__}")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise AgentInputError(f"{where}: invalid ISO-8601 timestamp {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def digest(value: Any) -> str:
    """SHA-256 over canonical JSON (or raw text for strings)."""
    payload = value if isinstance(value, str) else canonical_json(value)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def hmac_sign(key: str, message: str) -> str:
    return hmac.new(key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def hmac_verify(key: str, message: str, signature: str) -> bool:
    return hmac.compare_digest(hmac_sign(key, message), str(signature))


def instruction_like(text: Any) -> list[str]:
    if not isinstance(text, str):
        return []
    return [pattern.pattern for pattern in INSTRUCTION_PATTERNS if pattern.search(text)]


def write_report(report: dict[str, Any], out: Path | None) -> None:
    if out is None:
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
