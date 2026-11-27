"""Create and verify a deterministic, hash-linked evidence file."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def write_chain(events: list[dict[str, Any]], path: Path) -> None:
    previous = GENESIS
    with path.open("w", encoding="utf-8") as stream:
        for sequence, event in enumerate(events, 1):
            record = {"sequence": sequence, "previous_hash": previous, "event": event}
            digest = hashlib.sha256(canonical_json(record).encode("utf-8")).hexdigest()
            record["record_hash"] = digest
            stream.write(canonical_json(record) + "\n")
            previous = digest


def verify_chain(path: Path) -> tuple[bool, str]:
    previous = GENESIS
    expected_sequence = 1
    try:
        with path.open("r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get("sequence") != expected_sequence:
                    return False, f"line {line_number}: sequence mismatch"
                if record.get("previous_hash") != previous:
                    return False, f"line {line_number}: previous hash mismatch"
                supplied = record.get("record_hash")
                body = {key: value for key, value in record.items() if key != "record_hash"}
                actual = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
                if supplied != actual:
                    return False, f"line {line_number}: record hash mismatch"
                previous = actual
                expected_sequence += 1
    except (OSError, json.JSONDecodeError, TypeError) as exc:
        return False, f"could not read valid evidence: {exc}"
    if expected_sequence == 1:
        return False, "evidence file is empty"
    return True, f"verified {expected_sequence - 1} hash-linked records"
