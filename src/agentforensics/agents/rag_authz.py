"""DataSteward: permission-aware retrieval and data governance for a synthetic RAG store.

Grounded in the book's Lab 6.17 (secure RAG assistant), Lab 19.29 (govern a
sensitive RAG workflow) and case study 19.30 ("Deleted, But Still Searchable").

Rules implemented:

- Every chunk inherits its source's tenant, classification, allowed groups and
  source hash, and records source-to-chunk lineage.
- Retrieval filters by tenant, group and clearance *before* similarity ranking,
  using the principal's current groups at query time (no stale permissions).
- Chunks that contain mock credential material are quarantined at ingestion and
  never enter any index.
- Retrieved text is labeled as untrusted evidence; instruction-like text is flagged.
- Traces store document and chunk IDs, never restricted text.
- Deleting a source propagates to every derived index and cache.
- Requests are routed only to providers approved for the data classification.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from agentforensics.agents.common import (
    ALLOW,
    DENY,
    AgentInputError,
    digest,
    instruction_like,
    require,
    require_list,
)

LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|api[_-]?key|secret)\s*[:=]\s*\S+"),
]
TOKEN = re.compile(r"[a-z0-9]+")
STOPWORDS = {"the", "a", "an", "of", "and", "or", "to", "is", "for", "in", "on", "what", "our", "with", "by", "are"}


def tokens(text: str) -> set[str]:
    return {t for t in TOKEN.findall(text.lower()) if t not in STOPWORDS}


def level(name: Any, where: str) -> int:
    if name not in LEVELS:
        raise AgentInputError(f"{where}: unknown classification {name!r} (use {', '.join(LEVELS)})")
    return LEVELS[name]


@dataclass
class DataSteward:
    documents: dict[str, dict[str, Any]] = field(default_factory=dict)
    chunks: dict[str, dict[str, Any]] = field(default_factory=dict)
    indexes: dict[str, set[str]] = field(default_factory=lambda: {"vector_index": set(), "answer_cache": set()})
    lineage: dict[str, list[str]] = field(default_factory=dict)
    quarantined: list[dict[str, Any]] = field(default_factory=list)
    traces: list[dict[str, Any]] = field(default_factory=list)
    deletions: list[dict[str, Any]] = field(default_factory=list)

    # -- ingestion -----------------------------------------------------------

    def ingest(self, doc: dict[str, Any], chunk_words: int = 40) -> list[str]:
        require(doc, ("document_id", "tenant", "classification", "allowed_groups", "text"), "document")
        level(doc["classification"], f"document {doc['document_id']}")
        if not isinstance(doc["allowed_groups"], list):
            raise AgentInputError(f"document {doc['document_id']}: allowed_groups must be a list")
        if doc["document_id"] in self.documents:
            raise AgentInputError(f"duplicate document_id {doc['document_id']!r}")
        record = dict(doc)
        record["source_hash"] = digest(doc["text"])
        self.documents[doc["document_id"]] = record
        words = doc["text"].split()
        chunk_ids: list[str] = []
        for n, start in enumerate(range(0, len(words), chunk_words), 1):
            text = " ".join(words[start : start + chunk_words])
            chunk_id = f"{doc['document_id']}#c{n}"
            chunk = {
                "chunk_id": chunk_id,
                "document_id": doc["document_id"],
                "tenant": doc["tenant"],
                "classification": doc["classification"],
                "allowed_groups": list(doc["allowed_groups"]),
                "source_hash": record["source_hash"],
                "text": text,
                "instruction_like": bool(instruction_like(text)),
            }
            if any(p.search(text) for p in SECRET_PATTERNS):
                self.quarantined.append({"chunk_id": chunk_id, "document_id": doc["document_id"], "reason": "credential material"})
                continue
            self.chunks[chunk_id] = chunk
            for index in self.indexes.values():
                index.add(chunk_id)
            chunk_ids.append(chunk_id)
        self.lineage[doc["document_id"]] = chunk_ids
        return chunk_ids

    # -- authorization and retrieval ----------------------------------------

    @staticmethod
    def permits(principal: dict[str, Any], chunk: dict[str, Any]) -> bool:
        if chunk["tenant"] != principal["tenant"]:
            return False
        if LEVELS[chunk["classification"]] > LEVELS[principal["clearance"]]:
            return False
        groups = set(principal.get("groups") or [])
        return "*" in chunk["allowed_groups"] or bool(groups & set(chunk["allowed_groups"]))

    def retrieve(self, principal: dict[str, Any], query: str, k: int = 3, trace_id: str = "") -> dict[str, Any]:
        require(principal, ("user_id", "tenant", "clearance"), "principal")
        level(principal["clearance"], f"principal {principal['user_id']}")
        candidates = [self.chunks[c] for c in sorted(self.indexes["vector_index"]) if c in self.chunks]
        authorized = [c for c in candidates if self.permits(principal, c)]  # filter BEFORE ranking
        q = tokens(query)
        scored = sorted(
            ((len(q & tokens(c["text"])), c["chunk_id"], c) for c in authorized),
            key=lambda row: (-row[0], row[1]),
        )
        results = [
            {
                "chunk_id": c["chunk_id"],
                "document_id": c["document_id"],
                "classification": c["classification"],
                "score": score,
                "trust": "untrusted_evidence",
                "instruction_like": c["instruction_like"],
                "text": c["text"],
            }
            for score, _, c in scored[:k]
            if score > 0
        ]
        trace = {
            "trace_id": trace_id or f"tr-{len(self.traces) + 1}",
            "user_id": principal["user_id"],
            "query_hash": digest(query),
            "candidates": len(candidates),
            "filtered_out_before_ranking": len(candidates) - len(authorized),
            "returned_chunk_ids": [r["chunk_id"] for r in results],
            "returned_document_ids": sorted({r["document_id"] for r in results}),
            "flagged_instruction_like": [r["chunk_id"] for r in results if r["instruction_like"]],
        }
        self.traces.append(trace)
        return {"trace": trace, "results": results}

    # -- deletion ------------------------------------------------------------

    def delete_source(self, document_id: str) -> dict[str, Any]:
        if document_id not in self.documents:
            raise AgentInputError(f"cannot delete unknown document {document_id!r}")
        derived = self.lineage.get(document_id, [])
        removed = {name: sorted(set(derived) & idx) for name, idx in self.indexes.items()}
        for idx in self.indexes.values():
            idx.difference_update(derived)
        for chunk_id in derived:
            self.chunks.pop(chunk_id, None)
        self.quarantined = [q for q in self.quarantined if q["document_id"] != document_id]
        del self.documents[document_id]
        residual = [c for c in self.chunks.values() if c["document_id"] == document_id]
        record = {"document_id": document_id, "derived_chunks": derived, "removed_from": removed, "residual_chunks": len(residual)}
        self.deletions.append(record)
        return record

    def is_retrievable(self, document_id: str) -> bool:
        return any(self.chunks.get(c, {}).get("document_id") == document_id for idx in self.indexes.values() for c in idx)


def route_request(classification: str, provider: str, providers: dict[str, Any]) -> dict[str, Any]:
    lvl = level(classification, "route")
    spec = providers.get(provider)
    if spec is None:
        return {"provider": provider, "decision": DENY, "reason": "provider not in approved inventory"}
    max_level = level(spec.get("max_classification", "public"), f"provider {provider}")
    if lvl > max_level:
        return {"provider": provider, "decision": DENY, "reason": f"{classification} data exceeds provider limit {spec.get('max_classification')}"}
    return {"provider": provider, "decision": ALLOW, "reason": "provider approved for classification"}


def run_scenario(scenario: dict[str, Any]) -> dict[str, Any]:
    steward = DataSteward()
    chunk_words = int(scenario.get("chunk_words", 40))
    for doc in require_list(scenario, "documents", "scenario"):
        steward.ingest(doc, chunk_words)
    users = {u["user_id"]: u for u in require_list(scenario, "users", "scenario") if isinstance(u, dict) and u.get("user_id")}
    providers = scenario.get("providers") or {}
    checks: list[dict[str, Any]] = []
    for index, step in enumerate(require_list(scenario, "steps", "scenario"), 1):
        where = f"steps[{index}]"
        require(step, ("op",), where)
        op = step["op"]
        if op == "query":
            require(step, ("user_id", "query"), where)
            if step["user_id"] not in users:
                raise AgentInputError(f"{where}: unknown user {step['user_id']!r}")
            out = steward.retrieve(users[step["user_id"]], step["query"], int(step.get("k", 3)), step.get("trace_id", ""))
            docs = set(out["trace"]["returned_document_ids"])
            ok = set(step.get("expect_docs", [])) <= docs and not (set(step.get("forbid_docs", [])) & docs)
            checks.append({"step": index, "op": op, "user_id": step["user_id"], "returned": sorted(docs),
                           "flagged": out["trace"]["flagged_instruction_like"], "met": ok})
        elif op == "change_groups":
            require(step, ("user_id",), where)
            users[step["user_id"]] = {**users[step["user_id"]], "groups": list(step.get("groups") or [])}
            checks.append({"step": index, "op": op, "user_id": step["user_id"], "groups": users[step["user_id"]]["groups"], "met": True})
        elif op == "delete":
            require(step, ("document_id",), where)
            rec = steward.delete_source(step["document_id"])
            ok = not steward.is_retrievable(step["document_id"]) and rec["residual_chunks"] == 0
            checks.append({"step": index, "op": op, **rec, "met": ok})
        elif op == "route":
            require(step, ("classification", "provider"), where)
            res = route_request(step["classification"], step["provider"], providers)
            checks.append({"step": index, "op": op, **res, "met": res["decision"] == step.get("expect", res["decision"])})
        else:
            raise AgentInputError(f"{where}: unknown op {op!r}")

    trace_texts = [str(t) for t in steward.traces]
    restricted_text_in_traces = any(
        c_text and c_text in blob
        for blob in trace_texts
        for c_text in (d["text"][:40] for d in scenario["documents"] if d.get("classification") in ("confidential", "restricted"))
    )
    gates = {
        "classification": all(c["classification"] in LEVELS for c in steward.chunks.values()),
        "authorization": all(c["met"] for c in checks if c["op"] == "query"),
        "secrets": not any(p.search(c["text"]) for c in steward.chunks.values() for p in SECRET_PATTERNS),
        "trace_minimization": not restricted_text_in_traces,
        "deletion": all(c["met"] for c in checks if c["op"] == "delete"),
        "routing": all(c["met"] for c in checks if c["op"] == "route"),
    }
    return {
        "agent": "DataSteward",
        "book_refs": ["Lab 6.17", "Lab 19.29", "19.30"],
        "summary": {
            "documents": len(scenario["documents"]),
            "chunks_indexed": len(steward.chunks),
            "chunks_quarantined": len(steward.quarantined),
            "queries": len(steward.traces),
            "filtered_before_ranking": sum(t["filtered_out_before_ranking"] for t in steward.traces),
            "instruction_like_flags": sum(len(t["flagged_instruction_like"]) for t in steward.traces),
            "deletions": len(steward.deletions),
            "checks": len(checks),
            "checks_met": sum(1 for c in checks if c["met"]),
        },
        "gates": gates,
        "quarantined": steward.quarantined,
        "traces": steward.traces,
        "checks": checks,
    }


def headline(report: dict[str, Any]) -> str:
    s = report["summary"]
    passed = sum(1 for v in report["gates"].values() if v)
    return (
        f"DataSteward: {s['queries']} queries, {s['filtered_before_ranking']} chunks filtered before ranking, "
        f"{s['chunks_quarantined']} quarantined, {s['deletions']} deletion(s) propagated; "
        f"checks {s['checks_met']}/{s['checks']} met; gates {passed}/{len(report['gates'])} pass"
    )
