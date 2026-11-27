"""Rule-based defensive agents derived from *AI and Cybersecurity: Strategies for Resilience and Defense*.

Every agent here is deterministic, offline, and stdlib-only. Each one reads a
synthetic JSON scenario, applies explicit policy rules (no model calls, no
network), and returns a JSON-serializable report.

Agents:

- ``authority_gateway`` (AuthorityGateway) - task envelopes, policy outside the model,
  approval binding, short-lived credentials, revocation and kill switch.
- ``rag_authz`` (DataSteward) - permission-aware retrieval, chunk labels, lineage,
  deletion propagation, provider routing.
- ``supplychain`` (SupplyChainSentinel) - AI BOM, lineage graph, attestation checks,
  promotion gates, blast radius, recall/restore, alias drift.
- ``soc_copilot`` (SOCCopilot) - evidence-grounded case records, untrusted ticket text,
  approval-gated mock response actions, alert budgets.
- ``risk_register`` (RiskStrategist) - evidence-backed risk register, KRI/KCI checks,
  expiring exceptions, evidence freshness, 30/90/180-day roadmap.
"""

AGENTS = {
    "gateway": ("authority_gateway", "AuthorityGateway"),
    "rag": ("rag_authz", "DataSteward"),
    "supplychain": ("supplychain", "SupplyChainSentinel"),
    "soc": ("soc_copilot", "SOCCopilot"),
    "risk": ("risk_register", "RiskStrategist"),
}
