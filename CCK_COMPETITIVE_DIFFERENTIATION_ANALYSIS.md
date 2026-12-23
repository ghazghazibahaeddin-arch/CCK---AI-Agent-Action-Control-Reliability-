# CCK Competitive Differentiation Analysis

*Note: This analysis compares product **categories** architecturally and avoids fabricated competitor names, benchmarks, or unverified claims.*

---

## Category Comparison

| Capability Dimension | Prompt / Content Filters | Observability & Tracing Tools | Static CI Policy Scanners | Standalone Approval Workflows | **CCK — Causal Change Firewall** |
| :--- | :---: | :---: | :---: | :---: | :--- |
| Checks live business fact validity at execution time | No | Post-hoc only | No (build-time only) | Manual check only | **Yes** — Facts, TTLs, conflicts, & dependency graph re-checked at commit time. |
| Handles TOCTOU gap between approval and execution | No | No | No | Partial (often static approval) | **Yes** — Re-evaluates conditions when `/actions/execute` runs; invalidates leases on drift. |
| Separates advisory evaluation from gateway dispatch | No | No | No | No | **Yes** — Distinct `/actions/evaluate` vs `/actions/execute` boundary + guardrail floor. |
| Records ambiguous timeouts safely (`UNKNOWN`) | No | Logs error only | No | No | **Yes** — Explicitly marks `UNKNOWN` to prevent duplicate side-effect retries. |
| Tamper-evident decision receipts & hash chain | No | Typically mutable logs | No | Basic ticket log | **Yes** — Tenant-scoped SHA-256 chain with full-history rewrite verification. |
| Unified readiness transparency (role, plan, config, policy) | Rare | Partial | Partial | No | **Yes** — 7-state server-backed capability registry exposed in UI & API. |

---

## When CCK Is *Not* the Right Standalone Tool

To keep positioning honest and trustworthy:
- CCK is **not** a replacement for LLM observability/eval suites focused on tone, hallucination scoring, or prompt token cost optimization.
- CCK is **not** a replacement for a full identity provider (SSO/SAML/Okta) or secret-management HSM (AWS KMS / HashiCorp Vault) in regulated enterprises—it complements them with action-time authorization integrity and leased runtime access.
- CCK **complements** prompt guardrails by enforcing deterministic business conditions, permissions, and causal state at the moment an external tool or API is executed.

---

## Concrete Engineering Differentiators Verified in Code

1. **Deterministic Fail-Closed Execution Floor:** `resolveEffectiveGuardrailMode` prevents individual agents from downgrading `/actions/execute` into `OBSERVE_ONLY`.
2. **Per-Organization SaaS Isolation:** Every resource, webhook delivery, audit chain, GitHub installation, and Whop subscription is strictly scoped by `tenant_id`.
3. **Zero-Bypass Kill Switch & Circuit Breaker:** Freezes matching evaluations across both REST Action Gate and MCP Gateway immediately.
4. **Honest Pre-Run Labs & Unconfigured States:** Testing labs display `READY (NOT YET RUN)` before execution; unconfigured external connectors report `available_not_configured` instead of simulating fake success.
