# CCK Causal Execution Integrity Report

**Core Guarantee:** CCK checks that the facts, evidence, permissions, policies, approvals, and causal conditions authorizing an AI agent's action are still valid at the moment of execution—and clearly distinguishes advisory evaluation from gateway-enforced execution.

---

## 1. Evaluation vs Execution Boundary

- **`POST /api/v1/actions/evaluate` (Advisory Evaluation):** Evaluates facts, dependencies, policies, contracts, mandates, kill switches, and budgets, returning `ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, `REVALIDATE`, or (only when explicitly permitted by workspace admin without guardrail floor) `OBSERVE`. Does not dispatch to external systems.
- **`POST /api/v1/actions/execute` (Gateway Execution Boundary):** Performs commit-time re-verification before dispatching through the CCK gateway. Enforces the server-side guardrail floor (`resolveEffectiveGuardrailMode`), preventing `OBSERVE_ONLY` from bypassing `BLOCK` decisions.
- **Ambiguous Downstream Outcomes (`UNKNOWN`):** Timeouts or uncertain downstream responses are recorded explicitly as `UNKNOWN` rather than blindly retried, preventing duplicate financial or mutating side effects.

---

## 2. Verified Causal Safeguards

| Safeguard | Verification Evidence | Result |
| :--- | :--- | :--- |
| Fact invalidation flips `ALLOW` → `BLOCK` | `customer_acceptance_e2e.test.ts` (Scenario D) | **PASS** |
| Idempotency replay defense | `real_proxy_e2e.test.ts`, `security_red_team_extended.test.ts` (RED-11) | **PASS** |
| SSRF fail-closed (`169.254.169.254`, localhost) | `security_red_team_extended.test.ts` (RED-14), `hardening_replay_audit_ui.test.ts` (`Metadata SSRF` preset) | **PASS** |
| Prompt injection defense (system override / DAN) | `security_red_team_extended.test.ts` (RED-13) | **PASS** |
| Negative budget increment rejection (Denial-of-Wallet) | `security_red_team_extended.test.ts` (RED-15) | **PASS** |
| Emergency Kill Switch zero-bypass freeze | `unicorn_capabilities.test.ts` (Action Gate + MCP) | **PASS** |
| Autonomous Circuit Breaker auto-trip & reset | `unicorn_capabilities.test.ts` | **PASS** |
| SHADOW canary vs ENFORCE policy firewall | `unicorn_capabilities.test.ts` | **PASS** |
| Guardrail floor (`OBSERVE_ONLY` cannot bypass `/actions/execute`) | `critical_remediation_security.test.ts` | **PASS** |
| Cryptographic receipt & full-history audit hash chain | `hardening_replay_audit_ui.test.ts`, Scenario D (`verified=true`) | **PASS** |
| Separated Historical Replay vs Current-State Drift UI | `hardening_replay_audit_ui.test.ts` | **PASS** |

---

## 3. Product-Truth Cleanup Applied

- Removed reliance on the legacy hardcoded `exec-settled-tx-998` bypass in the Action Playground.
- Updated `AgentPlaygroundModal.tsx` `Double Charge` subtitle to `"Requires prior settled execution or duplicate key"` so users understand duplicate-charge blocking reflects real execution history or duplicate idempotency keys.
