# CCK Feature Functionality Matrix

**Source of Truth:** `src/governance/capability_registry.ts` (727 lines, 6 groups, 21 registered capabilities)  
**API Endpoints:**  
- Public: `GET /api/v1/capabilities/public-directory` (`server.ts:4469`)  
- Authenticated (tenant/role/plan/integration resolved): `GET /api/v1/capabilities/directory` (`server.ts:4481`)

---

## Capability States (Exact 7-State Taxonomy)

1. `available_and_ready` — Ready to use now.
2. `available_not_configured` — Implemented, waiting on org setup or external credentials.
3. `disabled_by_admin` — Turned off by workspace admin (e.g., `OBSERVE_ONLY` without guardrail floor).
4. `role_restricted` — Blocked for the user's current RBAC role.
5. `plan_restricted` — Requires active CCK Pro subscription ($19/month per organization).
6. `integration_unavailable` — Required backing service (e.g., PostgreSQL) unavailable.
7. `blocked_by_policy` — Blocked by active policy or emergency kill switch.

---

## Complete Feature Matrix

| Group | Capability Key | Feature Name | Plan | Integration Dependency | Public Default State | Verification Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Build & Test | `action_playground` | Action Playground | Free | None | `available_and_ready` | Verified in `positioning_and_education.test.ts`, `commercial_ux_audit.test.ts`, `hardening_replay_audit_ui.test.ts`. |
| Build & Test | `cck_doctor` | CCK Doctor Scanner | Free | None | `available_and_ready` | Static manifest scanner active; redacts detected secrets. |
| Build & Test | `testing_labs` | Testing Labs & Failure Scenarios | Free | None | `available_and_ready` | Honest `READY (NOT YET RUN)` pre-run state verified in `commercial_ux_audit.test.ts`. |
| Build & Test | `preflight_simulator` | Pre-Flight Blast-Radius Simulator | Free | None | `available_and_ready` | Verified in `unicorn_capabilities.test.ts` (no mutation of prod state). |
| Build & Test | `batch_stress_matrix` | Batch Counterfactual Stress Matrix | **Pro** | None | `plan_restricted` | Gated behind `batch_simulations` Pro entitlement per organization. |
| Connect | `mcp_gateway` | MCP Runtime Gateway (HTTP & stdio) | Free | None | `available_and_ready` | Verified in `mcp_streamable_http.test.ts` & `real_proxy_e2e.test.ts`. |
| Connect | `sdk_rest_integration` | TypeScript SDK, Python SDK & REST API | Free | None | `available_and_ready` | Workspace SDKs verified (`tsc` + `py_compile`/import); not yet published to public npm/PyPI. |
| Connect | `github_app_impact` | GitHub PR Causal Change Impact | Free | `github` | `available_not_configured` | Local CI gate check verified; live GitHub App requires credentials. |
| Connect | `agent_registry` | Agent Registry & Heartbeats | Free | None | `available_and_ready` | Quota-locked creation verified in Scenario A. |
| Protect | `facts_registry` | Grounded Facts, Evidence & Conflicts | Free | None | `available_and_ready` | Fact creation & invalidation verified in Scenario D. |
| Protect | `dependency_graph` | Causal Dependency Graph | Free | None | `available_and_ready` | Dependency drift propagation (`ALLOW` → `BLOCK`) verified in Scenario D. |
| Protect | `policy_studio` | Policy Studio & Guardrails | Free | None | `available_and_ready` | SHADOW vs ENFORCE verified in `unicorn_capabilities.test.ts`. |
| Protect | `policy_batch_validate` | Policy Rollout Dry-Run Validator | **Pro** | None | `plan_restricted` | Gated behind `policy_batch_validate` Pro entitlement. |
| Protect | `contracts_mandates` | Effect Contracts, Mandates & Delegations | Free | None | `available_and_ready` | Cross-tenant isolation verified in `security_red_team_extended.test.ts`. |
| Operate | `action_gate` | Live Action Gate & Gateway Dispatch | Free | None | `available_and_ready` | `/actions/evaluate` vs `/actions/execute` verified in `real_proxy_e2e.test.ts` & Scenario D. |
| Operate | `approvals_queue` | Human Approval Queue (SoD) | Free | None | `available_and_ready` | Verified in `ux_rbac_billing_journey.test.ts`. |
| Operate | `incidents_causal_room` | Incidents, Kill Switches & Causal Room | Free | None | `available_and_ready` | Kill switch zero-bypass verified in `unicorn_capabilities.test.ts`; RLS isolation in `postgres_persistence.test.ts`. |
| Proof & Audit | `receipts_audit_chain` | Decision Receipts & Audit Hash Chain | Free | None | `available_and_ready` | Full-history rewrite detection verified in `hardening_replay_audit_ui.test.ts` & Scenario D. |
| Proof & Audit | `replay_recovery` | Historical Replay & Drift Recovery | Free | None | `available_and_ready` | Separated Historical Replay & Current-State Drift verified in browser test. |
| Proof & Audit | `compliance_bundle_export` | Signed Compliance Export Bundle | **Pro** | None | `plan_restricted` | Gated behind `compliance_bundle_export` Pro entitlement and `audit_exports` role. |
| Org & Admin | `organizations_rbac` | Organizations, Invitations & 12-Role RBAC | Free | None | `available_and_ready` | Invitations use manual copy-link when email provider is unconfigured. |
| Org & Admin | `vault_and_webhooks` | Secrets Vault & Alert Webhooks | Free | None | `available_and_ready` | Redacted deliveries & cross-tenant isolation verified. |
| Org & Admin | `billing_whop` | Organization Billing (Whop Pro Monthly) | Free | `whop` | `available_not_configured` | Code verified locally; live checkout requires `WHOP_API_KEY`, plan ID, and webhook secret. |
| Org & Admin | `workspace_guardrail_settings` | Workspace Security & Guardrail Floor | Free | None | `available_and_ready` | Floor lock verified in `critical_remediation_security.test.ts`. |

---

## Notable Honest Product-Truth Adjustments

- `AgentPlaygroundModal.tsx` `Double Charge` preset subtitle updated to `"Requires prior settled execution or duplicate key"` after removal of the legacy hardcoded `exec-settled-tx-998` bypass.
- `docs/GETTING_STARTED.md` and `docs/quickstart.md` updated to remove unpublished `pip install cck` claims and disclose Python backend secondary status.
- Manual copy-link invitation sharing is surfaced honestly wherever automated email delivery is not configured (`ManualCopyLinkEmailProvider`).
