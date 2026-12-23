# CCK Marketing Claim Verification Matrix

**Allowed Status Vocabulary (Strict):**  
`VERIFIED_OPERATIONAL` | `AVAILABLE_REQUIRES_CONFIGURATION` | `PLAN_RESTRICTED` | `ROLE_RESTRICTED` | `DEMO_ONLY` | `PARTIALLY_IMPLEMENTED` | `UNAVAILABLE`

| Public / In-App Claim | Status | Grounded Evidence & Caveat |
| :--- | :--- | :--- |
| "CCK evaluates agent actions before external execution (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, `REVALIDATE`)." | `VERIFIED_OPERATIONAL` | Verified in `real_proxy_e2e.test.ts`, Scenario D, and `positioning_and_education.test.ts`. |
| "Invalidating a bound business fact switches dependent actions from `ALLOW` to `BLOCK`." | `VERIFIED_OPERATIONAL` | Verified in `customer_acceptance_e2e.test.ts` (Scenario D). |
| "CCK separates advisory evaluation (`/actions/evaluate`) from gateway execution (`/actions/execute`)." | `VERIFIED_OPERATIONAL` | Verified in `critical_remediation_security.test.ts` and `real_proxy_e2e.test.ts`. |
| "Ambiguous downstream timeouts are recorded as `UNKNOWN` without blind double-retry." | `VERIFIED_OPERATIONAL` | Verified in Action Gate execution flow & documented across UI/docs. |
| "Try the Action Playground without logging in." | `VERIFIED_OPERATIONAL` | Verified in `commercial_ux_audit.test.ts` and `positioning_and_education.test.ts`. |
| "CCK Doctor scans `mcp.json` / agent manifests and redacts secrets." | `VERIFIED_OPERATIONAL` | Active static scanner in `PublicHomepage.tsx` & dashboard. |
| "Emergency Kill Switch instantly blocks matching actions across Action Gate & MCP." | `VERIFIED_OPERATIONAL` | Verified in `unicorn_capabilities.test.ts` (subtest 3). |
| "Tamper-evident SHA-256 audit hash chain verifies per tenant." | `VERIFIED_OPERATIONAL` | Verified in Scenario D (`verified=true`) and `hardening_replay_audit_ui.test.ts`. |
| "Separate Historical Replay from Current-State Drift analysis." | `VERIFIED_OPERATIONAL` | Verified in `hardening_replay_audit_ui.test.ts`. |
| "12-role least-privilege RBAC protects workspace operations." | `VERIFIED_OPERATIONAL` | `src/utils/rbac.ts`; verified in `ux_rbac_billing_journey.test.ts` & `commercial_ux_audit.test.ts`. |
| "MCP Streamable HTTP (`/mcp`) and local stdio bridge." | `VERIFIED_OPERATIONAL` | Verified in `mcp_streamable_http.test.ts` & `real_proxy_e2e.test.ts`. |
| "TypeScript SDK & Python SDK available for integration." | `PARTIALLY_IMPLEMENTED` | Both compile/import cleanly from workspace (`packages/cck-ts-sdk`, `packages/cck-python-sdk`) and pass Node integration test; **not yet published** to public npm/PyPI, and `pytest` is absent in this container. |
| "GitHub PR Causal Change Impact integration." | `AVAILABLE_REQUIRES_CONFIGURATION` | Local CI gate check (`POST /api/v1/ci/gate-check`) works immediately; live GitHub App requires configured credentials (`GITHUB_APP_ID`, private key, webhook secret). |
| "Pro Monthly ($19/month per organization) hosted checkout via Whop." | `AVAILABLE_REQUIRES_CONFIGURATION` | Code, Migration `009`, and `POST /api/v1/billing/reconcile` verified with signed local payloads; live checkout requires matching `WHOP_SANDBOX`, `WHOP_API_KEY`, plan ID, and webhook secret. |
| "Batch Counterfactual Stress Matrix (up to 20 scenarios)." | `PLAN_RESTRICTED` | Requires active CCK Pro subscription on the organization (`batch_simulations`). |
| "Policy Rollout Dry-Run Validator." | `PLAN_RESTRICTED` | Requires active CCK Pro subscription (`policy_batch_validate`) and policy management role. |
| "Signed Compliance Export Bundle." | `PLAN_RESTRICTED` | Requires active CCK Pro subscription (`compliance_bundle_export`) and `audit_exports` role. |
| "Approvals, Vault/Webhooks, Billing, Policy management restricted to authorized roles." | `ROLE_RESTRICTED` | Enforced server-side and surfaced accurately as `role_restricted` in `GET /api/v1/capabilities/directory`. |
| "Automated email invitations & password reset delivery." | `AVAILABLE_REQUIRES_CONFIGURATION` | Currently uses `ManualCopyLinkEmailProvider`; requires configuring transactional email credentials for automated send. |
| "Production Python FastAPI backend with full SaaS parity." | `UNAVAILABLE` | `src/cck/api/app.py` is explicitly secondary/reference-only; primary backend is Node/TS `server.ts`. |
| "Public npm (`npm install @cck/...`) or PyPI (`pip install cck`) packages." | `UNAVAILABLE` | Not yet published; docs updated to instruct local workspace installation. |
| "Annual Pro plan or Team plan." | `UNAVAILABLE` | Removed per product decision; only Free (`$0`) and Pro Monthly (`$19/month per organization`) exist. |
