# CCK End-to-End Customer Test Report

**Date:** 2026-12-21  
**Primary Machine-Readable Artifact:** `reports/customer_acceptance_results.json` (`executed_at`: `2026-12-21T16:08:08.278Z`)

---

## 1. Customer Acceptance Scenarios (A–E)

Executed via `npx tsx --test tests/ts_tests/customer_acceptance_e2e.test.ts` (**PASS — 5/5**):

| Scenario | Status | Verified Behavior |
| :--- | :--- | :--- |
| **A — Free Tier & Parallel Quota Races** | **PASS** | `orgBurst=0/5 created`, `projBurst=2/6 created (4x402)`, `agentBurst=4/8 created (4x402)` under concurrent burst requests serialized by `withTenantQuotaLock` / `withUserOrgQuotaLock`. |
| **B — Whop Reconciliation** | **PASS** | Missing `WHOP_API_KEY` returns honest `503 provider_unavailable`; idempotent state transitions verified: `active` → unchanged, `cancel_at_period_end` → retains Pro, `expired` → reverts to Free. |
| **C — Organization Billing Isolation** | **PASS** | Upgrading Org A to Pro permits creating secondary Org B, which starts cleanly on Free tier (`is_pro=false`). Pro entitlements do not leak across organizations. |
| **D — Causal Workflow Integrity** | **PASS** | Registered entity/fact + dependency → initial evaluation returned `ALLOW` → invalidated fact via `POST /api/v1/facts/invalidate` → subsequent evaluation returned `BLOCK`; tenant-scoped audit hash chain returned `verified=true`. |
| **E — Health & Capability Registry** | **PASS** | `GET /api/v1/system/health` distinguishes app, DB, migrations (v9), billing, webhooks, and connectors; public and authenticated capability directory endpoints return 6 structured groups and honest readiness states. |

---

## 2. Automated Backend, Security & Persistence Test Matrix

| Test Suite | Result | Notes |
| :--- | :--- | :--- |
| `tests/ts_tests/final_sprint_verification.test.ts` | PASS (3/3) | Verifies baseline remediation assertions. |
| `tests/ts_tests/critical_remediation_security.test.ts` | PASS (1/1 suite) | Priorities 1–7, PGlite persistence, restart webhook dedup, sandbox conversion owner remap fix, masked HMAC digest verification, `OBSERVE_ONLY` vs `BLOCK` floor verification. |
| `tests/ts_tests/postgres_persistence.test.ts` | PASS (13/13) | Schema migrations, SSL config preservation, retry recovery, RLS isolation for `causalRooms` and `partnerInvitations`, empty unshared receipt tokens. |
| `tests/ts_tests/real_proxy_e2e.test.ts` | PASS (5/5) | Real TCP/HTTP proxy, SSRF fail-closed, 4 gate verdicts (`ALLOW`/`BLOCK`/`REQUIRE_APPROVAL`/`REVALIDATE`), idempotency replay, rate limiting (429), 7-role RBAC, TS/Python SDKs, MCP secret lease & stdio child process. |
| `tests/ts_tests/security_red_team_extended.test.ts` | PASS (9/9) | RED-11 replay, RED-13 prompt injection, RED-14 metadata SSRF, RED-15 negative budget rejection, RED-16/17/18 cross-tenant isolation, RED-19 `OBSERVE` mode, RED-20 disconnect & export. |
| `tests/ts_tests/unicorn_capabilities.test.ts` | PASS (5/5) | Pre-flight simulator, SHADOW vs ENFORCE policy studio, kill switch zero-bypass, SSRF-guarded signed alert webhooks & circuit breaker, cryptographic receipt verifier & CI gate. |
| `tests/ts_tests/ux_rbac_billing_journey.test.ts` | PASS (3/3) | Quota warnings (80%, near-limit, 100%), Whop readiness matrix, full causal onboarding journey, isolated signed webhook Pro upgrade/downgrade & RBAC approval queue. |
| `tests/ts_tests/whop_billing.test.ts` | **5/6 PASS, 1 FAIL** | **Line 70 failure:** test expects `data.sandbox === true`; running container environment has `WHOP_SANDBOX=false`. Test was **not** weakened or skipped. |

---

## 3. Real Browser E2E Suites (Playwright)

All **5 browser test files (6 test cases)** passed against freshly compiled production `dist/` served by `server.ts`:

| Suite | Duration | Result | Verified Scope |
| :--- | :--- | :--- | :--- |
| `tests/browser/positioning_and_education.test.ts` | 12.2s | PASS | Mission B hero & 4 CTAs, 10-step lifecycle, Feature Directory, pricing, 390px mobile & 1440px desktop zero overflow, live Playground eval, auth registration, in-app `CapabilityEducationHeader` + authenticated `FeatureDirectorySection`. |
| `tests/browser/commercial_ux_audit.test.ts` | 14.5s | PASS | Public homepage positioning CTAs, code tab switcher (Python SDK), mobile 360px & desktop 1440px zero overflow, Playground launch, guided onboarding focused sidebar, Scenarios `READY (NOT YET RUN)` -> `PASS`, Benchmark honest pre-run state, Free limit warning at 3/3 members, multi-role RBAC checks. |
| `tests/browser/complete_ui_audit.test.ts` | 25.4s | PASS | Real browser UI/UX interactive workflows, URL routing, reload persistence, Back/Forward history, cross-section state sync. |
| `tests/browser/hardening_replay_audit_ui.test.ts` | 24.7s | PASS | Audit chain full-history rewrite protection, separated Historical Replay vs Current-State Drift UI, deterministic `Metadata SSRF` `BLOCK` preset. |
| `tests/browser/navigation.test.ts` (2 tests) | 31.7s + 7.3s | PASS | Anonymous session, restored sandbox, all navigation sections desktop/mobile, clean real-user workspace, iframe/cache headers, file uploads. |

---

## 4. Test Selector & Truthfulness Updates Applied

- `tests/browser/commercial_ux_audit.test.ts`: updated CTA selectors (`Start Free`, `Try the Action Playground`, Mission B headings) to match rebuilt `PublicHomepage.tsx`.
- `tests/browser/complete_ui_audit.test.ts` & `tests/browser/navigation.test.ts`: updated test passwords from 14 chars (`StrongPass123!`) to 20 chars (`StrongPassphrase123!`) to satisfy the unified 15–128 char password policy.
- `tests/browser/hardening_replay_audit_ui.test.ts`: switched UI block test from the removed hardcoded `Double Charge` bypass to the deterministic `Metadata SSRF` `BLOCK` guard.
- `tests/ts_tests/critical_remediation_security.test.ts`: verified masked HMAC signature format + digest match instead of weakening secret redaction; explicitly enabled `OBSERVE_ONLY` + `enforce_guardrail_floor: false` for evaluate-only telemetry test while confirming `/actions/execute` forces `BLOCK`.
- `tests/browser/positioning_and_education.test.ts`: added `/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell` fallback path.
