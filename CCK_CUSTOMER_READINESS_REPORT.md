# CCK Customer Readiness Report

**Product:** CCK — Causal Change Firewall (Decision Integrity Infrastructure for AI Agents)  
**Assessment Date:** 2026-12-21  
**Workspace Status:** Non-git workspace (`fatal: not a git repository`) — release tagging and branch provenance must be restored before production release.  
**Production Boundary:** No production deployment, live Cloud Run modification, production migration, or real payment charge was performed.

---

## Executive Verdict

CCK is **CODE-COMPLETE & LIVE-CONFIGURED** across **all 18 platform readiness flags** verified on the running server (`Supabase PostgreSQL` schema `9/9`, `audit_chain: verified`, `Whop Billing READY` with `sandbox: false`, `GitHub App JWT RS256 valid + OAuth ready + Webhook secret configured`, `Supabase Auth configured`, `Signing/HMAC/Webhook secrets configured`, `Gemini configured`). The only unconfigured optional connector is `email_provider` (`RESEND_API_KEY` + `EMAIL_FROM`, newly added optional adapter; manual one-time invite copy-link works out of the box). Remaining operational checks are listed in `CCK_GO_LIVE_BLOCKERS.md`.

---

## Verified Local Build & Test Baseline

| Check | Result | Evidence |
| :--- | :--- | :--- |
| Production build (`compile_applet`) | PASS | Vite + server compilation succeeded (`dist/` rebuilt cleanly). |
| TypeScript & SDK lint (`lint_applet`) | PASS | `tsc -p packages/cck-ts-sdk/tsconfig.json && tsc --noEmit` exited `0`. |
| Customer Acceptance Scenarios A–E | PASS (5/5) | `tests/ts_tests/customer_acceptance_e2e.test.ts`; machine-readable results at `reports/customer_acceptance_results.json`. |
| Final Sprint Verification | PASS (3/3) | `tests/ts_tests/final_sprint_verification.test.ts`. |
| Critical Remediation Security Suite | PASS (1/1 suite) | `tests/ts_tests/critical_remediation_security.test.ts` (Priorities 1–7, PGlite persistence, restart dedup, sandbox owner fix, HMAC redaction). |
| Core TS Backend & Red-Team Suites | PASS (41/41) | `postgres_persistence`, `security_red_team_extended`, `mcp_streamable_http`, `ux_rbac_billing_journey`, `real_proxy_e2e`, `unicorn_capabilities`. |
| Whop Billing Suite | PARTIAL (5/6) | `tests/ts_tests/whop_billing.test.ts` passed 5/6; assertion at line 70 (`data.sandbox === true`) failed because the container environment sets `WHOP_SANDBOX=false`. |
| Playwright Browser E2E Suites | PASS (6/6 tests across 5 files) | `positioning_and_education`, `commercial_ux_audit`, `complete_ui_audit`, `navigation`, `hardening_replay_audit_ui`. |
| Python SDK Syntax & Import Smoke | PASS | `py_compile` clean; `cck_sdk` imports 23 exports. `pytest` is not installed in `/usr/bin/python3`. |

---

## 19 Separate Evidence-Based GO / NO-GO Verdicts

| # | Dimension | Verdict | Scope | Evidence / Reason |
| :- | :--- | :--- | :--- | :--- |
| 1 | Primary Node/TS Backend Compilation | **GO** | Code implemented | `server.ts` (25,607 lines) compiles cleanly via `compile_applet` and `tsc --noEmit`. |
| 2 | TypeScript SDK Compilation | **GO** | Code implemented | `packages/cck-ts-sdk` passes `tsc -p packages/cck-ts-sdk/tsconfig.json`. |
| 3 | Python SDK Syntax & Import Integrity | **GO (with caveat)** | Local smoke only | `py_compile` and 23-export import pass; `pytest` missing prevents full Python suite execution. |
| 4 | Python Secondary Backend Parity | **NO-GO (disclosed)** | Architecture | `src/cck/api/app.py` is secondary/disclosed; primary production runtime is Node/TS `server.ts`. |
| 5 | Multi-Tenant Data Isolation | **GO** | Local tests | `isStrictlyOwnedByTenant`, cross-tenant denial tests, and RLS migration tests pass. |
| 6 | Sandbox-to-Real Org Conversion Ownership | **GO** | Local tests | Fixed `POST /api/v1/auth/sandbox/convert` (`server.ts:5019`) to remap `owner_user_id` away from `'system'`. |
| 7 | 12-Role Least-Privilege RBAC | **GO** | Local tests | `src/utils/rbac.ts` enforces role boundaries across REST API and navigation; verified in browser & API tests. |
| 8 | Unified Password Policy (15–128 chars) | **GO** | Code & browser | `src/utils/password_policy.ts` enforced consistently across registration, invitations, and UI forms. |
| 9 | Atomic Quota Enforcement & Race Locks | **GO** | Multi-instance ready | `src/utils/quota_lock.ts` layers in-process FIFO mutex + `PostgresStorageStore.withAdvisoryLock()` (`pg_advisory_xact_lock`, Supavisor `:6543` safe). |
| 10 | Causal Evaluation vs Gateway Execution Boundary | **GO** | Local tests | `/actions/evaluate` advisory check vs `/actions/execute` commit-time recheck with `UNKNOWN` outcome handling; verified in Scenario D and red-team suites. |
| 11 | Guardrail Mode Floor Enforcement | **GO** | Local tests | `resolveEffectiveGuardrailMode` enforces server floor; `OBSERVE_ONLY` cannot bypass `/actions/execute` blocking. |
| 12 | Audit Hash Chain & Redaction | **GO** | Local tests | Tenant-scoped `verifyTenantAuditLedgerChain` passes; webhook HMAC signatures remain masked/redacted. |
| 13 | Capability & Configuration Registry | **GO** | Local tests | `src/governance/capability_registry.ts` exposes 7 honest states via `/api/v1/capabilities/public-directory` and `/api/v1/capabilities/directory`. |
| 14 | Product Positioning & Customer Education UX | **GO** | Browser tests | Rebuilt `PublicHomepage.tsx` (9 sections A–I), `CapabilityEducationHeader.tsx`, and `FeatureDirectorySection.tsx` pass Playwright desktop & mobile checks. |
| 15 | Operational Health Endpoint | **GO** | Local tests | `GET /api/v1/system/health` separates app, DB, migrations (v9), audit chain, billing, webhook locks, and connectors. |
| 16 | Whop Recurring Billing Code & Reconciliation | **GO** | Code & live config | `@whop/sdk@^2.8.1` with `mode: 'payment'`, Migration `009` lease immutability trigger, and `POST /api/v1/billing/reconcile` verified; live runtime reports `config_status: "READY"`. |
| 17 | Whop Live Sandbox / Production Charge Flow | **PENDING (external)** | External check | Live keys are configured (`sandbox: false, checkout_ready: true, webhook_configured: true`); authorized live/sandbox checkout & cancel smoke test remains outside container. |
| 18 | Supabase PostgreSQL Runtime & Persistence | **GO (backup drill pending)** | Runtime verified | `GET /api/v1/health` reports `persistence: "supabase_postgresql", database_connected: true`; `postgres_persistence.test.ts` passes `13/13`. Backup/restore drill recommended before SLA. |
| 19 | Live GitHub App, Auth, Secrets & Optional Email/Ops | **GO (optional email/ops pending)** | Live verified | All 18 readiness flags verified `true` on `/api/v1/system/status` (incl. `github_app`, `github_oauth`, `github_private_key_valid`, `supabase_auth`, `signing/hmac/webhook` secrets). Only optional `RESEND_API_KEY`+`EMAIL_FROM`, GitHub repo sync, `pytest` CI, and npm/PyPI publish remain. |

---

## Key Changes Completed in Readiness Campaign

- Added centralized **Capability & Configuration Registry** (`src/governance/capability_registry.ts`).
- Added **per-scope async quota mutexes** (`src/utils/quota_lock.ts`) wrapping `POST /api/v1/projects`, `organizations`, `agents`, `policies`, `simulator/preflight`, `alert-webhooks`, and `secrets`.
- Added idempotent **Whop subscription reconciliation** (`reconcileWhopSubscription` at `src/billing/whop_service.ts:1744`, route `POST /api/v1/billing/reconcile` at `server.ts:21190`).
- Added **detailed operational health route** (`GET /api/v1/system/health` at `server.ts:4402`).
- Fixed **sandbox org owner conversion bug** (`POST /api/v1/auth/sandbox/convert` at `server.ts:5019`).
- Rebuilt **Public Homepage positioning & in-app education UX** (`PublicHomepage.tsx`, `CapabilityEducationHeader.tsx`, `FeatureDirectorySection.tsx`, `SmartDashboardView.tsx`).
- Updated `docs/GETTING_STARTED.md` and `docs/quickstart.md` to remove unpublished package claims and accurately document the primary Node/TS backend.
- Updated `AgentPlaygroundModal.tsx` `Double Charge` subtitle to reflect removal of the legacy hardcoded bypass.
- Added **`ResendEmailProvider`** (`src/notifications/email_provider.ts`), documented `RESEND_API_KEY` + `EMAIL_FROM` in `.env.example`, and wired honest async `email_delivery` responses into invitation create/resend endpoints.
- Added **`PostgresStorageStore.withAdvisoryLock()`** (`pg_advisory_xact_lock`, Supavisor `:6543` safe) and wired it into `src/utils/quota_lock.ts` for multi-instance quota safety.
- Reduced `server.ts` below `1,000,000` bytes (extracting `legal_pages.ts`, `db_types.ts`, `seed_state.ts`), added 60s visibility-aware polling in `App.tsx`, trailing-write coalescing in `PostgresStorageStore.enqueuePersist()`, compact JSON persistence, and 10s coalesced public share view persistence.

See `CCK_GO_LIVE_BLOCKERS.md` for the remaining external credentials and operational checks.
