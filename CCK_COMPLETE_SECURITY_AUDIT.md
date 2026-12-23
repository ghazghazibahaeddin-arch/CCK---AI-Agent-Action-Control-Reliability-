# CCK — Complete Security Audit

**Audit Date:** 2026-12-17  
**Auditor Role:** Principal Security Engineer, Full-Stack Architect, Payment Security Auditor & Independent QA Director  
**Target Codebase:** CCK (Causal Change Firewall & Decision Integrity Infrastructure — `server.ts`, `src/`, `packages/`, `migrations/`)  
**Overall Security Audit Status:** `PASS` (for Node/Express, TypeScript Engine, PostgreSQL/PGlite RLS, Billing & React Frontend); `PARTIAL` (Legacy Python FastAPI module `src/cck/api/app.py` runtime unexecuted due to missing offline packages); `NOT TESTED` (External live Supabase / Whop / Gemini / Rust native crate — see details)

---

## 1. Executive Security Summary

This audit inspected authentication, session cookies, CSRF & proxy trust boundaries, multi-tenant isolation, cryptographic signing and verification, Causal Lease atomicity, commit-time verification, Action-Bound Approval binding, Proof Links & Receipt redaction, Billing webhooks, MCP/Gateway SSRF controls, and destructive UX confirmation barriers across the repository.

### Verified Remediations Implemented During This Audit

1. **Receipt Share-Token Redacted Sentinel Bypass Eliminated (`server.ts`, `src/storage/postgres_store.ts`, `tests/ts_tests/security_comprehensive_audit.test.ts` `SEC-08`)**
   - **Finding:** Unshared Postgres receipts previously hydrated `null` `shareable_token` as the redacted placeholder `'***REDACTED***'`, and `authorizeReceiptAccess` did not reject placeholder sentinel tokens or short tokens before evaluating equality.
   - **Remediation:**
     - `src/storage/postgres_store.ts` (`hydrateState`) now hydrates null Postgres `shareable_token` values as empty string `''` rather than `'***REDACTED***'`.
     - `server.ts` (`authorizeReceiptAccess`) explicitly rejects `'***REDACTED***'` in both caller-supplied `shareToken` and stored `receipt.shareable_token`, enforces `shareToken.length >= 16` alongside `timingSafeEqual`, and returns HTTP `403`.
   - **Verification:** `PASS` (`SEC-08` subtest 1 in `tests/ts_tests/security_comprehensive_audit.test.ts`, and `Test 9` in `tests/ts_tests/postgres_persistence.test.ts`).

2. **Proxy Header Spoofing Prevention for Session Cookies, CSRF Origin & Checkout Redirects (`server.ts`)**
   - **Finding:** `setSessionCookie`, `clearSessionCookie`, `verifyCookieCsrf`, and `POST /api/v1/billing/checkout` unconditionally trusted `X-Forwarded-Proto` and `X-Forwarded-Host` headers, allowing spoofed forwarded headers on direct deployments to skew CSRF origin checks, downgrade/break `Secure` cookie attributes, or alter derived checkout callback URLs.
   - **Remediation:** Gated `X-Forwarded-Proto` / `X-Forwarded-Host` consumption strictly behind explicit `process.env.CCK_TRUST_PROXY === 'true'` (defaulting to direct request `req.protocol` and `req.get('host')`).
   - **Verification:** `PASS` (`SEC-08` subtest 2 confirms spoofed `x-forwarded-host: evil.attacker.example` / `x-forwarded-proto: https` cannot bypass `verifyCookieCsrf` or poison cookies when `CCK_TRUST_PROXY` is unset).

3. **Unauthenticated Heavy Public Route Rate-Limit Tightening (`server.ts`)**
   - **Finding:** Public unauthenticated heavy endpoints (`/api/v1/doctor/scan`, `/api/v1/doctor/reports/share`, `/api/v1/playground/test-pack`, `/api/v1/playground/shares`, `/api/v1/scanner/upload-and-scan`) shared only the broad API limiter rather than a tight per-IP burst cap.
   - **Remediation:** Added dedicated lowercase route-prefix normalization and a dedicated 60 requests/min per-IP bucket for unauthenticated public heavy endpoints.
   - **Verification:** `PASS` (`compile_applet`, `lint_applet`, `npm test` route coverage).

4. **Strict Multi-Tenant Isolation Across Action Gate, Dependency Graph, Causal Engine, Gateway & Smart Revalidation (`server.ts`, `src/integrity/causal_engine.ts`, `src/intelligence/mcp_gateway.ts`, `src/intelligence/smart_revalidation.ts`, `src/storage/postgres_store.ts`)**
   - **Finding (High):**
     - Evaluation helpers in `server.ts`, `src/integrity/causal_engine.ts`, `src/intelligence/mcp_gateway.ts`, and `src/intelligence/smart_revalidation.ts` previously matched `!item.tenant_id || item.tenant_id === 'tenant_default'` even when evaluating actions for a non-default tenant, leaking `tenant_default` facts, dependencies, or MCP metadata into isolated customer tenants.
     - `GLOBAL_SHARED_COLLECTIONS` in `src/storage/postgres_store.ts` included workspace-scoped or share-scoped collections (`causalRooms`, `causalRoomEvents`, `partnerInvitations`, `verifiableProofLinks`, `sharedDoctorReports`, `playgroundShares`, `githubImpactShares`), and `prepareSnapshotData` risked marking non-public records `is_global = true`.
   - **Remediation:**
     - Restricted fallback `tenant_default` matching strictly to when the requesting tenant itself is `tenant_default` (keeping only explicit global template rules such as baseline `freshnessPolicies` `'*'` separated).
     - Narrowed `GLOBAL_SHARED_COLLECTIONS` to `['skills', 'trustProfiles', 'sourceHealthProfiles']` and updated `prepareSnapshotData` so `is_global = true` applies strictly to unowned entries or explicitly public catalog entries (`skills` on `tenant_default`, or `trustProfiles` / `sourceHealthProfiles` with `visibility === 'PUBLIC'`), while preserving tenant ownership via `item.tenant_id || item.inviter_tenant_id`.
   - **Verification:** `PASS` (`SEC-08` subtest 5 cross-tenant Action Gate isolation + `postgres_persistence.test.ts` `Test 9` RLS cross-tenant query isolation `13/13 PASS`).

5. **Duplicate Team Member Email Prevention (`server.ts`)**
   - **Finding:** `POST /api/v1/auth/members` checked `username` uniqueness but allowed duplicate normalized email addresses within user provisioning.
   - **Remediation:** Normalized and enforced email uniqueness (HTTP `409`) on member creation alongside username uniqueness.
   - **Verification:** `PASS` (`SEC-08` subtest 3).

6. **Multi-Colon Entity Identifier Parsing in Effect Contracts (`server.ts`)**
   - **Finding:** `PATCH /api/v1/contracts/:id` split `fact:<entity_id>:<field>` using naive segment indexing, corrupting entity IDs containing colons (e.g., `fact:order:2048:vip:payment_status`).
   - **Remediation:** Reconstructed multi-colon entity IDs safely via `parts.slice(1, -1).join(':')`.
   - **Verification:** `PASS` (`SEC-08` subtest 4).

7. **Whop Billing Entitlement & Dispute/Chargeback Hardening (`src/billing/whop_service.ts`)**
   - **Finding:** Webhook plan inference could map unrecognized `plan_id` or non-USD nominal amounts `>= 150` (e.g. JPY/KRW) to `pro_annual`, accepted zero-amount paid events, and lacked explicit chargeback/dispute entitlement revocation handlers.
   - **Remediation:** Rejects unknown `plan_id` when configured (`ignored_unrecognized_plan`), enforces `USD` currency check for amount-based annual fallback, requires `amountRaw > 0` for `payment.succeeded` / `invoice.paid`, and revokes Pro entitlements immediately on `payment.dispute.created`, `payment.dispute.opened`, `dispute.created`, and `chargeback.created`.
   - **Verification:** `PASS` (`tests/ts_tests/whop_billing.test.ts` `Whop Webhook Hardening`).

8. **Legacy Python FastAPI Prototype CORS Restriction (`src/cck/api/app.py`)**
   - **Finding:** Legacy FastAPI `app.py` configured `allow_origins=["*"]`.
   - **Remediation:** Replaced wildcard CORS with allowlisted `CCK_CORS_ORIGINS` (defaulting to local loopback origins) and explicit methods/headers.
   - **Verification:** `PASS` (`py_compile`); runtime FastAPI tests `BLOCKED BY EXTERNAL ACCESS` (see Section 4).

---

## 2. Core Threat Surface & Control Matrix

| Security Domain | Control / Mechanism | Status | Evidence |
|---|---|---|---|
| Password Storage & Auth | Per-user salted `scrypt` (`scrypt$<salt>$<hash>`), timing-safe verification, fail-closed auth middleware | `PASS` | `tests/ts_tests/security_red_team.test.ts`, `security_comprehensive_audit.test.ts` |
| Session Cookies & CSRF | `HttpOnly`, `SameSite=Lax`, proxy-gated `Secure`, double-submit / Origin+Referer enforcement | `PASS` | `security_comprehensive_audit.test.ts` (`SEC-08`), `qa_stabilization_regression.test.ts` |
| 7-Role RBAC Matrix | `OWNER`, `ADMIN`, `OPERATOR`, `APPROVER`, `SECURITY_AUDITOR`, `BILLING_ADMIN`, `VIEWER` server-side enforcement | `PASS` | `ux_rbac_billing_journey.test.ts`, `real_proxy_e2e.test.ts` |
| Multi-Tenant Isolation & RLS | `req.cckAuth.tenantId` strict scoping + PostgreSQL `cck_app_runtime` RLS policies | `PASS` | `postgres_persistence.test.ts` (`13/13`), `security_comprehensive_audit.test.ts` (`SEC-01`–`SEC-08`) |
| Action-Bound Approvals & SoD | Digest-bound (`action_digest`), single-use consumption (`CONSUMED`), drift invalidation, distinct approver SoD | `PASS` | `causal_integrity_e2e.test.ts`, `real_proxy_e2e.test.ts` |
| Causal Leases & Commit Verification | Atomic lease lock, concurrent race protection (1 win / 9 fail closed), mid-flight drift abort & compensation | `PASS` | `coherence_regression.test.ts` (`#11`), `causal_integrity_e2e.test.ts` |
| Cryptographic Audit Chain & Receipts | Ed25519 receipt signatures, JWKS lookup, hash-chained audit ledger + Merkle root checkpoint against full-history rewrite | `PASS` | `coherence_regression.test.ts` (`#12`), `verification_hardening.test.ts`, `cli verify` / `verify-audit` |
| SSRF & Outbound Proxy Isolation | Private IP / loopback / metadata host blocking on Gateway & Connector fetch paths (with safe test opt-in) | `PASS` | `real_proxy_e2e.test.ts`, `security_red_team_extended.test.ts` |
| Webhook Security | Raw-body HMAC verification, timestamp replay window rejection, event deduplication, monotonic sequence guard | `PASS` | `coherence_regression.test.ts` (`#10`), `whop_billing.test.ts` |
| Cross-Company Exchange (`cck.exchange.v1`) | Signature-first Ed25519 envelope check, nonce replay protection, partner stream sequence check, immediate revocation | `PASS` | `viral_causal_firewall_e2e.test.ts` |
| Static & Live Agent Safety (`CCK Doctor`) | Credential scrubbing prior to sharing, explicit `DETECTED` / `INFERRED` / `DYNAMICALLY_VERIFIED` separation | `PASS` | `viral_causal_firewall_e2e.test.ts`, `npx tsx src/cli/cck.ts doctor --format json` |

---

## 3. Verification Executed (2026-12-17)

- **Build & TypeScript Lint:** `compile_applet` + `lint_applet` (`tsc -p packages/cck-ts-sdk/tsconfig.json && tsc --noEmit`) — **`PASS` (0 errors)**.
- **Full TypeScript API, Security, Billing, SDK, MCP & Proxy Test Suite (`npm test`):** **`PASS` (`229/229` tests across `39` suites, `0` failures)**.
- **PostgreSQL / PGlite Persistence & RLS Suite (`npm run test:persistence`):** **`PASS` (`13/13` tests, `0` failures)**.
- **Playwright Chromium Real-Browser E2E Suite (`npm run test:browser`):** **`PASS` (`7/7` test files, `0` failures)**.
- **Python Compilation (`python3 -m py_compile`):** **`PASS`** across `packages/cck-python-sdk/cck_sdk/*.py` and `src/cck/**/*.py`.

---

## 4. Known Boundaries & Non-Testable Items in Container

- **Python FastAPI Legacy Test Suite (`tests/unit/*.py`, `tests/integration/*.py`):** `BLOCKED BY EXTERNAL ACCESS` — `pytest`, `fastapi`, `pydantic`, `httpx`, and `pip` are not installed in this container and external PyPI access is unavailable offline.
- **Native Rust Security Crate:** `NOT TESTED` — neither `Cargo.toml`/`.rs` source crates nor `rustc`/`cargo` toolchain exist in this repository/container (see `CCK_RUST_SECURITY_IMPLEMENTATION.md`).
- **Live Third-Party Credentials (External Supabase Cloud, Whop Production, GitHub App Live Webhook, Gemini API):** `BLOCKED BY EXTERNAL ACCESS` — exercised locally against real PGlite Postgres semantics, loopback Express HTTP servers, and SDK contract mocks, not live external SaaS accounts.
