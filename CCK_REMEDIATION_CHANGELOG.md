# CCK — Remediation Changelog

**Audit & Remediation Date:** 2026-12-17  
**Baseline Preserved:** All 40+ UI features, Causal Firewall integrity engines, Effect Contracts, MCP HTTP/Stdio, TS/Python SDKs, CLI, Billing, and `data/cck_storage.json` preserved intact.

---

## Summary of Code Changes & Added Regression Tests

| # | Area | Files Modified | Exact Change | Verification Test |
|---|---|---|---|---|
| 1 | Receipt Share Bypass Hardening | `server.ts`, `src/storage/postgres_store.ts` | Reject `'***REDACTED***'` sentinel in `authorizeReceiptAccess`, require token length `>= 16` + `timingSafeEqual`; hydrate Postgres null `shareable_token` as `''` instead of `'***REDACTED***'` | `SEC-08` (`security_comprehensive_audit.test.ts`), `Test 9` (`postgres_persistence.test.ts`): `PASS` |
| 2 | Proxy Header Spoofing Guard | `server.ts` | Gate `x-forwarded-proto` / `x-forwarded-host` behind `CCK_TRUST_PROXY === 'true'` in `setSessionCookie`, `clearSessionCookie`, `verifyCookieCsrf`, and `POST /api/v1/billing/checkout` | `SEC-08` (`security_comprehensive_audit.test.ts`): `PASS` |
| 3 | Public Heavy Route Rate Limiter | `server.ts` | Normalize route prefix case and apply stricter 60 req/min per-IP cap to unauthenticated heavy endpoints (`/api/v1/doctor/scan`, `/api/v1/doctor/reports/share`, `/api/v1/playground/test-pack`, `/api/v1/playground/shares`, `/api/v1/scanner/upload-and-scan`) | `compile_applet`, `lint_applet`, `npm test`: `PASS` |
| 4 | Cross-Tenant `tenant_default` Read Isolation | `server.ts`, `src/integrity/causal_engine.ts`, `src/intelligence/mcp_gateway.ts`, `src/intelligence/smart_revalidation.ts` | Restrict `tenant_default` fallback strictly to requests operating in `tenant_default`; prevent non-default customer tenants from inheriting `tenant_default` facts, dependencies, or MCP metadata | `SEC-08` (`security_comprehensive_audit.test.ts`): `PASS` |
| 5 | PostgreSQL `cck_collection_records` RLS Scoping | `src/storage/postgres_store.ts` | Remove tenant/share collections from `GLOBAL_SHARED_COLLECTIONS`; resolve `item.tenant_id \|\| item.inviter_tenant_id`; restrict `is_global = true` strictly to unowned catalog entries (`skills` on `tenant_default`, public `trustProfiles`/`sourceHealthProfiles`) | `Test 9` (`postgres_persistence.test.ts`): `PASS` |
| 6 | Member Provisioning Email Uniqueness | `server.ts` | Enforce case-insensitive email uniqueness (`409 Conflict`) in `POST /api/v1/auth/members` | `SEC-08` (`security_comprehensive_audit.test.ts`): `PASS` |
| 7 | Contract Multi-Colon Entity Parsing | `server.ts` | Preserve colons inside `fact:<entity_id>:<field>` via `parts.slice(1, -1).join(':')` in `PATCH /api/v1/contracts/:id` | `SEC-08` (`security_comprehensive_audit.test.ts`): `PASS` |
| 8 | Whop Payment Webhook Hardening | `src/billing/whop_service.ts` | Reject unrecognized `plan_id` (`ignored_unrecognized_plan`), require `USD` currency for `>= 150` annual fallback, require positive `amountRaw > 0` on paid events, and immediately downgrade Pro on dispute/chargeback webhooks | `Whop Webhook Hardening` (`whop_billing.test.ts`): `PASS` |
| 9 | Legacy Python FastAPI CORS Hardening | `src/cck/api/app.py` | Replace `allow_origins=["*"]` with allowlisted `CCK_CORS_ORIGINS` and explicit HTTP methods/headers | `py_compile`: `PASS`; runtime pytest: `BLOCKED BY EXTERNAL ACCESS` |
| 10 | Two-Click Inline UX Safety Confirmations | `KillSwitchBreakerView.tsx`, `PolicyStudioCiView.tsx`, `SecureRuntimeProtectionView.tsx`, `OrganizationsAndSettingsViews.tsx`, `ToolMcpRuntimeView.tsx`, `DeveloperEcosystemView.tsx`, `App.tsx` | Guard Kill Switch toggle, webhook delete, policy delete, secret revoke, partner revoke, tool grant revoke, trust profile revoke, agent disconnect, and evidence revoke with two-click inline confirmations (zero `window.confirm`, zero Playwright selector regression) | `npm run test:browser` (`7/7` suites): `PASS` |
| 11 | Regression Tests Added | `tests/ts_tests/security_comprehensive_audit.test.ts`, `tests/ts_tests/whop_billing.test.ts`, `tests/ts_tests/postgres_persistence.test.ts` | Added `SEC-08`, `Whop Webhook Hardening`, and `Test 9` RLS/hydration regressions | `npm test` (`229/229`), `npm run test:persistence` (`13/13`): `PASS` |
