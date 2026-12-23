# Security Summary

This release (**CCK — Complete Security, Logic, User Safety & Payment Audit**, verified `2026-12-17`) hardens the **Node.js / TypeScript Control Plane, Causal Change Firewall, PostgreSQL RLS Persistence, Whop Billing Engine, and Multi-Role React Workspace** while preserving every existing CCK capability. All core TypeScript build, lint, API/security/billing, PostgreSQL/PGlite RLS persistence, Python syntax compilation, and Chromium Playwright browser suites passed on the final codebase.

- **External & Secondary Runtime Boundaries:** Hosted external Supabase, live Whop production checkout, and live Gemini API keys remain `BLOCKED BY EXTERNAL ACCESS` in this offline sandbox (`NOT TESTED` against live external SaaS; locally verified against real PGlite Postgres semantics and loopback Express HTTP servers). The legacy Python FastAPI test suite (`tests/unit`, `tests/integration`) is `BLOCKED BY EXTERNAL ACCESS` offline (`pip`/`pytest`/`fastapi` not installed; `py_compile` `PASS`), and native Rust crates are `NOT TESTED` (no `.rs` / `Cargo.toml` files or `rustc`/`cargo` toolchain exist in the repository).

## Security Hardening & Bugs Found and Resolved

1. **Receipt Share Redacted Sentinel Bypass Eliminated (`server.ts`, `src/storage/postgres_store.ts`, `SEC-08`, `Test 9`):**
   - **Fix:** Null Postgres `shareable_token` rows now hydrate as `''` rather than `'***REDACTED***'`, and `authorizeReceiptAccess` strictly rejects `'***REDACTED***'` or tokens shorter than 16 characters with HTTP `403` before `timingSafeEqual`.
2. **Proxy Header Spoofing Guard for Cookies, CSRF & Checkout (`server.ts`, `SEC-08`):**
   - **Fix:** Gated `X-Forwarded-Proto` and `X-Forwarded-Host` inside `setSessionCookie`, `clearSessionCookie`, `verifyCookieCsrf`, and `POST /api/v1/billing/checkout` behind explicit `CCK_TRUST_PROXY === 'true'`.
3. **Strict Multi-Tenant Isolation Across Causal Engines & Postgres RLS (`server.ts`, `src/integrity/causal_engine.ts`, `src/intelligence/mcp_gateway.ts`, `src/intelligence/smart_revalidation.ts`, `src/storage/postgres_store.ts`):**
   - **Fix:** Prevented non-default tenants from reading `tenant_default` facts, dependencies, or MCP servers; narrowed `GLOBAL_SHARED_COLLECTIONS` strictly to `['skills', 'trustProfiles', 'sourceHealthProfiles']` and ensured `prepareSnapshotData` preserves `tenant_id || inviter_tenant_id` ownership without wrongly setting `is_global = true`.
4. **Public Heavy Route Rate-Limiting, Duplicate Member Email & Contract Colon Parsing (`server.ts`, `SEC-08`):**
   - **Fix:** Added a 60 req/min per-IP limiter bucket for unauthenticated heavy public routes (`/api/v1/doctor/scan`, `/api/v1/doctor/reports/share`, `/api/v1/playground/test-pack`, `/api/v1/playground/shares`, `/api/v1/scanner/upload-and-scan`), enforced case-insensitive email uniqueness (`409`) in `POST /api/v1/auth/members`, and fixed colon-containing entity ID reconstruction in `PATCH /api/v1/contracts/:id`.
5. **Whop Payment Webhook Hardening & Dispute Revocation (`src/billing/whop_service.ts`, `whop_billing.test.ts`):**
   - **Fix:** Rejected unrecognized `plan_id` values (`ignored_unrecognized_plan`), scoped `>= 150` annual fallback strictly to `USD`, required `amountRaw > 0` on paid webhooks, and implemented immediate Pro entitlement revocation on `payment.dispute.created`, `payment.dispute.opened`, `dispute.created`, and `chargeback.created`.
6. **Legacy Python FastAPI CORS Restriction (`src/cck/api/app.py`):**
   - **Fix:** Replaced `allow_origins=["*"]` with allowlisted `CCK_CORS_ORIGINS` and explicit methods/headers.
7. **Inline Two-Click User Safety Confirmations (`KillSwitchBreakerView.tsx`, `PolicyStudioCiView.tsx`, `SecureRuntimeProtectionView.tsx`, `OrganizationsAndSettingsViews.tsx`, `ToolMcpRuntimeView.tsx`, `DeveloperEcosystemView.tsx`, `App.tsx`):**
   - **Fix:** Added inline two-click confirmations (zero `window.confirm`, zero Playwright selector breakage) for Kill Switch toggling, webhook deletion, policy rule deletion, secret lease revocation, partner federation revocation, MCP tool grant revocation, trust profile revocation, agent disconnection, and evidence revocation.

---

## PoC Verification

All checks below ran directly against the final codebase (`2026-12-17`):

- **Build & TypeScript Lint (`compile_applet`, `lint_applet`):**
  - `npm run build` (`tsc -p packages/cck-ts-sdk/tsconfig.json && vite build`): **`PASS`** (`0` errors)
  - `npm run lint` (`tsc -p packages/cck-ts-sdk/tsconfig.json && tsc --noEmit`): **`PASS`** (`0` errors)
- **Full API, Security, SDK, MCP, Billing & Reverse Proxy Suite (`npm test`):**
  - **`229 / 229` tests `PASS`** across **`39` suites** (`0` fail, `0` skipped, `0` cancelled), including `SEC-01`–`SEC-08`, `Whop Webhook Hardening`, causal race (`#11`), Audit Chain full-history rewrite protection (`#12`), Historical Replay vs Drift separation (`#13`), and live TypeScript/Python SDK & MCP checks.
- **PostgreSQL / PGlite Persistence & RLS Suite (`npm run test:persistence`):**
  - **`13 / 13` tests `PASS`** (`0` fail): Migrations `001`–`008`, `cck_app_runtime` RLS cross-tenant isolation (`Test 9`), unshared receipt `shareable_token === ''` hydration, append-only immutability triggers, and AES-256-GCM backup/restore.
- **Playwright Chromium Real-Browser E2E (`npm run test:browser`):**
  - **`7 / 7` test files `PASS`** (`0` fail) across desktop (`1440x900`) and mobile (`360x800`), commercial UX, complete interactive CRUD & URL routing, Audit Chain & Replay UI, production `dist/` upload/headers, Action Playground / GitHub Impact / Causal Room, and viral flows.
- **CLI & Python Syntax Verification:**
  - `npx tsx src/cli/cck.ts doctor --format json`: **`PASS`** (discovered & scanned `237` files).
  - `python3 -m py_compile` across `packages/cck-python-sdk/cck_sdk/*.py` and `src/cck/**/*.py`: **`PASS`**.
