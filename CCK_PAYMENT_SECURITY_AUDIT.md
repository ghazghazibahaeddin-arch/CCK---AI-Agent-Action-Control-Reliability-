# CCK — Payment Security Audit

**Audit Date:** 2026-12-17  
**Target Modules:** `src/billing/whop_service.ts`, `server.ts` (`/api/v1/billing/*`, `/api/v1/webhooks/whop`), `tests/ts_tests/whop_billing.test.ts`, `tests/ts_tests/ux_rbac_billing_journey.test.ts`  
**Overall Payment Security Status:** `PASS` (local webhook signature verification, quota/entitlement gating, plan catalog, proxy CSRF protection, and automated tests); `BLOCKED BY EXTERNAL ACCESS` (live production Whop API charges — intentionally not executed)

---

## 1. Billing Architecture & Entitlement Controls

- **Authoritative Plan Catalog (`src/billing/whop_service.ts`):**
  - `free` ($0/mo): Strictly bounded usage quotas (`max_agents`, `max_actions_per_month`, etc.). Pro features return HTTP `402 Payment Required` when accessed on `free` tier (`checkProFeatureAccess`).
  - `pro_monthly` ($19/mo) & `pro_annual` ($190/yr): Activated **only** by verified server-side billing webhooks or verified server-side Whop API confirmation — client-supplied plan/tier headers or request body overrides are ignored (`anti-spoofing` verified).
- **RBAC Enforcement:** Only `OWNER` and `BILLING_ADMIN` can initiate checkout (`POST /api/v1/billing/checkout`) or cancel subscriptions; `VIEWER`, `OPERATOR`, `APPROVER`, and `SECURITY_AUDITOR` receive HTTP `403`.
- **Fail-Closed Action Gate Interaction:** Exceeding billing/execution limits fails closed cleanly without letting gated agent actions execute unchecked.

---

## 2. Payment Security Vulnerabilities Identified & Remediated

### P1 — Unrecognized Plan ID & Non-USD Currency Fallback Inflation (`src/billing/whop_service.ts`)
- **Vulnerability:** `resolvePlanKeyFromWebhook` fell back to amount heuristics even when an explicit unrecognized `whopPlanId` didn't match configured `proMonthlyPlanId` / `proAnnualPlanId`, and checked `amountVal >= 150` without checking currency (meaning `190 JPY` or `500 INR` could accidentally resolve as `pro_annual`).
- **Remediation:**
  1. When `proMonthlyPlanId` or `proAnnualPlanId` is configured and the webhook carries an explicit `plan_id` that matches neither, return `null` and record outcome `'ignored_unrecognized_plan'` instead of upgrading entitlements.
  2. Restrict `amountVal >= 150` fallback promotion to `pro_annual` strictly to `currency.toUpperCase() === 'USD'`.

### P2 — Zero-Amount Paid Webhook Acceptance (`src/billing/whop_service.ts`)
- **Vulnerability:** `payment.succeeded` / `invoice.paid` events lacking a positive verified amount (`amountRaw <= 0`) could activate Pro status when price data was missing or zeroed.
- **Remediation:** Require positive `amountRaw > 0` before activating Pro on `payment.succeeded` / `invoice.paid` webhooks.

### P3 — Missing Chargeback / Dispute Entitlement Revocation (`src/billing/whop_service.ts`)
- **Vulnerability:** Dispute/chargeback webhook events (`payment.dispute.created`, `payment.dispute.opened`, `dispute.created`, `chargeback.created`) were not explicitly mapped to immediate entitlement revocation.
- **Remediation:** Added explicit dispute/chargeback handling that immediately downgrades tenant entitlements (`plan_tier = 'free'`, `status = 'past_due'`) while preserving workspace data and recording audit/billing history.

### P4 — Checkout Callback URL Spoofing via Untrusted Proxy Headers (`server.ts`)
- **Vulnerability:** `POST /api/v1/billing/checkout` derived `redirect_url` origin using `x-forwarded-proto` / `x-forwarded-host` even when not running behind an explicitly configured trusted proxy.
- **Remediation:** Gated `x-forwarded-proto` and `x-forwarded-host` trust behind `process.env.CCK_TRUST_PROXY === 'true'`.

---

## 3. Verification Results (`tests/ts_tests/whop_billing.test.ts` & `ux_rbac_billing_journey.test.ts`)

| Test Case | Coverage | Result |
|---|---|---|
| Plan Catalog & Integrity | Verifies Free ($0), Pro Monthly ($19), Pro Annual ($190), no phantom Team plan | `PASS` |
| Free Tier Quota & Backend Pro Gating (`402`) | Verifies quota caps, anti-spoofing, and fail-closed action gate | `PASS` |
| Whop SDK Checkout, Signature, Idempotency & Data Preservation | Tests `$19` & `$190` flows, HMAC failure rejection, out-of-order events, replay idempotency | `PASS` |
| Whop Config Readiness & 401 Diagnostics | Verifies `WHOP_AUTH_FAILED` diagnostic mapping & readiness matrix | `PASS` |
| Whop Webhook Hardening (New Regression Test) | Verifies rejection of unrecognized `plan_id`, rejection of non-USD `>= 150` annual inflation, rejection of `amount === 0`, and immediate Pro revocation on `payment.dispute.created` / `chargeback.created` | `PASS` |
| Multi-Role Billing RBAC Matrix | Verifies `BILLING_ADMIN` / `OWNER` vs non-billing roles (`403`) | `PASS` |
| Live External Whop Checkout Execution | Live card payment on production Whop servers | `BLOCKED BY EXTERNAL ACCESS` (not executed per safety constraint) |
