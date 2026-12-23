# CCK Whop Billing Verification Report

**Date:** 2026-12-21  
**Installed SDK:** `@whop/sdk@2.8.1`

## 1. Checkout Configuration & `mode: 'payment'` Semantics

Inspected compiled SDK definitions under `node_modules/@whop/sdk/dist/cjs/api/resources/checkoutConfigurations/client/requests/CreateCheckoutConfigurationsRequest.d.ts` and `CheckoutModes.d.ts`.

- `CheckoutModes` only supports `'payment'` and `'setup'`.
- `mode: 'payment'` means **charge immediately** (used for **both** recurring renewal subscriptions and one-time plans). `mode: 'setup'` only saves a payment method without charging.
- Recurring monthly billing semantics (`billing_type: 'renewal'`, `billing_period: 30`, `renewal_price: 19`) are controlled by the Whop Plan/Variant referenced by `WHOP_PRO_MONTHLY_PLAN_ID`.
- **Decision:** Kept `mode: 'payment'` intact and documented this SDK contract inline in `src/billing/whop_service.ts`.

## 2. Concurrency-Safe Webhook Lease State Machine

### Root Cause Found & Fixed
Previously:
1. `claimProcessedWebhook` inserted rows immediately with `outcome: 'applied'`, masking crashes/errors and preventing legitimate retries.
2. `migrations/002_rls_and_immutability.sql` attached a blanket `BEFORE UPDATE OR DELETE` trigger (`trg_cck_webhooks_immutable`) on `cck_processed_webhooks`, which threw `42501 CCK_IMMUTABLE_RECORD` on any `UPDATE` — meaning finalizing or reclaiming leases would have failed in production PostgreSQL.

### Changes Made
- **`migrations/009_webhook_processing_lease.sql`:** Replaces the blanket trigger on `cck_processed_webhooks` with `cck_enforce_webhook_lease_immutability()`:
  - `DELETE` is permanently prohibited (`42501`).
  - Identity columns (`dedup_key`, `webhook_id`, `event_id`, `event_type`, `occurred_at_ms`) are permanently immutable.
  - Terminal outcomes (`applied`, `unmatched_tenant`, `ignored_stale_order`, `ignored_unrecognized_plan`, `rejected_invalid_event`, `ignored_duplicate`) are permanently immutable.
  - Only `processing -> *` (finalize / stale lease reclaim) and `failed_retryable -> processing` (safe retry reclaim) transitions are permitted.
- **`src/storage/postgres_store.ts:2650`–`2735`:**
  - `claimProcessedWebhook` defaults to `outcome = 'processing'` and atomically reclaims only `failed_retryable` or stale `processing` locks older than `staleLockSeconds` (default `300s`).
  - Added `finalizeProcessedWebhook({ dedup_key, outcome, tenant_id, processed_at })`.
- **`src/billing/whop_service.ts`:**
  - Structural payload validation returns `400` with `rejected_invalid_event` when event type or `data` object is missing.
  - Business logic wrapped in `try/catch`, finalizing true terminal outcome or `failed_retryable` (`500`).
  - Explicit handling for `payment.requires.action`, `payment.action.required`, and `invoice.payment.action.required` (sets `pending_checkout` if Free; **never** elevates to Pro).
- **`server.ts:21058`:** Wired `finalizeDedupKey` into `POST /api/v1/billing/whop/webhook`.

## 3. Billing Scope & Multi-Organization Entitlements

- Explicit commercial policy: **per-organization billing** (`secondary_free_org_policy: 'independent_org_billing_no_inherited_pro'`).
- Pro status applies strictly to the upgraded organization (`is_pro: true`). Secondary organizations created by the same owner remain Free (`is_pro: false`, `account_has_pro: true`, `limits.max_organizations: -1`) with zero inherited Pro privileges or quota bleed.

## 4. Verification Results

| Test / Check | Mode | Result | Notes |
| --- | --- | --- | --- |
| PGlite migration 009 + lease claim/dup/retry/stale-reclaim/finalize | Real embedded PostgreSQL | **PASS** | `tests/ts_tests/final_sprint_verification.test.ts` (test 2) |
| Live server invalid webhook (`400`), `payment.requires.action` stays Free, `membership.activated` upgrades to Pro, duplicate replay `ignored_duplicate` | Sandbox / signed webhook | **PASS** | `tests/ts_tests/final_sprint_verification.test.ts` (test 3) |
| `postgres_persistence.test.ts` (migrations 001–009, immutability triggers, restart persistence) | Real embedded PostgreSQL | **PASS (13/13)** | Schema version updated from 8 to 9 |
| `whop_billing.test.ts` (sandbox SDK checkout, signature verification, activation, failure, cancel, out-of-order, chargeback, unrecognized plan, duplicate 409) | Unit / Sandbox / Local HTTP | **5/6 PASS, 1 FAIL** | Line 70 expects `data.sandbox === true`; live container dev env has `WHOP_SANDBOX=false` (pre-existing env mismatch; not weakened) |
| Real Whop live payment / renewal charge / SCA challenge | Live Provider | **NOT PERFORMED** | Prohibited by sprint safety boundaries |

## Verdict
**CONDITIONAL / NO-GO for live recurring billing launch** until a staging test confirms real Whop sandbox checkout renewal intervals, webhook delivery to `POST /api/v1/billing/whop/webhook`, and migration `009_webhook_processing_lease.sql` rollout on staging PostgreSQL.
