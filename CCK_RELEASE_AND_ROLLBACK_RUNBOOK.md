# CCK Release and Rollback Runbook

**Notice:** No production deployment or production migration was performed during this readiness campaign. Use this runbook only after closing all items in `CCK_GO_LIVE_BLOCKERS.md`.

---

## 1. Pre-Release Checklist

1. Restore git version control, commit verified release candidate, and tag release artifact (`vX.Y.Z`).
2. Confirm clean local verification:
   - `npm run build` (`compile_applet` passes).
   - `tsc -p packages/cck-ts-sdk/tsconfig.json && tsc --noEmit` (`lint_applet` passes).
   - `tests/ts_tests/customer_acceptance_e2e.test.ts` (5/5 PASS).
   - `tests/ts_tests/critical_remediation_security.test.ts` (PASS).
   - `tests/browser/*` (5/5 Playwright files PASS).
3. Back up staging/production PostgreSQL before applying any schema change.
4. Confirm environment variable parity (never hardcode or commit secrets):
   - `DATABASE_URL` (TLS enabled, least-privilege role).
   - `WHOP_SANDBOX`, `WHOP_API_KEY`, `WHOP_PRO_MONTHLY_PLAN_ID`, `WHOP_WEBHOOK_SECRET` (must all match the same Whop environment).
   - `CCK_SIGNING_SECRET` / session secrets rotated and strong.
   - `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET` (if enabling live GitHub PR impact).
   - Automated email provider keys (if replacing `ManualCopyLinkEmailProvider`).

---

## 2. Controlled Rollout Sequence

1. **Staging DB Migration:** Apply `migrations/001` through `009` to staging PostgreSQL; verify trigger `trg_cck_webhooks_immutable` exists on `cck_processed_webhooks`.
2. **Staging Deploy & Health Check:** Start `node server.ts` (`NODE_ENV=production`). Poll `GET /api/v1/system/health` with an authorized token and verify app, DB, migrations (`v9`), audit chain, billing config, webhook processing locks, and connectors.
3. **Staging Smoke & Whop Sandbox Test:** Run one end-to-end Whop Sandbox checkout → webhook settlement → `POST /api/v1/billing/reconcile` → cancellation → expiry test. Verify secondary org remains Free.
4. **Production Migration (Expand-Only):** Migration `009` replaces only the `cck_processed_webhooks` update trigger; it preserves all existing rows and does not drop columns or tables.
5. **Production Single-Instance Deploy:** Deploy single replica first (note: `src/utils/quota_lock.ts` is an in-process mutex; add DB advisory locks before multi-replica scaling).
6. **Post-Deploy Verification:**
   - Check `/api/v1/capabilities/public-directory` and `/api/v1/capabilities/directory`.
   - Execute one read-only `/api/v1/actions/evaluate` canary check.
   - Verify no stale `processing` webhooks > 5 minutes and audit hash chain `verified: true`.

---

## 3. Rollback Procedure

- **Application Rollback:** Redeploy the previous container image tag immediately. Do **not** roll back schema migrations destructively.
- **Migration `009` Rollback (if ever required):** Restore the prior trigger definition from `migrations/002_rls_and_immutability.sql` only after draining in-flight `processing` webhook rows; never `DELETE` rows from `cck_processed_webhooks`.
- **Billing Incident Containment:** Disable new checkout initiation or set `WHOP_API_KEY` empty so `POST /api/v1/billing/reconcile` fails closed with `503 provider_unavailable` while preserving existing paid access and webhook history.
- **Agent Execution Containment:** Engage organization Emergency Kill Switch to freeze all mutating `/actions/execute` calls immediately with zero bypass.
