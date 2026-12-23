# CCK PostgreSQL Staging Verification Report

**Database Engine Tested Locally:** Embedded PGlite (`@electric-sql/pglite@^0.6.1`) running real PostgreSQL SQL + triggers + RLS.  
**Production Client Driver:** `pg@^8.23.1`.  
**External Staging PostgreSQL Status:** **NOT YET EXECUTED (NO-GO FOR PROD)** — no external staging PostgreSQL/Supabase instance credentials are configured in this workspace.

---

## 1. Migration Inventory (`migrations/`)

All 9 sequential migrations are present in the repository:

1. `001_initial_schema.sql`
2. `002_rls_and_immutability.sql`
3. `003_api_key_lifecycle.sql`
4. `004_supabase_auth_provider.sql`
5. `005_supabase_role_grants_and_rbac.sql`
6. `006_causal_integrity_engine.sql`
7. `007_viral_firewall_extensions.sql`
8. `008_viral_experiences.sql`
9. `009_webhook_processing_lease.sql` — 54 lines; replaces update trigger on `cck_processed_webhooks` with `cck_enforce_webhook_lease_immutability()` preserving permanent immutability for `DELETE`, identity columns, and terminal outcomes while allowing atomic `processing -> terminal` and `failed_retryable -> processing` transitions.

---

## 2. Verified Local PostgreSQL (PGlite) Tests

- **`tests/ts_tests/postgres_persistence.test.ts` — 13/13 PASS (74.1s):**
  - Migrations apply cleanly.
  - SSL configuration is not clobbered by `?sslmode=require`.
  - `connectWithRetry` recovers transient handshake timeouts while redacting credentials.
  - Unshared receipts hydrate empty `shareable_token`.
  - Tenant-owned `causalRooms` and `partnerInvitations` remain strictly isolated under RLS.
- **`tests/ts_tests/critical_remediation_security.test.ts` — PASS:**
  - Durable GitHub webhook deduplication survives full server restart.
  - Migration `009` lease transitions and terminal immutability verified.
- **`GET /api/v1/system/health` (`server.ts:4402`):**
  - Reports PostgreSQL connectivity, latest migration version (`v9`), stale webhook processing locks (`> 5 min`), and audit chain verification status distinctly.

---

## 3. External Staging Requirements Before Production

1. Provision an isolated staging PostgreSQL / Supabase database (never production).
2. Run migrations `001` through `009` sequentially and verify `schema_migrations` / trigger presence.
3. Run `postgres_persistence.test.ts` and `critical_remediation_security.test.ts` against the staging connection string over TLS.
4. Confirm automated backup & point-in-time recovery (PITR) restore drill succeeds.
5. Verify multi-instance quota enforcement uses DB-level locking (`pg_advisory_xact_lock`) if running >1 replica.
