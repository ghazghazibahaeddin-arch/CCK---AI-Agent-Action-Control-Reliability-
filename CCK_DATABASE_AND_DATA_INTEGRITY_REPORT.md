# CCK — Database & Data Integrity Report

**Audit Date:** 2026-12-17  
**Target Storage Engines:** PostgreSQL (`migrations/001`–`008`, `src/storage/postgres_store.ts`, `src/storage/postgres_driver.ts`), PGlite embedded Postgres verifier, JSON atomic file store (`CCK_DATA_FILE` / `data/cck_storage.json`), AES-256-GCM encrypted backup/restore (`src/storage/backup_and_migration.ts`).  
**Overall Database & Integrity Status:** `PASS` (PostgreSQL/PGlite RLS, migrations, immutability triggers, hydration, and atomic JSON persistence); `BLOCKED BY EXTERNAL ACCESS` (Hosted external Supabase live connection from offline sandbox)

---

## 1. Schema Migrations & Structural Integrity (`migrations/001`–`008`)

| Migration | Scope | Idempotency & Checksum Protection | Status |
|---|---|---|---|
| `001_initial_schema.sql` | Core users, sessions, workspaces, projects, agents, API keys, facts, evidence, dependencies, policies, approvals, audit ledger, receipts, contracts, mandates, billing tables | SHA-256 tracked migration ledger | `PASS` |
| `002_rls_and_immutability.sql` | Enables `ROW LEVEL SECURITY` across all 21 core tables (`cck_users` .. `cck_collection_records`), creates `cck_app_runtime` role & tenant RLS policies, attaches `UPDATE`/`DELETE` immutability triggers on append-only audit/receipt/evidence/billing tables | Trigger & policy enforcement tested under `cck_app_runtime` | `PASS` |
| `003_api_key_lifecycle.sql` | Key rotation, revocation timestamps, scoping metadata | Tested in migration chain | `PASS` |
| `004_supabase_auth_provider.sql` | Supabase Auth subject & provider consolidation | Tested in migration chain | `PASS` |
| `005_supabase_role_grants_and_rbac.sql` | Supabase Postgres role grants and 7-role RBAC enforcement | Tested in migration chain | `PASS` |
| `006_causal_integrity_engine.sql` | Versioned `cck_facts`, pinned `cck_dependencies`, action-bound `cck_pending_approvals` state constraint (`CONSUMED`, `INVALIDATED`, `EXPIRED`), `cck_receipts` `certificate_ref` & `historical_snapshot` | Verified (`13/13`) | `PASS` |
| `007_viral_firewall_extensions.sql` | JSONB metadata on `cck_contracts` & `cck_contract_executions` (footprints, conformance) | Verified (`13/13`) | `PASS` |
| `008_viral_experiences.sql` | Partial indexes on `cck_collection_records` for `playgroundShares`, `playgroundTestPacks`, `githubConnections`, `githubImpactReports`, `githubImpactShares`, `causalRooms`, `causalRoomEvents`, `activationEvents` | Verified (`13/13`) | `PASS` |

---

## 2. Database & Persistence Bugs Discovered and Remediated

### Finding 1: Cross-Tenant Leakage Risk in `cck_collection_records` (`GLOBAL_SHARED_COLLECTIONS` & `prepareSnapshotData`)
- **File:** `src/storage/postgres_store.ts`
- **Root Cause:**
  1. `GLOBAL_SHARED_COLLECTIONS` previously marked workspace/share collections (`causalRooms`, `causalRoomEvents`, `partnerInvitations`, `verifiableProofLinks`, `sharedDoctorReports`, `playgroundShares`, `githubImpactShares`) as globally shared under RLS (`is_global = true`).
  2. `prepareSnapshotData` did not fall back to `inviter_tenant_id` when extracting tenant ownership and risked setting `is_global = true` on tenant-scoped records.
- **Fix Implemented:**
  - Narrowed `GLOBAL_SHARED_COLLECTIONS` strictly to `['skills', 'trustProfiles', 'sourceHealthProfiles']`.
  - Updated `prepareSnapshotData` to extract `itemTenant` from `item.tenant_id || item.inviter_tenant_id` and mark `is_global = true` **only** for unowned catalog entries (`skills` under `tenant_default`, or `trustProfiles`/`sourceHealthProfiles` with explicit `visibility === 'PUBLIC'`).
- **Verification:** `PASS` (`postgres_persistence.test.ts` `Test 9` verifies under real `cck_app_runtime` RLS that Tenant B queries return `0` rows for Tenant A's `causalRooms`, `partnerInvitations`, and `verifiableProofLinks`).

### Finding 2: Null `shareable_token` Hydrated as `'***REDACTED***'` Sentinel
- **File:** `src/storage/postgres_store.ts` (`hydrateState`)
- **Root Cause:** Unshared Postgres receipts with SQL `NULL` in `shareable_token` hydrated into memory as `'***REDACTED***'`, which risked matching naive checks or leaking a sentinel string as a token value.
- **Fix Implemented:** Hydrates `null` `shareable_token` as `''` (empty string) and enforces explicit rejection of `'***REDACTED***'` inside `server.ts` `authorizeReceiptAccess`.
- **Verification:** `PASS` (`postgres_persistence.test.ts` `Test 9` + `security_comprehensive_audit.test.ts` `SEC-08`).

### Finding 3: Cross-Tenant `tenant_default` Read Fallback in Integrity Engines
- **Files:** `server.ts`, `src/integrity/causal_engine.ts`, `src/intelligence/mcp_gateway.ts`, `src/intelligence/smart_revalidation.ts`
- **Root Cause:** Dependency, fact, and MCP queries matched `!item.tenant_id || item.tenant_id === 'tenant_default'` unconditionally, causing non-default tenant evaluations to inherit `tenant_default` state.
- **Fix Implemented:** Non-default tenants match strictly on `item.tenant_id === tenantId`; only `tenant_default` itself accepts `!item.tenant_id || item.tenant_id === 'tenant_default'`. Baseline system `freshnessPolicies` (`'*'`) remain explicitly separated.
- **Verification:** `PASS` (`SEC-08` subtest 5).

---

## 3. Data Integrity & Concurrency Verification (`npm run test:persistence` — `13/13 PASS`)

1. Migration execution order, idempotent re-run, and SHA-256 migration tampering rejection: **`PASS`**
2. `cck_app_runtime` RLS tenant isolation across core tables and `cck_collection_records`: **`PASS`**
3. Append-only immutability triggers blocking `UPDATE`/`DELETE` on `cck_audit_ledger`, `cck_receipts`, and `cck_billing_history`: **`PASS`**
4. Process restart hydration fidelity & unshared receipt `shareable_token === ''` verification (`Test 9`): **`PASS`**
5. AES-256-GCM backup/restore round-trip and TLS root CA (`supabase_root_ca_2021.pem`) validation: **`PASS`**
6. External live Supabase DB cluster connectivity from sandbox: **`BLOCKED BY EXTERNAL ACCESS`** (PostgreSQL semantics verified end-to-end against real PGlite Postgres engine).
