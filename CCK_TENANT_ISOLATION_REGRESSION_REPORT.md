# CCK Tenant Isolation Regression Report

**Date:** 2026-12-21

## Summary of Hardening

Audited all occurrences of `tenant_default`, `tenant_id &&`, optional filters, fallback tenant resolution, and ID-before-ownership routes in `server.ts`.

### Centralized Helpers (`server.ts:4068`)
- `isStrictlyOwnedByTenant(record, authTenantId)`: returns `true` only when both IDs are non-empty trimmed strings and match exactly. Never falls back to `tenant_default`.
- `isOwnedOrGlobalCatalog(record, authTenantId)`: allows caller's own records or explicit read-only global catalog entries (`tenant_id` omitted or `'*'`). Never grants access to `tenant_default` or another tenant.

### High-Impact Defects Fixed
1. **41 fail-open `if (record.tenant_id && record.tenant_id !== auth.tenantId)` guards replaced** across conflicts, dependencies, agents, approvals, receipts, contracts, mandates, skills, incidents, delegations, budgets, MCP servers, and gateway execution (`server.ts:7369`–`21599`). Read-only skill lookups (`server.ts:16639`, `16707`) use `isOwnedOrGlobalCatalog`.
2. **Hardcoded foreign execution bypass removed** (`server.ts:9757`, previously matched `exec-settled-tx-998` across tenants).
3. **`POST /api/v1/ci/gate-check` (`server.ts:18819`)**: fixed `||` bug (`i.agent_id === agent.agent_id || i.tenant_id === effectiveTenant`) to strict `&&` and strict agent ownership check.
4. **`GET /api/v1/freshness/policies` (`server.ts:18869`)**: removed `|| p.tenant_id === 'tenant_default'`.
5. **`GET /api/v1/agents/:id/badge.svg` (`server.ts:18784`)**: required `Boolean(agent.tenant_id)` for receipts, kill switches, and incidents; switched chain check to `verifyTenantAuditLedgerChain(agent.tenant_id)`.
6. **`GET /api/v1/incidents/:id`**: added strict tenant filtering to `correctionPacks` and `replayPacks` lookups.
7. **`GET /api/v1/audits/verify-chain` (`server.ts:13075`) & `GET /api/v1/dashboard/summary` (`server.ts:25068`)**: switched to `verifyTenantAuditLedgerChain(auth.tenantId)`, removing `global_chain_records`, `genesis_hash`, `chain_anchor`, and foreign forged-seal IDs.
8. **Silent `tenant_default` fallback removed** on HMAC and provider webhook ingestion (returns `400 MISSING_TENANT_CONTEXT` when tenant cannot be resolved to a registered organization).
9. **Legacy `tenant_default` special cases removed** from fact/idempotency/conflict/MCP lookups in `evaluateActionGateCore` (`server.ts:8724`) and lines `7619`, `12451`, `12640`, `13017`.

Note: Initial seed/demo fixtures (`server.ts:1654`–`1871`) retain `'tenant_default'` solely for default fixture records; authenticated API routes never fall back to `'tenant_default'`.

## Two-Tenant Regression Verification

Executed in `tests/ts_tests/final_sprint_verification.test.ts` (3/3 passed), `tests/ts_tests/security_red_team_extended.test.ts` (9/9 passed), and `tests/ts_tests/postgres_persistence.test.ts` (13/13 passed):
- Tenant A cannot read Tenant B receipts (`403`).
- Tenant A cannot resolve Tenant B approvals (`403`).
- Tenant A cannot switch tenants via `?tenant_id=` or `x-tenant-id` header on `/api/v1/agents` or `/api/v1/audits/export` (`403`).
- Tenant A cannot run CI gate-check against Tenant B agent (`403`).
- Tenant B API key cannot access Tenant A via `?tenant_id=` (`403`).
- Missing/invalid credentials fail closed (`401`).
- `GET /api/v1/freshness/policies` returns only Tenant A or global `'*'` entries.
- `GET /api/v1/audits/verify-chain` omits `global_chain_records`, `genesis_hash`, and `chain_anchor`, returning only boolean `platform_chain_health.verified`.
- PostgreSQL Row-Level Security isolates tenants under `cck_app_runtime` (including `causalRooms` and `partnerInvitations`).
- Tenant Bravo cannot delete Tenant Alpha agent, revoke delegation, or reset budget (`RED-16`, `RED-17`, `RED-18`).

## Remaining Limitations
- Full live PostgreSQL production audit against multi-region hosted Supabase was not run (verified against local embedded PGlite PostgreSQL).
- `server.ts:18123` uploaded portable receipt JSON check still allows external portable JSON without a `tenant_id` field (rejects mismatched `tenant_id` if present).
