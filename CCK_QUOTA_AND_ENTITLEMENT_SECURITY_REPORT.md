# CCK Quota and Entitlement Security Report

**Commercial Scope:** Per organization (`tenant_id`) for workspace resources and Pro features; per authenticated user (`user_id`) for organization creation count (`max_organizations`).

---

## 1. Concurrency-Safe Quota Enforcement

**Implementation:** `src/utils/quota_lock.ts` (37 lines)

- `withQuotaLock(scopeKey, fn)`: FIFO chained async mutex queue preventing interleaved check-then-insert races within a Node.js process.
- `withTenantQuotaLock(tenantId, metric, fn)`: serializes tenant-scoped quota mutations under `tenant:${tenantId}:quota:${metric}`.
- `withUserOrgQuotaLock(userId, fn)`: serializes user org-creation bursts under `user:${userId}:quota:max_organizations`.

**Wrapped Routes in `server.ts`:**
- `POST /api/v1/projects`
- `POST /api/v1/organizations`
- `POST /api/v1/agents`
- `POST /api/v1/policies`
- `POST /api/v1/simulator/preflight`
- `POST /api/v1/alert-webhooks`
- `POST /api/v1/secrets`

---

## 2. Parallel Burst Verification Evidence

From `reports/customer_acceptance_results.json` (Scenario A — **PASS**):

| Resource Burst | Concurrent Requests | Created | Rejected (`402`) | Result |
| :--- | :---: | :---: | :---: | :--- |
| Organizations (Free cap reached) | 5 | 0 | 5 | PASS — zero bypass |
| Projects (Free cap reached mid-burst) | 6 | 2 | 4 | PASS — exact cap enforced |
| Agents (Free cap reached mid-burst) | 8 | 4 | 4 | PASS — exact cap enforced |

---

## 3. Entitlement & Quota Design Guarantees

- **No Free-Tier Multiplication via Org Creation:** Free organization creation is capped per user (`withUserOrgQuotaLock`), preventing unbounded Free quota farming.
- **No Pro-Tier Leakage Across Organizations:** Creating a second org while holding a Pro subscription on Org A initializes Org B on Free (`is_pro=false`). Verified in Scenario C.
- **Pro-Gated Capabilities:** `batch_stress_matrix`, `policy_batch_validate`, and `compliance_bundle_export` require both an active Pro entitlement on the target `tenant_id` **and** the required RBAC capability.
- **Built-in Rules Do Not Consume Custom Policy Quota:** Tenants retain baseline fail-closed protection on the Free plan.
- **Active Resource Lifecycle:** Revoking/pausing vault secrets or alert webhooks safely releases active quota slots without losing audit traceability.
- **Quota Warning Transparency:** 80%, near-limit, and 100% quota warnings verified in `ux_rbac_billing_journey.test.ts` and `commercial_ux_audit.test.ts` (3/3 Free team members).

---

## 4. Multi-Instance Scaling Limitation (Important)

`src/utils/quota_lock.ts` uses an in-process `Map<string, Promise<unknown>>`. It completely eliminates concurrent races on a **single Node.js instance** (such as single-instance Cloud Run dev/staging). Before scaling CCK horizontally to multiple concurrent server replicas, quota reservation checks should be backed by PostgreSQL transactional advisory locks (`pg_advisory_xact_lock`) or atomic conditional `INSERT ... WHERE count < limit` statements.
