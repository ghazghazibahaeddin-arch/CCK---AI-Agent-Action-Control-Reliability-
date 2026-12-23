# CCK Final Security & Regression Matrix

**Date:** 2026-12-21  
**Build & Typecheck:**
- `compile_applet` (`tsc -p packages/cck-ts-sdk/tsconfig.json && vite build`): **PASS**
- `lint_applet` (`tsc -p packages/cck-ts-sdk/tsconfig.json && tsc --noEmit`): **PASS (0 errors)**
- `python3 -m py_compile src/cck/api/app.py`: **PASS**

## Executed Test Matrix

| Suite / Command | Category | Execution Type | Pass / Total | Status & Honest Notes |
| --- | --- | --- | --- | --- |
| `tests/ts_tests/final_sprint_verification.test.ts` | Password policy (15–128 Unicode), PGlite Whop lease state machine (mig 009), two-tenant isolation, guardrail modes, tenant-scoped audit chain, RBAC, invite email metadata, MCP stdio fail-closed + live `/mcp` | Live HTTP + PGlite + Child Process | **3 / 3** | **PASS** |
| `tests/ts_tests/postgres_persistence.test.ts` | PostgreSQL config/TLS, secret guards, migrations 001–009 idempotency & checksum, RLS, immutability triggers, OS process restart persistence, concurrency, encrypted backup, SSL | Live HTTP + PGlite | **13 / 13** | **PASS** (updated expected migration count 8 → 9) |
| `tests/ts_tests/security_red_team_extended.test.ts` | Idempotency replay, prompt injection, metadata SSRF, negative budgets, cross-tenant delete/revoke/reset, `RED-19` `OBSERVE`, disconnect/export | Live HTTP | **9 / 9** | **PASS** |
| `tests/ts_tests/mcp_streamable_http.test.ts` | Streamable HTTP (`2025-03-26`), fail-closed 401, session lifecycle, tool calls, drift block, CLI `cck mcp`, legal pages, SSRF upstream | Live HTTP + Child Process | **6 / 6** | **PASS** |
| `tests/ts_tests/ux_rbac_billing_journey.test.ts` | Quota warnings, onboarding causal E2E, signed Whop webhook upgrade, 7-role RBAC matrix, approval queue, downgrade | Live HTTP + Sandbox Webhook | **3 / 3** | **PASS** |
| `tests/ts_tests/real_proxy_e2e.test.ts` | TCP/HTTP proxy, SSRF fail-closed, 4 verdicts, drift, rate limiting, 7-role RBAC, TS/Python SDK, MCP secret lease, stdio bridge | Live TCP/HTTP Proxy | **5 / 5** | **PASS** (updated 14-char test fixture password to 17 chars) |
| `tests/ts_tests/unicorn_capabilities.test.ts` | Counterfactual simulator, Policy Firewall shadow/enforce, kill switch, alert webhooks + circuit breaker, receipt verifier + CI release gate | Live HTTP | **5 / 5** | **PASS** |
| `tests/ts_tests/whop_billing.test.ts` | Plan catalog, free-tier gating, sandbox SDK checkout, signature verification, chargeback/dispute, unrecognized plan, duplicate 409 | Live Dev Server + Sandbox/Unit | **5 / 6** | **PARTIAL FAIL**: line 70 expects `data.sandbox === true`; live container dev env has `WHOP_SANDBOX=false` |
| `tests/ts_tests/critical_remediation_security.test.ts` | Priorities 1–7 remediation suite | Live HTTP + PGlite | **0 / 1 suite** | **PARTIAL FAIL (pre-existing)**: line 775 expects unredacted HMAC signature header, whereas delivery returns redacted `sha256=d5fbd...62d660` (test password fixtures updated to ≥15 chars; assertion not weakened) |
| `tests/browser/commercial_ux_audit.test.ts` | 10-section homepage, onboarding, honest scenarios, multi-role RBAC UI, route guards | Playwright Chromium (`dist/`) | **1 / 1** | **PASS** (after updating test passwords to ≥15 chars and keeping `policystudio` restricted from `auditor`) |
| `npm run test:browser` (all 7 Playwright tests) | Full browser regression sweep | Playwright Chromium (`dist/`) | **3 / 7 initially** (+1 now passing = **4 / 7**) | Passed: anonymous/sandbox nav, playground/github/causal room, viral firewall flows, commercial UX audit. **3 pre-existing timeout failures**: `complete_ui_audit.test.ts:135`, `navigation.test.ts:421` (waiting for heading `'Connect Your First Autonomous Agent'`), `hardening_replay_audit_ui.test.ts:237` (waiting for `'VERDICT: BLOCK'`) |

## Unavailable / Not Performed Checks

| Area | Status | Reason |
| --- | --- | --- |
| Python `pytest tests/unit tests/integration` | **UNAVAILABLE** | `pytest` module is not installed in `/usr/bin/python3` |
| Live Whop recurring billing & renewal webhook delivery | **NOT PERFORMED** | Safety boundary prohibits real payments/subscriptions |
| Production Cloud Run / hosted Supabase migration rollout | **NOT PERFORMED** | Safety boundary prohibits modifying production infrastructure |
| Git branch / commit SHA verification | **UNAVAILABLE** | Workspace is not a Git repository |

## Summary of 10 Final GO / NO-GO Verdicts

1. **Tenant isolation:** GO (code & local PGlite/HTTP verified)
2. **Action Gate enforcement:** GO (local E2E verified)
3. **Causal continuity integrity:** GO (local E2E verified)
4. **Authentication & passwords:** GO
5. **RBAC:** GO
6. **Audit integrity:** GO (tenant-scoped, boolean-only platform health)
7. **Whop billing correctness:** CONDITIONAL / NO-GO pending staging live-provider renewal verification
8. **MCP integration:** GO
9. **Python backend support:** NO-GO for feature parity (explicitly `secondary_limited`; `pytest` unavailable)
10. **Overall customer-facing production readiness:** CONDITIONAL NO-GO pending live Whop staging test, production migration `009` rollout, Python `pytest` run, and cleanup of the 4 pre-existing test failures noted above
