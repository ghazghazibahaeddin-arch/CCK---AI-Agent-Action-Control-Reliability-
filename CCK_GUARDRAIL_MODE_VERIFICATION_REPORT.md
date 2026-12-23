# CCK Guardrail Mode Verification Report

**Date:** 2026-12-21

## Deterministic Precedence Model

Implemented in `resolveEffectiveGuardrailMode` (`server.ts:4123`) and enforced inside `evaluateActionGateCore` (`server.ts:8724`):

1. **Organization security policy** (`tenantSettings.default_guardrail_mode` + `enforce_guardrail_floor` lock).
2. **Agent guardrail configuration** (`agent.guardrail_mode`).
3. **Request-level execution mode** (`mode` / `integration_mode` / `shadow_mode`).

### Security Rules Enforced
- **Invalid explicit request mode:** returns HTTP `400 INVALID_GUARDRAIL_MODE` (fail-closed, `enforced: true`, `authorization_granted: false`).
- **Invalid stored `orgMode` or `agentMode`:** fails closed to `ENFORCE_AND_BLOCK`.
- **`enforce_guardrail_floor: true`:** request cannot downgrade below `max(orgMode, agentMode)`.
- **`REQUIRE_APPROVAL` floor:** whenever org or agent mandates `REQUIRE_APPROVAL`, request cannot downgrade to `OBSERVE_ONLY`.
- **Execution endpoints (`/api/v1/actions/execute`, `/api/v1/gateway/execute`):** pass `_force_enforce: true`, which **unconditionally blocks `OBSERVE_ONLY`** while **preserving `REQUIRE_APPROVAL`** if org or agent requires human approval. *(Note: During sprint testing, an initial bug where `_force_enforce` overwrote `REQUIRE_APPROVAL` to `ENFORCE_AND_BLOCK` was caught and fixed immediately.)*
- **`OBSERVE_ONLY` honesty:** sets `enforced: false`, `authorization_granted: false`, `mode: 'OBSERVE'`, and records audit decision `'OBSERVE'` (widened `AuditRecord.verdict.decision` and `recordAuditEntry` in `server.ts:991,3011`) so telemetry is never misrepresented as an enforced authorization.
- **Settings validation:** `PUT /api/v1/settings` (`server.ts:12889`) persists boolean `enforce_guardrail_floor` and rejects invalid `default_guardrail_mode` with `400 INVALID_GUARDRAIL_MODE`.
- **UI control:** Added `enforce_guardrail_floor` checkbox toggle in `src/components/OrganizationsAndSettingsViews.tsx`.

## Verification Results

All executed against live Node server in `tests/ts_tests/final_sprint_verification.test.ts` and `tests/ts_tests/security_red_team_extended.test.ts`:
- `PUT /api/v1/settings` with `default_guardrail_mode: 'YOLO'` → `400 INVALID_GUARDRAIL_MODE`. (**PASS**)
- `POST /api/v1/actions/evaluate` with `mode: 'BOGUS_MODE'` → `400 INVALID_GUARDRAIL_MODE`. (**PASS**)
- Agent `REQUIRE_APPROVAL` + request `mode: 'OBSERVE'` → `REQUIRE_APPROVAL`, `authorization_granted: false`, `enforced: true`, `guardrail_downgrade_prevented: true`. (**PASS**)
- Org `enforce_guardrail_floor: true` + `ENFORCE_AND_BLOCK` + request `mode: 'OBSERVE'` on `rm -rf /` → `BLOCK`, `guardrail_downgrade_prevented: true`. (**PASS**)
- Floor unlocked + explicit `mode: 'OBSERVE'` on safe action → `enforced: false`, `authorization_granted: false`, `guardrail_mode_effective: 'OBSERVE_ONLY'`. (**PASS**)
- `POST /api/v1/actions/execute` on `REQUIRE_APPROVAL` agent with `mode: 'OBSERVE'` and mock loopback downstream receiver → `REQUIRE_APPROVAL`, `downstream_called: false`, **0 HTTP requests received by downstream**. (**PASS**)
- `RED-19` (`security_red_team_extended.test.ts`) explicit `OBSERVE` telemetry mode compatibility preserved. (**PASS**)

## Verdict
**GO** for Action Gate guardrail mode enforcement on Node.js/TypeScript control plane (`server.ts`).
