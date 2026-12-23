# CCK — User Safety & UX Report

**Audit Date:** 2026-12-17  
**Overall User Safety & UX Status:** `PASS`

---

## 1. Executive Summary

We audited CCK's end-to-end customer journeys across the unauthenticated landing page, zero-registration viral entry flows (Action Playground, CCK Doctor share links, Verifiable Proof Links, GitHub Change Impact, Causal Room), authenticated workspace across all 7 RBAC roles, destructive actions, error handling, iframe/mobile responsiveness, and keyboard accessibility ergonomics.

---

## 2. User Safety Remediations Implemented

### 2.1 Zero `window.confirm` + Two-Click Inline Confirmation Barriers on Destructive Actions

Because `window.alert` / `window.confirm` are blocked or brittle in sandboxed iframes and poor UX for operators under incident stress, every high-impact destructive/revocation control was verified or hardened with an explicit two-click inline confirmation guard **without altering primary test button text or breaking existing Playwright workflows**:

| Component | Protected Destructive Action | Confirmation Guard Added | Status |
|---|---|---|---|
| `src/components/unicorn/KillSwitchBreakerView.tsx` | Toggle System Kill Switch (`confirmKillSwitch`) & Delete Webhook (`confirmDeleteWebhookId`) | Inline "Confirm Kill Switch" / "Cancel" and per-webhook confirm button | `PASS` |
| `src/components/unicorn/PolicyStudioCiView.tsx` | Delete Policy Rule (`confirmDeleteRuleId`) | Inline confirm + Cancel before dispatching `DELETE /api/v1/policies/:id` | `PASS` |
| `src/components/intelligence/SecureRuntimeProtectionView.tsx` | Revoke Scoped Secret (`confirmRevokeSecretRef`) | Inline confirm + Cancel before revoking live agent secret lease | `PASS` |
| `src/components/OrganizationsAndSettingsViews.tsx` | Revoke Partner Federation (`confirmRevokePartnerId`) | Inline confirm + Cancel before invalidating cross-company partner key | `PASS` |
| `src/components/intelligence/ToolMcpRuntimeView.tsx` | Revoke Tool Access Grant (`confirmRevokeGrantId`) | Inline confirm + Cancel before revoking MCP tool capability grant | `PASS` |
| `src/components/intelligence/DeveloperEcosystemView.tsx` | Revoke Trust Profile (`confirmRevokeProfileId`) | Inline confirm + Cancel before revoking signed publisher/skill profile | `PASS` |
| `src/App.tsx` | Disconnect Agent (`confirmDisconnectAgentId`) & Revoke Evidence (`confirmRevokeEvidenceId`) | Inline confirm + Cancel before disconnecting agent or revoking active evidence | `PASS` |

### 2.2 Honest Capability & Security Communication

- **CCK Doctor Scan Transparency:** Distinguishes `DETECTED`, `INFERRED`, and `DYNAMICALLY_VERIFIED` results and sanitizes credentials/tokens before generating public `?doctor=` share URLs.
- **Public Homepage Accuracy:** Python SDK snippet (`Client(...)` method signatures), npm/Python/Docker install instructions, and engine benchmarks reflect real runnable artifacts (no fabricated latency numbers or phantom packages).
- **Historical Replay vs. Current-State Drift:** Explicitly separated in UI panels (`hardening_replay_audit_ui.test.ts`), eliminating operator confusion between historical decision playback and current-state causal validity.
- **Sandbox Session Clarity:** Unauthenticated sandbox trials clearly communicate trial lifecycle, data preservation rules, and conversion to an authenticated workspace without silent data loss.

---

## 3. Multi-Role UX & Navigation Matrix

| User Persona / Role | Accessible Capabilities | Restricted Capabilities Enforced | UI & Backend Parity |
|---|---|---|---|
| Public / Unauthenticated Visitor | Public Homepage, Action Playground, Shared `?doctor=`, `?proof=&token=`, Causal Room partner view (`?room=`), `?invite=` preview | No mutation of tenant facts/policies/approvals/billing | `PASS` |
| `VIEWER` | Read-only operational views, status telemetry, audit log read | Cannot write facts, approve actions, alter policies, or trigger billing | `PASS` |
| `OPERATOR` | Register agents/facts, run Action Gate/Gateway, inspect leases | Cannot resolve human approvals or manage billing/members | `PASS` |
| `APPROVER` | Review and `APPROVE`/`REJECT` pending high-risk actions (SoD-checked) | Cannot bypass SoD to self-approve or modify billing settings | `PASS` |
| `SECURITY_AUDITOR` | Inspect audit chain, verify Merkle checkpoints, review proofs & incidents | Cannot approve operational dispatches or modify billing | `PASS` |
| `BILLING_ADMIN` | Manage Whop plans, checkout, cancel/portal, view usage quotas | Cannot approve runtime executions or mutate policy rules | `PASS` |
| `ADMIN` / `OWNER` | Full workspace config, RBAC members, API keys, connectors, kill switch | Subject to SoD rules where distinct approver is configured | `PASS` |

---

## 4. Playwright Chromium Real-Browser Verification (`npm run test:browser`)

All **7 / 7** Chromium Playwright suites passed on `2026-12-17` (`0` failures):

1. `commercial_ux_audit.test.ts` — 10-section homepage, Guided Onboarding, honest scenario state, multi-role RBAC & responsive checks: **`PASS`**
2. `complete_ui_audit.test.ts` — Interactive CRUD workflows, URL routing, reload persistence, Back/Forward browser history, cross-section sync: **`PASS`**
3. `hardening_replay_audit_ui.test.ts` — Full-history Audit Chain tamper UI + separated Historical Replay & Current-State Drift views: **`PASS`**
4. `navigation.test.ts` — Anonymous session, restored sandbox, and every sidebar section verified at `1440x900` desktop and `360x800` mobile (`0px` horizontal overflow): **`PASS`**
5. `production_real_user.test.ts` — Production `dist/` bundle, iframe/CSP/cache headers, real multipart file upload flows: **`PASS`**
6. `viral_experiences.test.ts` — Zero-registration Action Playground, GitHub Change Impact UI, Causal Room UI & responsive `360px` layout: **`PASS`**
7. `viral_flows.test.ts` — Doctor share link, Public Proof Link passcode unlock, Contracts Catalog + Conformance UI, Cross-Company Exchange UI, and sidebar controls: **`PASS`**
