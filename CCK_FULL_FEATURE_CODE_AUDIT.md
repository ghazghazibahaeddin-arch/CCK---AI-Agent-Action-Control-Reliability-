# CCK — Full Feature & Code Audit

**Audit Date:** 2026-12-17  
**Scope:** Complete end-to-end inspection of every CCK platform subsystem, backend module, frontend surface, CLI command, SDK, MCP transport, persistence layer, and billing engine.  
**Preservation Guarantee:** All originally designed CCK capabilities remain intact and active; zero features were removed, disabled, or mocked away.

---

## 1. Subsystem-by-Subsystem Code Audit

| Feature / Subsystem | Primary Code Locations | Real Backend Execution | End-to-End Integration | Audit Status | Notes |
|---|---|---|---|---|---|
| **Entity Registry** | `server.ts`, `migrations/001_initial_schema.sql`, `src/integrity/` | Yes | Linked to Facts, Graph, Contracts, Receipts | `PASS` | Tenant-scoped CRUD and snapshot export verified |
| **Fact Registry** | `server.ts`, `src/integrity/causal_engine.ts` | Yes | Versioned facts, provenance, sequence numbers, staleness & invalidation | `PASS` | Monotonic source sequencing + cross-source exchange decoupled |
| **Evidence Registry** | `server.ts`, `src/integrity/causal_engine.ts`, `src/App.tsx` | Yes | SHA-256 evidence hashes bound to facts, leases & receipts | `PASS` | Revocation now protected by two-click inline UI confirm |
| **Dependency Graph** | `server.ts`, `src/intelligence/dependency_cascade.ts`, `src/integrity/causal_engine.ts` | Yes | Binds actions/contracts to required facts & evidence; epoch bumped on change | `PASS` | Remediated cross-tenant `tenant_default` read fallback |
| **Freshness Engine** | `src/intelligence/freshness_engine.ts`, `server.ts` | Yes | Enforces `max_age_seconds`, evaluates `FRESH` vs `STALE` / `EXPIRED` | `PASS` | Validated by live Gate & Replay tests |
| **Causal Impact Engine** | `src/integrity/causal_engine.ts`, `src/intelligence/change_radar.ts` | Yes | Propagates fact invalidations across downstream dependencies & active leases | `PASS` | Tested live (`coherence_regression.test.ts`, `causal_integrity_e2e.test.ts`) |
| **Policy Engine** | `src/governance/governance_engine.ts`, `server.ts`, `src/components/unicorn/PolicyStudioCiView.tsx` | Yes | Evaluates policy rules, policy digest pinned to approvals & receipts | `PASS` | Delete rule UI protected by two-click confirm |
| **Effect Contracts & Catalog** | `src/assurance/contract_catalog.ts`, `src/assurance/assurance_engine.ts`, `server.ts` | Yes | Install, conformance test runner, versioning, spending ceilings, max executions | `PASS` | Remediated colon-containing `entity_id` handling in `PATCH /api/v1/contracts/:id` |
| **Mandates & Multi-Hop Delegations** | `src/governance/governance_engine.ts`, `server.ts` | Yes | Cryptographic scope narrowing, depth checks, revocation propagation | `PASS` | Verified in `governance_assurance.test.ts` & `causal_integrity_e2e.test.ts` |
| **Action Gate (4 Verdicts)** | `server.ts` (`evaluateActionGateCore`) | Yes | Returns `ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `REQUIRE_EVIDENCE` fail-closed | `PASS` | Verified with tenant isolation (`SEC-08`) and concurrent gate calls |
| **Causal Leases & Commit-Time Verification** | `src/integrity/causal_engine.ts`, `server.ts` | Yes | Issues time-bound lease; validates before commit & aborts on causal drift | `PASS` | 10-way concurrent race verified (`1` win, `9` fail closed) |
| **Gateway & Effect Footprints** | `src/intelligence/mcp_gateway.ts`, `server.ts` | Yes | Pre-dispatch & post-dispatch footprint checks, SSRF guard, upstream HTTP proxy | `PASS` | Remediated `tenant_default` fallback inside gateway snapshots |
| **Human Approval Workflow** | `server.ts`, `migrations/006_causal_integrity_engine.sql` | Yes | Digest-bound (`action_digest`), SoD distinct approver, expiry & drift invalidation | `PASS` | Multi-role approval & rejection verified (`ux_rbac_billing_journey.test.ts`) |
| **Idempotency, Rate Limits, Budget Guard & Kill Switch** | `server.ts`, `src/components/unicorn/KillSwitchBreakerView.tsx` | Yes | Per-key idempotency (`409` conflict on payload mismatch), project & public IP limits, global/tenant kill switch | `PASS` | Added strict 60 req/min IP limit on unauthenticated public heavy routes; two-click confirm on Kill Switch & Webhook delete |
| **Event Journal & Audit Chain** | `server.ts`, `src/integrity/crypto_keyring.ts`, `migrations/002_rls_and_immutability.sql` | Yes | Append-only chain + signed Merkle checkpoints protecting against full-history rewrite | `PASS` | Verified via API, portable export, CLI `verify-audit`, and Playwright UI (`#12`) |
| **Decision Receipts, Proof Verifier & Trust Registry** | `server.ts`, `src/intelligence/trust_registry.ts`, `src/integrity/causal_exchange.ts` | Yes | Ed25519 signing, JWKS, selective disclosure Proof Links (`max_views`, passcode, revocation) | `PASS` | Hardened `authorizeReceiptAccess` against `'***REDACTED***'` token bypass |
| **Replay, Recovery, Compensation & Incidents** | `src/intelligence/behavior_replay.ts`, `server.ts` | Yes | Separated Historical Replay vs Current-State Causal Drift Analysis; incident & compensation triggers | `PASS` | Verified in `coherence_regression.test.ts` (`#13`) & Playwright UI |
| **MCP HTTP/Stdio, Governance & Tool Drift** | `src/mcp/stdio_server.ts`, `src/intelligence/tool_intelligence.ts`, `server.ts` | Yes | Streamable MCP HTTP & stdio bridge, schema pinning, PR tool drift checks (`cck pr-guard`) | `PASS` | Verified in `mcp_streamable_http.test.ts` & `real_proxy_e2e.test.ts` |
| **Skill Trust & Capability Proofs** | `src/intelligence/source_health.ts`, `src/assurance/unicorn_engine.ts` | Yes | Signed skill verification, agent trust passports, CI release gating | `PASS` | Verified in `unicorn_capabilities.test.ts` |
| **Secure Runtime & Secret Broker** | `src/intelligence/secret_broker.ts`, `src/intelligence/data_flow_guard.ts`, `src/intelligence/network_egress.ts`, `src/components/intelligence/SecureRuntimeProtectionView.tsx` | Yes | Scoped secret leases, egress allowlisting, prompt/data-flow guard, invocation isolation | `PASS` | Verified in `batch2_secure_runtime.test.ts`; two-click confirm on Secret revocation |
| **CCK Doctor, Action Playground & Test Packs** | `src/intelligence/cck_doctor.ts`, `src/playground/playground_engine.ts`, `src/cli/cck.ts` | Yes | Static AST/config scan, runtime probe, share links, zero-reg NL builder, CLI test-pack runner | `PASS` | Verified in `viral_causal_firewall_e2e.test.ts`, `viral_experiences_e2e.test.ts`, and live `cli doctor` run |
| **GitHub Change Impact & GitHub App** | `src/github/change_impact.ts`, `src/github/github_app.ts`, `server.ts` | Yes | Diff parsing against dependencies/contracts, RSA JWT signing, Check Run generation, webhook HMAC | `PASS` | Verified in `viral_experiences_e2e.test.ts` & Playwright UI |
| **Causal Room & Cross-Company Exchange** | `src/integrity/causal_room.ts`, `src/integrity/causal_exchange.ts`, `server.ts` | Yes | Ed25519 partner invitations & signed invalidation envelopes, zero-login partner room, proof resolution | `PASS` | Remediated `GLOBAL_SHARED_COLLECTIONS` scoping in `postgres_store.ts`; E2E + Playwright `PASS` |
| **REST API, TS SDK, Python SDK & CLI** | `server.ts`, `packages/cck-ts-sdk/`, `packages/cck-python-sdk/`, `src/cli/cck.ts` | Yes | Full SDK parity, OpenAPI docs (`src/api_docs.ts`), Python `Client`, TS `CCKClient`, 13 CLI subcommands | `PASS` | TS SDK + live Python SDK + CLI verified in `coherence_regression.test.ts` & `py_compile` |
| **Webhooks & Billing (Whop)** | `src/billing/whop_service.ts`, `server.ts` | Yes | Free ($0), Pro Monthly ($19), Pro Annual ($190), quota enforcement (`402`), signed webhooks, dispute revocation | `PASS` | Verified in `whop_billing.test.ts` (5/5 tests) |
| **Legacy Python FastAPI Implementation** | `src/cck/` (`src/cck/api/app.py`, `tests/unit/`, `tests/integration/`) | Code present; offline Python runtime missing deps | Secondary FastAPI implementation kept cleanly compiled; CORS tightened | `PARTIAL` | `py_compile`: `PASS`; `pytest`/`fastapi` suite: `BLOCKED BY EXTERNAL ACCESS` (offline packages absent) |

---

## 2. Frontend Navigation & Code Coherence Check

- All 7 customer navigation groups in `src/App.tsx` (encompassing Action Playground, GitHub Change Impact, Causal Room, Core Firewall, Governance, Trust/Audit, and Workspace/Billing) are reachable, URL-synchronized (`history.pushState` / `popstate`), and verified across desktop (`1440x900`) and mobile (`360x800`) viewports in `tests/browser/*.test.ts`.
- Public Homepage (`src/components/PublicHomepage.tsx`) Python SDK snippet, npm/pip/Docker commands, and live engine benchmark presentation are verified synchronized with actual runtime packages (`coherence_regression.test.ts` + `commercial_ux_audit.test.ts`).
- Production bundle (`npm run build`: TS SDK + Vite frontend) compiles cleanly with zero TypeScript strict errors (`compile_applet` + `lint_applet`: `PASS`).
