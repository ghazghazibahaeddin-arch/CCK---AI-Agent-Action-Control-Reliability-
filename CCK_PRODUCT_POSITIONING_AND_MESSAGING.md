# CCK Product Positioning and Messaging

## 1. Product Identity

- **Name:** CCK — Causal Change Firewall  
- **Category Subtitle:** Decision Integrity Infrastructure for AI Agents  
- **Core Product Promise:** *"CCK verifies that the facts, evidence, permissions, policies, approvals, and causal conditions authorizing an AI agent's action are still valid at the moment that action is actually executed."*

---

## 2. Plain-Language Value Thesis

An AI agent can make a completely reasonable decision based on facts that were valid moments earlier. Between planning and execution, a price can change, a permission can be revoked, two data sources can conflict, or an approval can expire. CCK acts as the execution-time control plane that prevents agents from executing actions on authorization conditions that are no longer valid.

---

## 3. Public Homepage Communication Architecture (`src/components/PublicHomepage.tsx`, 1,714 lines)

Implemented and verified via `tests/browser/positioning_and_education.test.ts` and `tests/browser/commercial_ux_audit.test.ts`:

| Section | Purpose | Key Copy / Behavior |
| :--- | :--- | :--- |
| **A. Hero** | Immediate understanding within the first viewport | Headline, supporting business explanation, and 4 working CTAs: `Try the Action Playground`, `Scan an Agent with CCK Doctor`, `Explore How CCK Works`, `Start Free`. Top navigation uses `<a href="#auth-portal">` links for `Sign In` and `Create Account`. |
| **B. The Problem CCK Solves** | 9 concrete failure modes in business language | Outdated facts, post-approval changes, reused approvals, tool permission/schema drift, conflicting sources, revoked authority, budget overrun, unreliable downstream outcome recording, and silent guardrail downgrade. |
| **C. How CCK Works** | 10-step causal execution lifecycle | Clear separation between advisory evaluation (`POST /api/v1/actions/evaluate`) and gateway-enforced execution (`POST /api/v1/actions/execute`) with commit-time re-checking and `UNKNOWN` handling. |
| **D. Customer Benefits** | 10 operational & business outcomes | Prevents stale-data actions, enforces approval separation of duties, bounds spend, records tamper-evident proof, isolates organizations, and exposes honest configuration states. |
| **E. Core Strengths** | 10 concrete architectural strengths | Grounded in implemented server capabilities (hash-chained receipts, fail-closed SSRF/prompt guards, kill switch, lease expiry, tenant isolation, 12-role RBAC). |
| **F. Category Comparison** | 6-row honest category framing | Contrasts Decision Integrity / Causal Change Firewall against Prompt Filters, Static Policy Checks, Observability-Only Tools, and Standalone Workflow Approvals without naming fabricated competitor scores. |
| **G. Practical Use Cases** | 5 concrete workflows | Procurement/refund approvals, supply-chain shipping after order change, secret-leased MCP tools, budget-capped autonomous ops, and CI PR causal impact review. |
| **H. Discoverable Feature Directory** | Live server-backed capability catalog | `FeatureDirectorySection` reads `GET /api/v1/capabilities/public-directory` showing all 6 groups, Free vs Pro status, and setup requirements. |
| **I. Who Should Use CCK** | 7 target audiences | AI engineering teams, security/AppSec leads, operations managers, human approvers, compliance/audit reviewers, platform architects, and billing/workspace owners. |
| **Supporting Live Panels** | Hands-on verification & transparent commercial flow | Live Action Playground launch, CCK Doctor manifest scanner, Developer Integrations (`MCP`, `TS SDK`, `Python SDK`, `REST API`), Transparent Pricing from `/api/v1/billing/plans` (`Free $0`, `Pro Monthly $19/org`), and intact `#auth-portal`. |

---

## 4. Messaging Guardrails Enforced

- Zero fabricated customer logos, testimonials, or benchmark metrics (removed static `"260,000+"` claims; Benchmark tab starts at `"Not Run Yet"`).
- Zero superlatives (no `"world's first"`, `"100% secure"`, or `"unbreakable"`).
- Honest disclosure where features require configuration (Whop billing, live GitHub App, email delivery) or Pro subscription.
