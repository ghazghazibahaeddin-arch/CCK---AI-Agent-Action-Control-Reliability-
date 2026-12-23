# CCK Quickstart Guide

Get started with **CCK — Causal Change Firewall** using the primary Node.js / TypeScript control plane (`server.ts`).

> **Important:** CCK's npm and PyPI packages are **not yet published publicly**. Use the local workspace packages under `packages/cck-ts-sdk` and `packages/cck-python-sdk`.

---

## 1. Install Dependencies & Build

```bash
npm install
npm run build
```

Verify the server is running and healthy:

```bash
curl http://localhost:3000/api/v1/health
```

---

## 2. Try CCK Without Creating an Account

- **Action Playground:** Open the homepage and click **Try the Action Playground**, or call `POST /api/v1/playground/evaluate`.
- **CCK Doctor Scanner:** Paste an `mcp.json` snippet on the homepage, or call `POST /api/v1/doctor/scan`.

---

## 3. Create a Workspace & API Key

1. Register a workspace (password policy: **15–128 Unicode characters**, passphrases supported) or launch an **Isolated Sandbox**.
2. Open **Connect Agent** and register an agent under your project.
3. Save the returned `cck_live_...` key in `CCK_API_KEY`.

---

## 4. Evaluate Your First Action (REST API)

```bash
curl -X POST "${CCK_BASE_URL:-http://localhost:3000}/api/v1/actions/evaluate" \
  -H "Authorization: Bearer ${CCK_API_KEY:?Set CCK_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "agent": "agt-fulfillment",
    "capability": "logistics.ship",
    "target": "order:1099",
    "entity_id": "order:1099",
    "command": "dispatch(order_id=1099)"
  }'
```

For commit-time re-verification and external dispatch tracking (including `UNKNOWN` outcome capture on downstream timeouts), route calls through `POST /api/v1/actions/execute`.

---

## 5. Run Verification Tests

```bash
# TypeScript security, persistence, billing, MCP & E2E suites
npx tsx tests/ts_tests/final_sprint_verification.test.ts
npx tsx tests/ts_tests/postgres_persistence.test.ts

# Browser verification suite
npm run test:browser
```
