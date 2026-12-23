# Getting Started with CCK (Causal Change Firewall)

CCK is decision-integrity and execution-control infrastructure for AI agents. It verifies that the facts, evidence, permissions, policies, approvals, and causal conditions authorizing an AI agent's action are still valid at the moment that action is actually executed.

> **Architecture note:** The primary production control plane is the **Node.js / TypeScript server (`server.ts`)**. The Python backend under `src/cck/api/app.py` is a **secondary limited backend** without full feature parity.

---

## 1. Prerequisites & Local Development Setup

- Node.js 20+
- npm
- Optional: PostgreSQL (`DATABASE_URL` or Supabase PostgreSQL) for durable multi-tenant storage and webhook deduplication
- Optional: Python 3.11+ if using the local Python SDK (`packages/cck-python-sdk`)

```bash
# From the repository root
npm install
npm run build
```

Configure environment variables in `.env` (refer to `.env.example`; never commit real credentials).

---

## 2. SDK Installation (Workspace Packages)

The TypeScript and Python SDKs are currently distributed inside this repository and are **not yet published** to public npm or PyPI.

### TypeScript SDK

```bash
npx tsc -p packages/cck-ts-sdk/tsconfig.json
```

```ts
import { CCKClient, withCCKGuard } from './packages/cck-ts-sdk/dist/index.js';

const cck = new CCKClient({
  baseUrl: process.env.CCK_BASE_URL || 'http://localhost:3000',
  apiKey: process.env.CCK_API_KEY!,
});
```

### Python SDK

```bash
pip install -e ./packages/cck-python-sdk
```

```python
import os
from cck_sdk import CCKClient, AgentAction, AgentIdentity

cck = CCKClient(
    base_url=os.environ.get("CCK_BASE_URL", "http://localhost:3000"),
    api_key=os.environ.get("CCK_API_KEY"),
)
verdict = cck.evaluate_action(
    AgentAction(
        agent=AgentIdentity(agent_id="agt-refund", name="RefundAgent"),
        session_id="sess-order-1099",
        capability="orders.refund",
        target="stripe.charges",
        entity_id="order:1099",
        command="refund(order_id='1099', amount_usd=250)",
    )
)
print(verdict.decision.value, verdict.reason)
```

---

## 3. Evaluation vs Gateway Execution Boundary

- **`POST /api/v1/actions/evaluate`** returns an **advisory verdict** (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, or `REVALIDATE`) that your calling code must enforce.
- **`POST /api/v1/actions/execute`** performs **commit-time re-verification**, dispatches authorized actions through the CCK Gateway, records actual outcomes (including `UNKNOWN` on downstream timeouts), and seals tamper-evident receipts.

---

## 4. Model Context Protocol (MCP) Integration

CCK supports both Streamable HTTP (`/mcp`) and a local stdio bridge (`src/mcp/stdio_server.ts`). Configure your MCP client with your server base URL and a tenant-scoped API key:

```json
{
  "mcpServers": {
    "cck-causal-firewall": {
      "command": "npx",
      "args": ["tsx", "src/cli/cck.ts", "mcp"],
      "env": {
        "CCK_BASE_URL": "http://localhost:3000",
        "CCK_API_KEY": "cck_live_..."
      }
    }
  }
}
```

---

## 5. Health & Operational Verification

```bash
# Public liveness/DB check
curl http://localhost:3000/api/v1/health

# Authenticated detailed component health (DB, migrations, billing, webhooks, connectors)
curl -H "Authorization: Bearer $CCK_API_KEY" http://localhost:3000/api/v1/system/health
```
