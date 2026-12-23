# CCK Go-Live Blockers

**Current Release State:** **18/18 platform readiness flags are `true` (LIVE & HEALTHY)** on the running server (`Supabase PostgreSQL` schema v9, `Whop Billing READY` with `sandbox: false`, `GitHub App JWT RS256 valid + OAuth ready + Webhook secret configured`, `Supabase Auth configured`, `Signing/HMAC/Webhook secrets configured`, `Gemini configured`, `Audit Chain verified`, `Webhook processing healthy`).

---

## Remaining Optional / Operational Items

| # | Item | Current Verified Live State | Action |
| :- | :--- | :--- | :--- |
| 1 | **Optional: Automated invitation emails (`Resend`)** | `connectors.email_provider` currently reports `manual_copy_link_only` because `RESEND_API_KEY` and `EMAIL_FROM` are newly added optional env vars (not part of the original `.env.example`). Manual one-time copy-link invites work out of the box. | Add `RESEND_API_KEY` and `EMAIL_FROM` in AI Studio Secrets only if you want automatic email delivery for team invitations. |
| 2 | **Authorized live Whop checkout/cancel smoke test** | `whop_checkout_ready: true`, `whop_monthly_plan_configured: true`, `whop_webhook_configured: true`, `whop_sandbox: false`. | Execute one controlled checkout/cancel + reconciliation check before announcing public paid launch. |
| 3 | **Supabase backup/restore drill & GitHub sync** | `database: "Supabase PostgreSQL"`, `schema_version: 9`, `server.ts` reduced to `990 KB` (`< 1 MB`). | Sync repository to GitHub from AI Studio UI, confirm backup retention/restore drill in Supabase, and optionally run `pytest` in external CI. |
| 4 | **SDK package publishing (optional)** | `packages/cck-ts-sdk` and `packages/cck-python-sdk` remain workspace-local. | Publish to npm / PyPI after tagging the first public release. |

---

## Verified Live Readiness Flags (`GET /api/v1/system/status` & `/api/v1/system/health`)

- **Database:** `Supabase PostgreSQL` (`connected: true`, `schema_version: 9 / 9`)
- **Audit Chain:** `verified: true`
- **Webhook Processing:** `healthy` (`processing: 0`, `failed_retryable: 0`, `stale_locks: 0`)
- **Security Secrets:** `signing_secret_configured: true`, `hmac_secret_configured: true`, `webhook_secret_configured: true`
- **Auth:** `supabase_auth_configured: true`
- **Billing (Whop Live):** `whop_checkout_ready: true`, `whop_monthly_plan_configured: true`, `whop_webhook_configured: true`, `whop_sandbox: false`
- **GitHub App & OAuth:** `github_app_id_configured: true`, `github_private_key_configured: true`, `github_private_key_valid: true`, `github_client_id_configured: true`, `github_client_secret_configured: true`, `github_webhook_secret_configured: true`, `github_jwt_signing_ready: true`, `github_oauth_ready: true`
- **AI:** `gemini_configured: true`
