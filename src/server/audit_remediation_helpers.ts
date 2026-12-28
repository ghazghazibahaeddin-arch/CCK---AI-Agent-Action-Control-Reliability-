export const CCK_VERSION = '0.2.0';

export function getCommitSha(): string {
  const candidates = [
    process.env.CCK_COMMIT_SHA,
    process.env.GIT_COMMIT,
    process.env.VERCEL_GIT_COMMIT_SHA,
    process.env.GITHUB_SHA,
  ];
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim() && /^[a-f0-9]{7,40}$/i.test(c.trim())) {
      return c.trim();
    }
  }
  return 'unknown';
}

function getConfiguredAllowedOrigins(fallbackOrigin: string): Set<string> {
  const allowed = new Set<string>();
  const addOrigin = (raw: string) => {
    try {
      const parsed = new URL(raw.trim());
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        allowed.add(parsed.origin.toLowerCase());
      }
    } catch {
      // ignore invalid entries
    }
  };
  if (fallbackOrigin) addOrigin(fallbackOrigin);
  const envRaw = process.env.CCK_ALLOWED_ORIGINS || '';
  for (const part of envRaw.split(',')) {
    if (part.trim()) addOrigin(part);
  }
  return allowed;
}

/**
 * Strict origin allowlist helper — prevents open redirects via arbitrary
 * *.run.app / *.ai.studio / localhost Origin headers in production.
 */
export function sanitizeAllowedOriginStrict(rawOrigin: unknown, fallbackOrigin: string): string {
  if (typeof rawOrigin !== 'string' || !rawOrigin.trim()) return fallbackOrigin;
  try {
    const parsed = new URL(rawOrigin.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return fallbackOrigin;
    }
    const allowedOrigins = getConfiguredAllowedOrigins(fallbackOrigin);
    if (allowedOrigins.has(parsed.origin.toLowerCase())) {
      return parsed.origin;
    }
    const isNonProd = process.env.NODE_ENV !== 'production';
    if (
      isNonProd &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')
    ) {
      return parsed.origin;
    }
  } catch {
    // fall through
  }
  return fallbackOrigin;
}

const PUBLIC_HEAVY_ROUTES = new Set<string>([
  '/api/v1/doctor/scan',
  '/api/v1/doctor/reports/share',
  '/api/v1/playground/test-pack',
  '/api/v1/playground/shares',
  '/api/v1/scanner/upload-and-scan',
]);

/**
 * Determines public heavy rate-limit bucket strictly by route path,
 * never trusting presence of an unverified Authorization header.
 */
export function isPublicHeavyRoutePath(rawPathLower: string): boolean {
  return PUBLIC_HEAVY_ROUTES.has(rawPathLower);
}

/**
 * O(1) lookup index over dbState.sessions keyed by token_hash.
 * Automatically stays consistent even if dbState.sessions is replaced or mutated.
 */
export class SessionHashIndex<T extends { token_hash: string }> {
  private map = new Map<string, T>();
  private lastRef: T[] | null = null;
  private lastLen = -1;
  private lastFirstHash = '';

  public findByTokenHash(sessions: T[] | undefined, tokenHash: string): T | undefined {
    if (!Array.isArray(sessions) || sessions.length === 0) {
      if (this.map.size > 0) this.map.clear();
      this.lastRef = sessions ?? null;
      this.lastLen = 0;
      this.lastFirstHash = '';
      return undefined;
    }
    const firstHash = sessions[0]?.token_hash || '';
    if (
      sessions !== this.lastRef ||
      sessions.length !== this.lastLen ||
      firstHash !== this.lastFirstHash
    ) {
      this.rebuild(sessions);
    }
    const hit = this.map.get(tokenHash);
    if (hit && hit.token_hash === tokenHash) {
      return hit;
    }
    // Defensive fallback in case an in-place mutation replaced an interior entry
    this.rebuild(sessions);
    return this.map.get(tokenHash);
  }

  public rebuild(sessions: T[]): void {
    this.map.clear();
    for (const s of sessions) {
      if (s && s.token_hash) this.map.set(s.token_hash, s);
    }
    this.lastRef = sessions;
    this.lastLen = sessions.length;
    this.lastFirstHash = sessions[0]?.token_hash || '';
  }
}

export const SANDBOX_TTL_MS = 24 * 60 * 60 * 1000;

export function reapExpiredSandboxes(
  state: Record<string, unknown>,
  ttlMs: number = SANDBOX_TTL_MS,
  nowMs: number = Date.now(),
): { tenantsRemoved: number; usersRemoved: number } {
  const users = Array.isArray(state.users) ? (state.users as Array<Record<string, unknown>>) : [];
  if (users.length === 0) return { tenantsRemoved: 0, usersRemoved: 0 };

  const expiredTenantIds = new Set<string>();
  const activeSandboxTenantIds = new Set<string>();
  const permanentTenantIds = new Set<string>();

  for (const u of users) {
    const tid = typeof u.tenant_id === 'string' ? u.tenant_id : '';
    if (!tid) continue;
    if (u.auth_provider !== 'sandbox' || !tid.startsWith('tenant_sandbox_')) {
      permanentTenantIds.add(tid);
      continue;
    }
    const createdMs = Date.parse(String(u.created_at || ''));
    if (Number.isFinite(createdMs) && nowMs - createdMs > ttlMs) {
      expiredTenantIds.add(tid);
    } else {
      activeSandboxTenantIds.add(tid);
    }
  }

  // Never reap a tenant that has a permanent user or an active sandbox user
  for (const tid of permanentTenantIds) expiredTenantIds.delete(tid);
  for (const tid of activeSandboxTenantIds) expiredTenantIds.delete(tid);

  if (expiredTenantIds.size === 0) {
    return { tenantsRemoved: 0, usersRemoved: 0 };
  }

  const beforeUsers = users.length;
  state.users = users.filter((u) => {
    const tid = typeof u.tenant_id === 'string' ? u.tenant_id : '';
    return !(u.auth_provider === 'sandbox' && expiredTenantIds.has(tid));
  });
  const usersRemoved = beforeUsers - (state.users as unknown[]).length;

  const tenantScopedKeys = [
    'sessions',
    'projects',
    'workspaces',
    'agents',
    'apiKeys',
    'facts',
    'evidenceList',
    'dependencies',
    'policies',
    'pendingApprovals',
    'auditLedger',
    'receipts',
    'budgets',
    'organizations',
    'subscriptions',
    'checkoutAttempts',
    'billingHistory',
  ];

  for (const key of tenantScopedKeys) {
    const arr = state[key];
    if (Array.isArray(arr)) {
      state[key] = arr.filter((item) => {
        if (!item || typeof item !== 'object') return true;
        const tid = (item as Record<string, unknown>).tenant_id;
        return typeof tid !== 'string' || !expiredTenantIds.has(tid);
      });
    }
  }

  return { tenantsRemoved: expiredTenantIds.size, usersRemoved };
}

export function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function safeDownloadFilename(value: unknown, fallback: string = 'export'): string {
  const cleaned = String(value ?? '').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 80);
  return cleaned || fallback;
}

export function asyncHandler<Req, Res, Next extends (err?: unknown) => void>(
  fn: (req: Req, res: Res, next: Next) => Promise<unknown>,
): (req: Req, res: Res, next: Next) => void {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

