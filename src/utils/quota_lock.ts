// Per-scope async serialization lock to prevent parallel quota-reservation races
// across REST, MCP, SDK, and bulk resource creation paths.
// Supports an optional distributed lock adapter (e.g., PostgreSQL pg_advisory_xact_lock)
// for safe multi-instance scaling while keeping in-process FIFO serialization.

export type DistributedQuotaLocker = <T>(
  scopeKey: string,
  fn: () => Promise<T> | T,
) => Promise<T>;

const activeLocks = new Map<string, Promise<unknown>>();
let distributedLocker: DistributedQuotaLocker | null = null;

export function registerDistributedQuotaLocker(locker: DistributedQuotaLocker | null): void {
  distributedLocker = locker;
}

export async function withQuotaLock<T>(scopeKey: string, fn: () => Promise<T> | T): Promise<T> {
  const prev = activeLocks.get(scopeKey) || Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = prev.then(() => gate);
  activeLocks.set(scopeKey, chained);

  await prev;
  try {
    if (distributedLocker) {
      return await distributedLocker(scopeKey, fn);
    }
    return await fn();
  } finally {
    release();
    if (activeLocks.get(scopeKey) === chained) {
      activeLocks.delete(scopeKey);
    }
  }
}

export function withTenantQuotaLock<T>(
  tenantId: string,
  metric: string,
  fn: () => Promise<T> | T,
): Promise<T> {
  return withQuotaLock(`tenant:${tenantId}:quota:${metric}`, fn);
}

export function withUserOrgQuotaLock<T>(userId: string, fn: () => Promise<T> | T): Promise<T> {
  return withQuotaLock(`user:${userId}:quota:max_organizations`, fn);
}
