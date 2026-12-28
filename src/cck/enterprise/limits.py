"""Usage Limits and Cost Controls for CCK Enterprise and Cloud (Layer 7).

Enforces per-tenant rate limits, daily action quotas, and provides usage telemetry.
"""

import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cck.core.exceptions import NormalizedConnectorError
from cck.core.types import NormalizedErrorCategory


class TenantQuota(BaseModel):
    """Configuration of resource quotas and rate limits for a tenant."""

    tenant_id: str
    max_daily_requests: int = Field(default=10000, description="Max allowed requests per day")
    max_requests_per_minute: int = Field(default=300, description="Rate limit per minute")
    tier_name: str = Field(default="standard")

    model_config = ConfigDict(extra="forbid")


class UsageLimiter:
    """Tracks and enforces request consumption per tenant (thread-safe in-process limiter)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._quotas: dict[str, TenantQuota] = {}
        self._daily_counts: dict[str, int] = defaultdict(int)
        self._daily_date: str = self._utc_today()
        self._minute_windows: dict[str, deque[float]] = defaultdict(deque)

    @staticmethod
    def _utc_today() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def _rollover_if_needed(self) -> None:
        today = self._utc_today()
        if today != self._daily_date:
            self._daily_date = today
            self._daily_counts.clear()

    def _prune_minute_window(self, tenant_id: str, now_mono: float) -> deque[float]:
        window = self._minute_windows[tenant_id]
        cutoff = now_mono - 60.0
        while window and window[0] <= cutoff:
            window.popleft()
        return window

    def set_quota(self, tenant_id: str, max_daily: int, max_per_min: int = 300, tier: str = "standard") -> TenantQuota:
        """Configure quota parameters for a tenant."""
        q = TenantQuota(
            tenant_id=tenant_id,
            max_daily_requests=max_daily,
            max_requests_per_minute=max_per_min,
            tier_name=tier,
        )
        with self._lock:
            self._quotas[tenant_id] = q
        return q

    def get_quota(self, tenant_id: str) -> TenantQuota:
        """Fetch tenant quota or default."""
        with self._lock:
            return self._quotas.get(tenant_id, TenantQuota(tenant_id=tenant_id))

    def get_usage(self, tenant_id: str) -> dict[str, Any]:
        """Return current usage stats and quota comparison."""
        with self._lock:
            self._rollover_if_needed()
            quota = self._quotas.get(tenant_id, TenantQuota(tenant_id=tenant_id))
            current = self._daily_counts[tenant_id]
            window = self._prune_minute_window(tenant_id, time.monotonic())
            remaining = max(0, quota.max_daily_requests - current)
            return {
                "tenant_id": tenant_id,
                "tier": quota.tier_name,
                "utc_date": self._daily_date,
                "requests_today": current,
                "requests_last_minute": len(window),
                "limit": quota.max_daily_requests,
                "limit_per_minute": quota.max_requests_per_minute,
                "remaining": remaining,
                "usage_percentage": min(100.0, (current / max(1, quota.max_daily_requests)) * 100.0),
            }

    def check_and_increment(self, tenant_id: str) -> None:
        """Check daily and per-minute quotas atomically and record request.

        Raises:
            NormalizedConnectorError: If tenant exceeds their daily or per-minute limit.
        """
        with self._lock:
            self._rollover_if_needed()
            quota = self._quotas.get(tenant_id, TenantQuota(tenant_id=tenant_id))
            current = self._daily_counts[tenant_id]
            if current >= quota.max_daily_requests:
                raise NormalizedConnectorError(
                    message=f"Usage quota exceeded for tenant '{tenant_id}'. Daily limit is {quota.max_daily_requests} requests.",
                    category=NormalizedErrorCategory.RATE_LIMITING.value,
                    connector_id="cck-cloud-gateway",
                    retryable=False,
                )

            now_mono = time.monotonic()
            window = self._prune_minute_window(tenant_id, now_mono)
            if len(window) >= quota.max_requests_per_minute:
                raise NormalizedConnectorError(
                    message=f"Rate limit exceeded for tenant '{tenant_id}'. Limit is {quota.max_requests_per_minute} requests/minute.",
                    category=NormalizedErrorCategory.RATE_LIMITING.value,
                    connector_id="cck-cloud-gateway",
                    retryable=True,
                )

            self._daily_counts[tenant_id] += 1
            window.append(now_mono)
