"""Idempotency Adapter for CCK Connectors.

Persists action attempt states and cached results to prevent accidental double-execution.
Handles connection drops where execution status is unknown.

Disclaimer:
Does NOT claim general 'exactly-once' delivery across distributed network boundaries.
Under network partitions, a remote system might execute an action without the caller
receiving acknowledgment.
"""

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cck.core.exceptions import IdempotencyConflictError
from cck.core.types import IdempotencyStatus
from cck.storage.base import StorageBackend


class IdempotencyRecord(BaseModel):
    """Authoritative record of an idempotent execution attempt."""

    idempotency_key: str = Field(..., description="Unique client or system idempotency key")
    action_id: str = Field(..., description="Action identifier associated with this key")
    payload_hash: str | None = Field(default=None, description="SHA-256 fingerprint of bound request payload")
    status: IdempotencyStatus = Field(
        default=IdempotencyStatus.PENDING,
        description="Attempt lifecycle state (PENDING, COMPLETED, FAILED, UNKNOWN_OUTCOME)",
    )
    result: dict[str, Any] | None = Field(
        default=None,
        description="Cached response payload if execution completed successfully",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC initiation timestamp",
    )
    completed_at: datetime | None = Field(
        default=None,
        description="UTC completion timestamp",
    )
    error_message: str | None = Field(
        default=None,
        description="Recorded error message if failed or outcome was unknown",
    )

    model_config = ConfigDict(extra="forbid")


class IdempotencyAdapter:
    """Manages idempotency lifecycle, persistence, and conflict detection."""

    def __init__(self, storage: StorageBackend | None = None) -> None:
        self.storage = storage
        self._records: dict[str, IdempotencyRecord] = {}

    async def _persist(self, record: IdempotencyRecord) -> None:
        self._records[record.idempotency_key] = record
        if self.storage is not None and hasattr(self.storage, "save_idempotency_record"):
            await self.storage.save_idempotency_record(record.model_dump(mode="json"))

    async def get_record(self, key: str) -> IdempotencyRecord | None:
        """Fetch existing idempotency record by key (consulting storage when available)."""
        if key in self._records:
            return self._records[key]
        if self.storage is not None and hasattr(self.storage, "get_idempotency_record"):
            raw = await self.storage.get_idempotency_record(key)
            if raw:
                rec = raw if isinstance(raw, IdempotencyRecord) else IdempotencyRecord(**raw)
                self._records[key] = rec
                return rec
        return None

    async def start_attempt(self, key: str, action_id: str, payload_hash: str | None = None) -> IdempotencyRecord:
        """Register the start of an execution attempt.

        Raises:
            IdempotencyConflictError: If key is already bound to a different payload,
                in-flight (PENDING), or has UNKNOWN_OUTCOME.
        """
        existing = await self.get_record(key)
        if existing is not None:
            if payload_hash and existing.payload_hash and existing.payload_hash != payload_hash:
                raise IdempotencyConflictError(
                    f"Idempotency key '{key}' was already bound to a different request payload."
                )
            if existing.status == IdempotencyStatus.COMPLETED:
                return existing
            if existing.status == IdempotencyStatus.PENDING:
                raise IdempotencyConflictError(
                    f"Idempotency key '{key}' is already in-flight for action '{existing.action_id}'."
                )
            if existing.status == IdempotencyStatus.UNKNOWN_OUTCOME:
                raise IdempotencyConflictError(
                    f"Idempotency key '{key}' has UNKNOWN_OUTCOME from a previous disconnected attempt. "
                    f"Manual inspection required before retrying unsafe actions."
                )

        record = IdempotencyRecord(
            idempotency_key=key,
            action_id=action_id,
            payload_hash=payload_hash,
            status=IdempotencyStatus.PENDING,
        )
        await self._persist(record)
        return record

    async def complete_attempt(self, key: str, result_data: dict[str, Any]) -> IdempotencyRecord:
        """Record successful execution and cache result for future duplicate calls."""
        record = await self.get_record(key)
        if record is None:
            record = IdempotencyRecord(
                idempotency_key=key,
                action_id="unknown",
            )
        record = record.model_copy(
            update={
                "status": IdempotencyStatus.COMPLETED,
                "result": result_data,
                "completed_at": datetime.now(timezone.utc),
            }
        )
        await self._persist(record)
        return record

    async def mark_unknown_outcome(self, key: str, error_msg: str) -> IdempotencyRecord:
        """Mark attempt as UNKNOWN_OUTCOME when communication drops after dispatch."""
        record = await self.get_record(key)
        if record is None:
            record = IdempotencyRecord(idempotency_key=key, action_id="unknown")

        record = record.model_copy(
            update={
                "status": IdempotencyStatus.UNKNOWN_OUTCOME,
                "error_message": error_msg,
                "completed_at": datetime.now(timezone.utc),
            }
        )
        await self._persist(record)
        return record

    async def mark_failed(self, key: str, error_msg: str) -> IdempotencyRecord:
        """Mark attempt as FAILED before dispatch or upon clean external rejection."""
        record = await self.get_record(key)
        if record is None:
            record = IdempotencyRecord(idempotency_key=key, action_id="unknown")

        record = record.model_copy(
            update={
                "status": IdempotencyStatus.FAILED,
                "error_message": error_msg,
                "completed_at": datetime.now(timezone.utc),
            }
        )
        await self._persist(record)
        return record
