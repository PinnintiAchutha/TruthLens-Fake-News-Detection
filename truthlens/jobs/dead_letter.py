"""Dead-letter queue recorder, inspector, and replay helper for failed background jobs."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from truthlens.monitoring.exceptions import NotFoundError


@dataclass(slots=True)
class DeadLetterEntry:
    """Captured failed job invocation eligible for inspection and replay."""

    entry_id: str
    job_name: str
    error_message: str
    attempts: int
    failed_at: datetime
    payload: dict[str, Any] = field(default_factory=dict)
    replayed: bool = False
    replayed_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "job_name": self.job_name,
            "error_message": self.error_message,
            "attempts": self.attempts,
            "failed_at": self.failed_at.isoformat(),
            "payload": self.payload,
            "replayed": self.replayed,
            "replayed_at": self.replayed_at.isoformat() if self.replayed_at else None,
        }


class DeadLetterQueue:
    """In-memory dead-letter queue storing failed job payloads for deterministic replay."""

    def __init__(self) -> None:
        self._entries: dict[str, DeadLetterEntry] = {}
        self._seq = 0

    def record_failure(
        self,
        *,
        job_name: str,
        error_message: str,
        payload: dict[str, Any] | None = None,
        attempts: int = 1,
    ) -> DeadLetterEntry:
        self._seq += 1
        eid = f"dlq-{self._seq:04d}"
        entry = DeadLetterEntry(
            entry_id=eid,
            job_name=job_name,
            error_message=error_message[:500],
            attempts=attempts,
            failed_at=datetime.now(UTC),
            payload=dict(payload or {}),
        )
        self._entries[eid] = entry
        return entry

    def list_entries(self, *, pending_only: bool = False) -> list[DeadLetterEntry]:
        items = list(self._entries.values())
        if pending_only:
            items = [e for e in items if not e.replayed]
        return items

    def replay(self, entry_id: str, handler: Callable[[dict[str, Any]], Any]) -> Any:
        entry = self._entries.get(entry_id)
        if entry is None:
            raise NotFoundError(f"Dead-letter entry '{entry_id}' not found.")
        entry.attempts += 1
        try:
            result = handler(entry.payload)
            entry.replayed = True
            entry.replayed_at = datetime.now(UTC)
            return result
        except Exception as exc:  # noqa: BLE001
            entry.error_message = str(exc)[:500]
            entry.failed_at = datetime.now(UTC)
            raise

    def purge_replayed(self) -> int:
        to_del = [eid for eid, e in self._entries.items() if e.replayed]
        for eid in to_del:
            del self._entries[eid]
        return len(to_del)
