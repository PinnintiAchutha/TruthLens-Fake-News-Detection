"""Unit tests for Phase 87 background job dead-letter queue."""

from __future__ import annotations

import pytest

from truthlens.jobs.dead_letter import DeadLetterQueue
from truthlens.monitoring.exceptions import NotFoundError


def test_dead_letter_queue_record_replay_and_purge() -> None:
    dlq = DeadLetterQueue()
    entry = dlq.record_failure(
        job_name="export_pdf",
        error_message="Disk full",
        payload={"result_id": 12},
    )
    assert len(dlq.list_entries(pending_only=True)) == 1

    out = dlq.replay(entry.entry_id, lambda p: f"ok-{p['result_id']}")
    assert out == "ok-12"
    assert entry.replayed is True
    assert len(dlq.list_entries(pending_only=True)) == 0
    assert dlq.purge_replayed() == 1
    assert entry.to_dict()["replayed"] is True

    with pytest.raises(NotFoundError):
        dlq.replay("missing-id", lambda p: p)
