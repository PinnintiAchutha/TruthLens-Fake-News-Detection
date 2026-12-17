"""Unit tests for Phase 86 5-field deterministic cron schedule parser."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from truthlens.jobs.cron_parser import CronSchedule
from truthlens.monitoring.exceptions import ValidationError


def test_cron_schedule_parse_match_and_next_run() -> None:
    sched = CronSchedule.parse("*/15 9-17 * * 1-5")
    monday = datetime(2026, 6, 15, 8, 50, tzinfo=UTC)  # Monday
    nxt = sched.next_run(monday)
    assert nxt == datetime(2026, 6, 15, 9, 0, tzinfo=UTC)

    nxt2 = sched.next_run(nxt)
    assert nxt2 == datetime(2026, 6, 15, 9, 15, tzinfo=UTC)

    with pytest.raises(ValidationError):
        CronSchedule.parse("0 9 * *")
    with pytest.raises(ValidationError):
        CronSchedule.parse("61 9 * * *")
