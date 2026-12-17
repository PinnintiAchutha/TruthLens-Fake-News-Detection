"""Deterministic 5-field cron schedule parser and next-run calculator (zero external deps)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from truthlens.monitoring.exceptions import ValidationError


def _parse_field(expr: str, min_val: int, max_val: int, name: str) -> frozenset[int]:
    values: set[int] = set()
    for part in expr.split(","):
        part = part.strip()
        if not part:
            raise ValidationError(f"Empty token in cron {name} field.")
        step = 1
        if "/" in part:
            base, step_raw = part.split("/", 1)
            try:
                step = int(step_raw)
            except ValueError as exc:
                raise ValidationError(f"Invalid step '{step_raw}' in cron {name}.") from exc
            if step < 1:
                raise ValidationError(f"Cron step must be >= 1 in {name}.")
        else:
            base = part

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            s_raw, e_raw = base.split("-", 1)
            try:
                start, end = int(s_raw), int(e_raw)
            except ValueError as exc:
                raise ValidationError(f"Invalid range '{base}' in cron {name}.") from exc
        else:
            try:
                val = int(base)
            except ValueError as exc:
                raise ValidationError(f"Invalid integer '{base}' in cron {name}.") from exc
            start = end = val

        if start < min_val or end > max_val or start > end:
            raise ValidationError(
                f"Cron {name} value '{part}' out of bounds [{min_val}-{max_val}]."
            )
        values.update(range(start, end + 1, step))
    return frozenset(values)


@dataclass(frozen=True, slots=True)
class CronSchedule:
    """Parsed 5-field cron expression (minute hour dom month dow)."""

    expression: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]  # 0=Sunday .. 6=Saturday

    @classmethod
    def parse(cls, expression: str) -> CronSchedule:
        parts = (expression or "").strip().split()
        if len(parts) != 5:
            raise ValidationError("Cron expression must have exactly 5 fields.")
        return cls(
            expression=" ".join(parts),
            minutes=_parse_field(parts[0], 0, 59, "minute"),
            hours=_parse_field(parts[1], 0, 23, "hour"),
            days_of_month=_parse_field(parts[2], 1, 31, "day_of_month"),
            months=_parse_field(parts[3], 1, 12, "month"),
            days_of_week=_parse_field(parts[4], 0, 6, "day_of_week"),
        )

    def matches(self, dt: datetime) -> bool:
        dt_utc = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        # Python weekday(): Mon=0..Sun=6 -> cron Sun=0..Sat=6
        cron_dow = (dt_utc.weekday() + 1) % 7
        return (
            dt_utc.minute in self.minutes
            and dt_utc.hour in self.hours
            and dt_utc.day in self.days_of_month
            and dt_utc.month in self.months
            and cron_dow in self.days_of_week
        )

    def next_run(self, after: datetime, *, max_search_minutes: int = 525600) -> datetime:
        cursor = (
            after.replace(tzinfo=UTC) if after.tzinfo is None else after.astimezone(UTC)
        ).replace(second=0, microsecond=0) + timedelta(minutes=1)
        for _ in range(max_search_minutes):
            if self.matches(cursor):
                return cursor
            cursor += timedelta(minutes=1)
        raise ValidationError(
            f"No matching run found within search horizon for '{self.expression}'."
        )
