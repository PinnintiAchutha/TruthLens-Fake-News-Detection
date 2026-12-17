"""Streaming CSV generator with deterministic spreadsheet formula-injection protection."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable, Iterator
from typing import Any

from truthlens.security.sanitizer import sanitize_csv_cell


def stream_sanitized_csv(
    *,
    headers: list[str],
    rows: Iterable[list[Any]],
) -> Iterator[str]:
    """Yield sanitized CSV lines incrementally without buffering entire export in memory."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")

    writer.writerow([sanitize_csv_cell(h) for h in headers])
    yield buf.getvalue()
    buf.seek(0)
    buf.truncate(0)

    for row in rows:
        writer.writerow([sanitize_csv_cell(cell) for cell in row])
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)


def render_sanitized_csv_text(
    *,
    headers: list[str],
    rows: Iterable[list[Any]],
) -> str:
    return "".join(stream_sanitized_csv(headers=headers, rows=rows))
