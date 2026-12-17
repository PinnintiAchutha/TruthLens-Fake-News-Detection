"""Unit tests for Phase 72 API pagination, cursor codec, and envelopes."""

from __future__ import annotations

import pytest

from truthlens.api.pagination import (
    decode_cursor,
    encode_cursor,
    paginated_envelope,
    parse_pagination_args,
)
from truthlens.monitoring.exceptions import ValidationError


def test_pagination_parser_cursor_and_envelope() -> None:
    pq = parse_pagination_args(
        {"page": "2", "per_page": "25", "sort_by": "id", "sort_dir": "asc"},
        allowed_sorts=("created_at", "id"),
    )
    assert pq.page == 2 and pq.per_page == 25 and pq.sort_dir == "asc"

    cur = encode_cursor(99, "2026-06-15T00:00:00Z")
    assert decode_cursor(cur) == (99, "2026-06-15T00:00:00Z")

    env = paginated_envelope(items=[1, 2], total=55, page=2, per_page=25, next_cursor=cur)
    assert env["meta"]["total_pages"] == 3
    assert env["meta"]["has_next"] is True
    assert env["meta"]["has_prev"] is True

    with pytest.raises(ValidationError):
        parse_pagination_args({"per_page": 999})
    with pytest.raises(ValidationError):
        decode_cursor("not-valid-b64!")
