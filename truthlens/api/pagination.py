"""Standardized API pagination, sorting, and response envelope helpers."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from truthlens.monitoring.exceptions import ValidationError


@dataclass(frozen=True, slots=True)
class PaginationQuery:
    """Validated page/per_page/sort parameters for API list endpoints."""

    page: int = 1
    per_page: int = 20
    sort_by: str = "created_at"
    sort_dir: str = "desc"


def parse_pagination_args(
    args: dict[str, Any],
    *,
    allowed_sorts: tuple[str, ...] = ("created_at", "id"),
    max_per_page: int = 100,
) -> PaginationQuery:
    """Parse and validate query string pagination and sort parameters."""
    try:
        page = int(args.get("page", 1))
        per_page = int(args.get("per_page", 20))
    except (TypeError, ValueError) as exc:
        raise ValidationError("page and per_page must be integers.") from exc

    if page < 1:
        raise ValidationError("page must be >= 1.")
    if not (1 <= per_page <= max_per_page):
        raise ValidationError(f"per_page must be between 1 and {max_per_page}.")

    sort_by = str(args.get("sort_by", allowed_sorts[0])).strip()
    if sort_by not in allowed_sorts:
        raise ValidationError(f"sort_by must be one of {list(allowed_sorts)}.")

    sort_dir = str(args.get("sort_dir", "desc")).strip().lower()
    if sort_dir not in {"asc", "desc"}:
        raise ValidationError("sort_dir must be 'asc' or 'desc'.")

    return PaginationQuery(
        page=page,
        per_page=per_page,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )


def encode_cursor(last_id: int, sort_value: str) -> str:
    payload = json.dumps({"id": last_id, "v": sort_value}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decode_cursor(token: str) -> tuple[int, str]:
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return int(obj["id"]), str(obj["v"])
    except Exception as exc:  # noqa: BLE001
        raise ValidationError("Invalid pagination cursor token.") from exc


def paginated_envelope(
    *,
    items: list[Any],
    total: int,
    page: int,
    per_page: int,
    next_cursor: str | None = None,
) -> dict[str, Any]:
    total_pages = max(1, (total + per_page - 1) // per_page) if total > 0 else 1
    return {
        "items": items,
        "meta": {
            "total": total,
            "page": page,
            "per_page": per_page,
            "total_pages": total_pages,
            "has_next": page < total_pages,
            "has_prev": page > 1,
            "next_cursor": next_cursor,
        },
    }
