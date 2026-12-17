"""Deterministic request payload validators for REST API endpoints."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from truthlens.monitoring.exceptions import ValidationError
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import validate_url_structure


@dataclass(frozen=True, slots=True)
class VerifyTextRequest:
    """Validated payload for text article verification."""

    title: str
    content: str
    author: str | None
    source_domain: str | None
    policy_slug: str | None


@dataclass(frozen=True, slots=True)
class VerifyURLRequest:
    """Validated payload for URL article verification."""

    url: str
    policy_slug: str | None


def validate_verify_text_payload(payload: dict[str, Any]) -> VerifyTextRequest:
    if not isinstance(payload, dict):
        raise ValidationError("Payload must be a JSON object.")
    title = sanitize_plain_text(str(payload.get("title") or ""), max_length=300).strip()
    content = sanitize_plain_text(str(payload.get("content") or ""), max_length=50000).strip()
    if len(title) < 4:
        raise ValidationError("Article title must be at least 4 characters.")
    if len(content) < 20:
        raise ValidationError("Article content must be at least 20 characters.")

    author_raw = payload.get("author")
    author = sanitize_plain_text(str(author_raw), max_length=120).strip() if author_raw else None

    dom_raw = payload.get("source_domain")
    dom = sanitize_plain_text(str(dom_raw), max_length=255).lower().strip() if dom_raw else None

    pol_raw = payload.get("policy_slug")
    pol = sanitize_plain_text(str(pol_raw), max_length=80).lower().strip() if pol_raw else None

    return VerifyTextRequest(
        title=title,
        content=content,
        author=author or None,
        source_domain=dom or None,
        policy_slug=pol or None,
    )


def validate_verify_url_payload(payload: dict[str, Any]) -> VerifyURLRequest:
    if not isinstance(payload, dict):
        raise ValidationError("Payload must be a JSON object.")
    raw_url = str(payload.get("url") or "").strip()
    validated = validate_url_structure(raw_url)
    pol_raw = payload.get("policy_slug")
    pol = sanitize_plain_text(str(pol_raw), max_length=80).lower().strip() if pol_raw else None
    return VerifyURLRequest(url=validated.normalized_url, policy_slug=pol or None)


def validate_required_fields(
    payload: dict[str, Any], required: tuple[str, ...]
) -> dict[str, Any]:
    missing = [
        f
        for f in required
        if f not in payload or payload[f] is None or str(payload[f]).strip() == ""
    ]
    if missing:
        raise ValidationError(f"Missing required field(s): {', '.join(missing)}.")
    return payload
