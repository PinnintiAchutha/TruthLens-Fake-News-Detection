"""Unit tests for Phase 73 API schema validators."""

from __future__ import annotations

import pytest

from truthlens.api.schemas import (
    validate_required_fields,
    validate_verify_text_payload,
    validate_verify_url_payload,
)
from truthlens.monitoring.exceptions import ValidationError


def test_api_schema_validators() -> None:
    req = validate_verify_text_payload(
        {
            "title": "<b>Budget</b> Vote Passes",
            "content": "Lawmakers voted to approve municipal funding for regional rail lines.",
            "author": "Jane Doe",
            "source_domain": "Reuters.com",
        }
    )
    assert req.title == "Budget Vote Passes"
    assert req.source_domain == "reuters.com"

    url_req = validate_verify_url_payload({"url": "https://reuters.com/world/item"})
    assert url_req.url == "https://reuters.com/world/item"

    assert validate_required_fields({"a": 1, "b": "ok"}, ("a", "b"))["a"] == 1

    with pytest.raises(ValidationError):
        validate_verify_text_payload({"title": "ab", "content": "short"})
    with pytest.raises(ValidationError):
        validate_required_fields({"a": ""}, ("a", "b"))
