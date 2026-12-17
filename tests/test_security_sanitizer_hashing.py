"""Tests for XSS sanitization, upload validation, and password hashing."""

from __future__ import annotations

import pytest

from truthlens.monitoring.exceptions import ValidationError
from truthlens.security.hashing import (
    constant_time_equals,
    generate_secure_token,
    hash_password,
    sha256_hexdigest,
    verify_password,
)
from truthlens.security.sanitizer import (
    escape_html,
    sanitize_plain_text,
    strip_dangerous_html,
    validate_upload_filename,
)


@pytest.mark.security
def test_strip_dangerous_html_removes_scripts_and_tags() -> None:
    dirty = '<p>Hello <b>World</b><script>alert("xss")</script></p>'
    assert strip_dangerous_html(dirty) == "Hello World"
    assert escape_html('<img onerror="x">') == "&lt;img onerror=&quot;x&quot;&gt;"
    assert sanitize_plain_text("  <b>Test</b>   article  ", max_length=12) == "Test article"


@pytest.mark.security
def test_validate_upload_filename_enforces_extensions_and_sanitizes_path() -> None:
    sanitized = validate_upload_filename("../../my report (1).csv", {".csv", ".json"})
    assert sanitized == "my_report_1_.csv"
    with pytest.raises(ValidationError):
        validate_upload_filename("payload.exe", {".csv", ".json"})
    with pytest.raises(ValidationError):
        validate_upload_filename("", {".csv"})


def test_password_hashing_and_tokens() -> None:
    pw_hash = hash_password("StrongPass!2026")
    assert pw_hash != "StrongPass!2026"
    assert verify_password("StrongPass!2026", pw_hash) is True
    assert verify_password("WrongPass", pw_hash) is False
    assert len(generate_secure_token(16)) >= 16
    assert len(sha256_hexdigest("truthlens")) == 64
    assert constant_time_equals("abc", "abc") is True
    assert constant_time_equals("abc", "abd") is False
