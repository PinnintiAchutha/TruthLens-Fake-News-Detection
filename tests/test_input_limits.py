"""Unit tests for Phase 77 payload size, JSON depth, and ZIP safety limits."""

from __future__ import annotations

import io
import zipfile

import pytest

from truthlens.monitoring.exceptions import ValidationError
from truthlens.security.input_limits import (
    enforce_json_depth_limit,
    enforce_text_size_limit,
    inspect_zip_safety,
)


def test_input_limits_and_zip_guards() -> None:
    assert enforce_text_size_limit("hello", max_bytes=10) == "hello"
    with pytest.raises(ValidationError):
        enforce_text_size_limit("x" * 20, max_bytes=10)

    enforce_json_depth_limit({"a": [1, {"b": 2}]}, max_depth=5)
    nested: dict = {}
    cur = nested
    for _ in range(15):
        cur["k"] = {}
        cur = cur["k"]
    with pytest.raises(ValidationError):
        enforce_json_depth_limit(nested, max_depth=10)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("safe.txt", "clean content")
    assert inspect_zip_safety(buf.getvalue())["entry_count"] == 1

    bad_buf = io.BytesIO()
    with zipfile.ZipFile(bad_buf, "w") as zf:
        zf.writestr("../escape.txt", "bad")
    with pytest.raises(ValidationError):
        inspect_zip_safety(bad_buf.getvalue())
