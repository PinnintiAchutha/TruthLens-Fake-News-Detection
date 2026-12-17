"""XSS sanitization, text cleanup, and safe upload filename validation."""

from __future__ import annotations

import html
import re
from pathlib import Path

from truthlens.monitoring.exceptions import ValidationError

_SCRIPT_BLOCK_RE = re.compile(
    r"<\s*(script|style|iframe|object|embed)\b[^>]*>.*?<\s*/\s*\1\s*>",
    re.I | re.S,
)
_TAG_RE = re.compile(r"<[^>]+>")
_WHITESPACE_RE = re.compile(r"\s+")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def strip_dangerous_html(raw_text: str) -> str:
    """Remove script/style/iframe blocks and HTML tags, returning clean plain text."""
    if not raw_text:
        return ""
    cleaned = _SCRIPT_BLOCK_RE.sub(" ", raw_text)
    cleaned = _TAG_RE.sub(" ", cleaned)
    cleaned = html.unescape(cleaned)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def escape_html(value: str) -> str:
    """Escape HTML special characters for safe output outside Jinja autoescape."""
    return html.escape(value or "", quote=True)


def sanitize_plain_text(value: str | None, *, max_length: int | None = None) -> str:
    """Strip HTML tags, normalize whitespace, and enforce an optional max length."""
    cleaned = strip_dangerous_html(value or "")
    if max_length is not None and len(cleaned) > max_length:
        return cleaned[:max_length].strip()
    return cleaned


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: str | None) -> str:
    """Neutralize spreadsheet formula injection by prefixing risky leading characters."""
    text = str(value or "")
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def validate_upload_filename(filename: str, allowed_extensions: set[str]) -> str:
    """Validate and sanitize an uploaded filename against an extension allowlist."""
    if not filename or not filename.strip():
        raise ValidationError("Uploaded file must have a valid filename.")

    base_name = Path(filename).name
    safe_name = _SAFE_FILENAME_RE.sub("_", base_name).strip("._")
    if not safe_name:
        raise ValidationError("Filename contains no valid characters.")

    suffix = Path(safe_name).suffix.lower()
    normalized_allowed = {
        ext.lower() if ext.startswith(".") else f".{ext.lower()}" for ext in allowed_extensions
    }
    if suffix not in normalized_allowed:
        raise ValidationError(
            f"Unsupported file extension '{suffix}'. Allowed: {sorted(normalized_allowed)}"
        )
    return safe_name
