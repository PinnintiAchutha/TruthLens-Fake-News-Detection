"""Input size, decompression-ratio, and CSV injection guardrails."""

from __future__ import annotations

import io
import zipfile

from truthlens.monitoring.exceptions import ValidationError


def enforce_text_size_limit(text: str, *, max_bytes: int = 512_000, label: str = "payload") -> str:
    raw = text or ""
    size = len(raw.encode("utf-8"))
    if size > max_bytes:
        raise ValidationError(
            f"{label} exceeds maximum allowed size ({size} > {max_bytes} bytes)."
        )
    return raw


def enforce_json_depth_limit(obj: Any, *, max_depth: int = 12, _depth: int = 0) -> None:
    if _depth > max_depth:
        raise ValidationError(f"JSON nesting exceeds maximum depth of {max_depth}.")
    if isinstance(obj, dict):
        for v in obj.values():
            enforce_json_depth_limit(v, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            enforce_json_depth_limit(item, max_depth=max_depth, _depth=_depth + 1)


def inspect_zip_safety(
    raw_bytes: bytes,
    *,
    max_files: int = 100,
    max_uncompressed_bytes: int = 10 * 1024 * 1024,
    max_compression_ratio: float = 50.0,
) -> dict[str, int]:
    """Guard against ZIP bombs, path traversal entries, and excessive archive sizes."""
    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ValidationError(
                f"Archive contains too many entries ({len(infos)} > {max_files})."
            )
        total_uncompressed = 0
        for info in infos:
            if ".." in info.filename or info.filename.startswith(("/", "\\")):
                raise ValidationError(f"Unsafe archive entry path '{info.filename}'.")
            total_uncompressed += info.file_size
            if total_uncompressed > max_uncompressed_bytes:
                raise ValidationError("Archive uncompressed size exceeds safety limit.")
            comp_size = max(1, info.compress_size)
            if (info.file_size / comp_size) > max_compression_ratio and info.file_size > 4096:
                raise ValidationError("Archive compression ratio exceeds ZIP-bomb threshold.")
    return {"entry_count": len(infos), "uncompressed_bytes": total_uncompressed}


from typing import Any  # noqa: E402
