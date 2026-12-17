"""Accurate Lines of Code (LOC) reporter for TruthLens.

Counts non-empty, meaningful lines separated into:
- source (Python, HTML, CSS, JS in truthlens/ and run.py)
- tests (tests/)
- migrations (migrations/)
- scripts (scripts/)
- docs (Markdown files)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "htmlcov",
    "node_modules",
    "instance",
    "backups",
    "reports_output",
    "logs",
}


def count_meaningful_lines(path: Path) -> int:
    """Count non-blank lines (and for .py, exclude pure # comment lines)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return 0

    count = 0
    is_python = path.suffix == ".py"
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if is_python and stripped.startswith("#"):
            continue
        count += 1
    return count


def classify_file(rel_path: Path) -> str | None:
    """Classify a workspace-relative path into a LOC bucket."""
    parts = rel_path.parts
    if any(part in EXCLUDED_DIRS for part in parts):
        return None

    suffix = rel_path.suffix.lower()
    top = parts[0] if parts else ""

    if top == "tests" and suffix == ".py":
        return "tests"
    if top == "migrations" and suffix in {".py", ".mako"}:
        return "migrations"
    if top == "scripts" and suffix == ".py":
        return "scripts"
    if suffix == ".md":
        return "docs"
    if (top == "truthlens" or rel_path.name == "run.py") and suffix in {
        ".py",
        ".html",
        ".css",
        ".js",
    }:
        return "source"
    return None


def generate_report(root: Path = ROOT) -> dict[str, dict[str, int]]:
    """Walk the project tree and aggregate LOC and file counts by category."""
    totals: dict[str, dict[str, int]] = {
        "source": {"files": 0, "loc": 0},
        "tests": {"files": 0, "loc": 0},
        "migrations": {"files": 0, "loc": 0},
        "scripts": {"files": 0, "loc": 0},
        "docs": {"files": 0, "loc": 0},
    }

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        bucket = classify_file(rel)
        if bucket is None:
            continue
        totals[bucket]["files"] += 1
        totals[bucket]["loc"] += count_meaningful_lines(path)

    all_files = sum(v["files"] for v in totals.values())
    all_loc = sum(v["loc"] for v in totals.values())
    totals["total"] = {"files": all_files, "loc": all_loc}
    return totals


def main() -> int:
    report = generate_report()
    if "--json" in sys.argv:
        print(json.dumps(report, indent=2))
        return 0

    print("TruthLens Meaningful LOC Report")
    print("=" * 42)
    for bucket in ("source", "tests", "migrations", "scripts", "docs", "total"):
        entry = report[bucket]
        print(f"{bucket:<12} | files: {entry['files']:>4} | loc: {entry['loc']:>6}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
