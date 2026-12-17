"""Tests for the TruthLens LOC reporting utility."""

from __future__ import annotations

from pathlib import Path

from scripts.loc_report import classify_file, count_meaningful_lines, generate_report


def test_count_meaningful_lines_ignores_blanks_and_python_comments(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "# comment\n\nx = 1\n   # indented comment\ny = 2\n",
        encoding="utf-8",
    )
    assert count_meaningful_lines(sample) == 2


def test_classify_file_buckets() -> None:
    assert classify_file(Path("truthlens/config/settings.py")) == "source"
    assert classify_file(Path("tests/test_auth.py")) == "tests"
    assert classify_file(Path("migrations/versions/001.py")) == "migrations"
    assert classify_file(Path("scripts/loc_report.py")) == "scripts"
    assert classify_file(Path("README.md")) == "docs"
    assert classify_file(Path(".venv/lib/site.py")) is None


def test_generate_report_has_expected_keys() -> None:
    report = generate_report()
    assert set(report.keys()) == {"source", "tests", "migrations", "scripts", "docs", "total"}
    assert report["total"]["loc"] >= report["source"]["loc"]
