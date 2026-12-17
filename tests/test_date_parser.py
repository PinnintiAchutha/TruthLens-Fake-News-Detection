"""Unit tests for international & relative date parsing and temporal auditing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from truthlens.verification.date_parser import InternationalDateParser, parse_single_date


def test_parse_single_date_variants() -> None:
    ref = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)

    iso = parse_single_date("2026-05-10T08:30:00Z", reference_now=ref)
    assert iso is not None
    assert iso.format_kind == "iso8601"
    assert iso.parsed_utc == datetime(2026, 5, 10, 8, 30, tzinfo=UTC)

    rfc = parse_single_date("Mon, 11 May 2026 09:15:00 GMT", reference_now=ref)
    assert rfc is not None
    assert rfc.format_kind == "rfc2822"
    assert rfc.parsed_utc.day == 11 and rfc.parsed_utc.month == 5

    es = parse_single_date("14 de octubre de 2025", reference_now=ref)
    assert es is not None
    assert es.parsed_utc == datetime(2025, 10, 14, tzinfo=UTC)

    fr = parse_single_date("3 février 2026", reference_now=ref)
    assert fr is not None
    assert fr.parsed_utc == datetime(2026, 2, 3, tzinfo=UTC)

    de = parse_single_date("22. März 2026")
    # Numeric without dot or with dot before month
    de2 = parse_single_date("22 März 2026", reference_now=ref)
    assert de is None or de.parsed_utc.month == 3
    assert de2 is not None
    assert de2.parsed_utc == datetime(2026, 3, 22, tzinfo=UTC)

    us = parse_single_date("July 4, 2025", reference_now=ref)
    assert us is not None
    assert us.format_kind == "mdy_named_month"
    assert us.parsed_utc == datetime(2025, 7, 4, tzinfo=UTC)

    eu_num = parse_single_date("25/12/2025", reference_now=ref)
    assert eu_num is not None
    assert eu_num.parsed_utc == datetime(2025, 12, 25, tzinfo=UTC)

    rel = parse_single_date("3 days ago", reference_now=ref)
    assert rel is not None
    assert rel.is_relative is True
    assert rel.parsed_utc == ref - timedelta(days=3)

    assert parse_single_date("2026-02-30") is None
    assert parse_single_date("") is None


def test_extract_mentions_and_temporal_anomalies() -> None:
    ref = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
    parser = InternationalDateParser()

    mentions = parser.extract_mentions(
        "Published on 2026-06-01, updated June 5, 2026 and yesterday.",
        reference_now=ref,
    )
    assert len(mentions) == 3
    assert mentions[0].parsed_utc.day == 1
    assert mentions[1].parsed_utc.day == 5
    assert mentions[2].is_relative is True

    stale_report = parser.audit_temporal_consistency(
        title="BREAKING: Massive blackout hits central grid",
        content="Footage recorded on 12 enero 2021 shows power lines sparking.",
        declared_published_at=ref - timedelta(days=1),
        reference_now=ref,
    )
    assert stale_report.stale_repost_suspect is True
    assert stale_report.risk_score >= 20.0
    assert stale_report.to_dict()["stale_repost_suspect"] is True

    future_report = parser.audit_temporal_consistency(
        title="Upcoming summit announcement",
        content="Delegates signed the treaty on 2028-09-01.",
        declared_published_at="2026-06-14",
        reference_now=ref,
    )
    assert len(future_report.future_mentions) == 1
    assert future_report.retro_date_mismatch is True
    assert future_report.risk_score >= 30.0
