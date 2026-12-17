"""Deterministic international & relative date parser and temporal anomaly detector."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

MONTH_NAMES: dict[str, int] = {
    # English
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
    # Spanish
    "ene": 1,
    "enero": 1,
    "febrero": 2,
    "marzo": 3,
    "abr": 4,
    "abril": 4,
    "mayo": 5,
    "junio": 6,
    "julio": 7,
    "ago": 8,
    "agosto": 8,
    "septiembre": 9,
    "octubre": 10,
    "noviembre": 11,
    "dic": 12,
    "diciembre": 12,
    # French
    "janvier": 1,
    "fevrier": 2,
    "février": 2,
    "mars": 3,
    "avril": 4,
    "mai": 5,
    "juin": 6,
    "juillet": 7,
    "aout": 8,
    "août": 8,
    "septembre": 9,
    "octobre": 10,
    "novembre": 11,
    "decembre": 12,
    "décembre": 12,
    # German
    "januar": 1,
    "februar": 2,
    "maerz": 3,
    "märz": 3,
    "juni": 6,
    "juli": 7,
    "oktober": 10,
    "dez": 12,
    "dezember": 12,
}

_ISO_DATE_RE = re.compile(
    r"\b(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:[T\s](\d{1,2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:?\d{2})?)?\b"
)
_DMY_MONTH_RE = re.compile(
    r"\b(\d{1,2})(?:st|nd|rd|th)?(?:\s+de|\s+of)?\s+([A-Za-zÀ-ÿ]+)\.?(?:\s+de)?\s*,?\s*(\d{4})\b",
    re.IGNORECASE,
)
_MDY_MONTH_RE = re.compile(
    r"\b([A-Za-zÀ-ÿ]+)\.?\s+(\d{1,2})(?:st|nd|rd|th)?\s*,\s*(\d{4})\b",
    re.IGNORECASE,
)
_NUMERIC_SLASH_RE = re.compile(r"\b(\d{1,2})([/-])(\d{1,2})\2(\d{4})\b")
_RELATIVE_RE = re.compile(
    r"\b(?:(\d{1,3})\s+(minute|minutes|min|mins|hour|hours|hr|hrs|day|days|week|weeks|month|months|year|years)\s+ago|"
    r"(yesterday|today|just now))\b",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ParsedDateMention:
    """Single date mention extracted deterministically from text or metadata."""

    raw_text: str
    parsed_utc: datetime
    format_kind: str
    confidence: float
    is_relative: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_text": self.raw_text,
            "parsed_utc": self.parsed_utc.isoformat(),
            "format_kind": self.format_kind,
            "confidence": round(self.confidence, 2),
            "is_relative": self.is_relative,
        }


@dataclass(slots=True)
class TemporalAuditReport:
    """Deterministic temporal consistency and staleness report."""

    mentions: list[ParsedDateMention] = field(default_factory=list)
    declared_published_at: datetime | None = None
    earliest_mention: datetime | None = None
    latest_mention: datetime | None = None
    future_mentions: list[ParsedDateMention] = field(default_factory=list)
    stale_repost_suspect: bool = False
    retro_date_mismatch: bool = False
    anomalies: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "mentions_count": len(self.mentions),
            "mentions": [m.to_dict() for m in self.mentions],
            "declared_published_at": (
                self.declared_published_at.isoformat() if self.declared_published_at else None
            ),
            "earliest_mention": (
                self.earliest_mention.isoformat() if self.earliest_mention else None
            ),
            "latest_mention": (self.latest_mention.isoformat() if self.latest_mention else None),
            "future_mentions_count": len(self.future_mentions),
            "stale_repost_suspect": self.stale_repost_suspect,
            "retro_date_mismatch": self.retro_date_mismatch,
            "anomalies": list(self.anomalies),
            "risk_score": round(self.risk_score, 2),
        }


def _safe_datetime(
    year: int,
    month: int,
    day: int,
    hour: int = 0,
    minute: int = 0,
    second: int = 0,
) -> datetime | None:
    if not (1900 <= year <= 2100):
        return None
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return None


def parse_single_date(
    raw: str,
    *,
    reference_now: datetime | None = None,
    prefer_day_first: bool = True,
) -> ParsedDateMention | None:
    """Parse a date across ISO, RFC-2822, multilingual, numeric, and relative forms."""
    text = (raw or "").strip()
    if not text:
        return None

    now = (reference_now or datetime.now(UTC)).astimezone(UTC)

    # 1. ISO-8601
    iso_m = _ISO_DATE_RE.search(text)
    if iso_m:
        yr, mo, dy = int(iso_m.group(1)), int(iso_m.group(2)), int(iso_m.group(3))
        hr = int(iso_m.group(4) or 0)
        mn = int(iso_m.group(5) or 0)
        sc = int(iso_m.group(6) or 0)
        dt = _safe_datetime(yr, mo, dy, hr, mn, sc)
        if dt is not None:
            return ParsedDateMention(
                raw_text=iso_m.group(0),
                parsed_utc=dt,
                format_kind="iso8601",
                confidence=0.98,
            )

    # 2. RFC-2822 email/HTTP header date
    if "," in text and any(tok in text for tok in ("GMT", "UTC", "+", "-")):
        try:
            dt = parsedate_to_datetime(text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return ParsedDateMention(
                raw_text=text,
                parsed_utc=dt.astimezone(UTC),
                format_kind="rfc2822",
                confidence=0.96,
            )
        except (TypeError, ValueError, IndexError):
            pass

    # 3. Day Month Year (multilingual)
    dmy_m = _DMY_MONTH_RE.search(text)
    if dmy_m:
        dy = int(dmy_m.group(1))
        mo_name = dmy_m.group(2).lower()
        yr = int(dmy_m.group(3))
        mo = MONTH_NAMES.get(mo_name)
        if mo is not None:
            dt = _safe_datetime(yr, mo, dy)
            if dt is not None:
                return ParsedDateMention(
                    raw_text=dmy_m.group(0),
                    parsed_utc=dt,
                    format_kind="dmy_named_month",
                    confidence=0.93,
                )

    # 4. Month Day, Year (multilingual)
    mdy_m = _MDY_MONTH_RE.search(text)
    if mdy_m:
        mo_name = mdy_m.group(1).lower()
        dy = int(mdy_m.group(2))
        yr = int(mdy_m.group(3))
        mo = MONTH_NAMES.get(mo_name)
        if mo is not None:
            dt = _safe_datetime(yr, mo, dy)
            if dt is not None:
                return ParsedDateMention(
                    raw_text=mdy_m.group(0),
                    parsed_utc=dt,
                    format_kind="mdy_named_month",
                    confidence=0.93,
                )

    # 5. Numeric DD/MM/YYYY or MM/DD/YYYY
    num_m = _NUMERIC_SLASH_RE.search(text)
    if num_m:
        first, second, yr = int(num_m.group(1)), int(num_m.group(3)), int(num_m.group(4))
        if first > 12:
            mo, dy = second, first
            conf = 0.90
        elif second > 12:
            mo, dy = first, second
            conf = 0.90
        elif prefer_day_first:
            dy, mo = first, second
            conf = 0.72
        else:
            mo, dy = first, second
            conf = 0.72
        dt = _safe_datetime(yr, mo, dy)
        if dt is not None:
            return ParsedDateMention(
                raw_text=num_m.group(0),
                parsed_utc=dt,
                format_kind="numeric_dmy_or_mdy",
                confidence=conf,
            )

    # 6. Relative expression
    rel_m = _RELATIVE_RE.search(text)
    if rel_m:
        keyword = (rel_m.group(3) or "").lower()
        if keyword == "just now":
            return ParsedDateMention(
                raw_text=rel_m.group(0),
                parsed_utc=now,
                format_kind="relative",
                confidence=0.80,
                is_relative=True,
            )
        if keyword == "today":
            return ParsedDateMention(
                raw_text=rel_m.group(0),
                parsed_utc=now.replace(hour=0, minute=0, second=0, microsecond=0),
                format_kind="relative",
                confidence=0.80,
                is_relative=True,
            )
        if keyword == "yesterday":
            return ParsedDateMention(
                raw_text=rel_m.group(0),
                parsed_utc=(now - timedelta(days=1)).replace(
                    hour=0, minute=0, second=0, microsecond=0
                ),
                format_kind="relative",
                confidence=0.82,
                is_relative=True,
            )
        qty = int(rel_m.group(1))
        unit = rel_m.group(2).lower()
        delta_map = {
            "min": timedelta(minutes=qty),
            "mins": timedelta(minutes=qty),
            "minute": timedelta(minutes=qty),
            "minutes": timedelta(minutes=qty),
            "hr": timedelta(hours=qty),
            "hrs": timedelta(hours=qty),
            "hour": timedelta(hours=qty),
            "hours": timedelta(hours=qty),
            "day": timedelta(days=qty),
            "days": timedelta(days=qty),
            "week": timedelta(weeks=qty),
            "weeks": timedelta(weeks=qty),
            "month": timedelta(days=30 * qty),
            "months": timedelta(days=30 * qty),
            "year": timedelta(days=365 * qty),
            "years": timedelta(days=365 * qty),
        }
        delta = delta_map.get(unit)
        if delta is not None:
            return ParsedDateMention(
                raw_text=rel_m.group(0),
                parsed_utc=now - delta,
                format_kind="relative",
                confidence=0.78,
                is_relative=True,
            )

    return None


class InternationalDateParser:
    """Extracts date mentions and audits temporal consistency across an article."""

    def __init__(self, *, prefer_day_first: bool = True) -> None:
        self.prefer_day_first = prefer_day_first

    def extract_mentions(
        self,
        text: str,
        *,
        reference_now: datetime | None = None,
    ) -> list[ParsedDateMention]:
        """Extract ordered unique date mentions from unstructured article text."""
        if not text:
            return []

        now = (reference_now or datetime.now(UTC)).astimezone(UTC)
        patterns = (
            _ISO_DATE_RE,
            _DMY_MONTH_RE,
            _MDY_MONTH_RE,
            _NUMERIC_SLASH_RE,
            _RELATIVE_RE,
        )
        candidates: list[tuple[int, ParsedDateMention]] = []
        seen_spans: list[tuple[int, int]] = []

        for pattern in patterns:
            for match in pattern.finditer(text):
                start, end = match.span()
                if any(s <= start < e or s < end <= e for s, e in seen_spans):
                    continue
                parsed = parse_single_date(
                    match.group(0),
                    reference_now=now,
                    prefer_day_first=self.prefer_day_first,
                )
                if parsed is not None:
                    seen_spans.append((start, end))
                    candidates.append((start, parsed))

        candidates.sort(key=lambda item: item[0])
        return [item[1] for item in candidates]

    def audit_temporal_consistency(
        self,
        *,
        title: str,
        content: str,
        declared_published_at: datetime | str | None = None,
        reference_now: datetime | None = None,
        stale_days_threshold: int = 365,
    ) -> TemporalAuditReport:
        """Analyze date mentions against declared publish date and current clock."""
        now = (reference_now or datetime.now(UTC)).astimezone(UTC)
        declared_dt: datetime | None = None
        if isinstance(declared_published_at, datetime):
            declared_dt = (
                declared_published_at.replace(tzinfo=UTC)
                if declared_published_at.tzinfo is None
                else declared_published_at.astimezone(UTC)
            )
        elif isinstance(declared_published_at, str) and declared_published_at.strip():
            parsed_decl = parse_single_date(
                declared_published_at,
                reference_now=now,
                prefer_day_first=self.prefer_day_first,
            )
            if parsed_decl is not None:
                declared_dt = parsed_decl.parsed_utc

        combined = f"{title or ''}\n{content or ''}"
        mentions = self.extract_mentions(combined, reference_now=now)
        report = TemporalAuditReport(
            mentions=mentions,
            declared_published_at=declared_dt,
        )

        if not mentions and declared_dt is None:
            return report

        all_dates = [m.parsed_utc for m in mentions]
        if all_dates:
            report.earliest_mention = min(all_dates)
            report.latest_mention = max(all_dates)

        risk = 0.0
        # Future-dated declared timestamp (>24h ahead)
        if declared_dt is not None and declared_dt > now + timedelta(days=1):
            report.anomalies.append(
                f"Declared publish date {declared_dt.date().isoformat()} is in the future."
            )
            risk += 22.0

        # Future-dated content mentions (>2 days ahead)
        for m in mentions:
            if m.parsed_utc > now + timedelta(days=2):
                report.future_mentions.append(m)
        if report.future_mentions:
            report.anomalies.append(
                f"Detected {len(report.future_mentions)} future-dated mention(s) in article text."
            )
            risk += min(25.0, 12.0 * len(report.future_mentions))

        # Breaking-news claim referencing stale years
        lower_title = (title or "").lower()
        breaking_markers = ("breaking", "just in", "urgent", "live update", "happening now")
        is_breaking_framing = any(tok in lower_title for tok in breaking_markers)
        if all_dates:
            oldest_age_days = (now - min(all_dates)).days
            newest_age_days = (now - max(all_dates)).days
            if is_breaking_framing and newest_age_days > stale_days_threshold:
                report.stale_repost_suspect = True
                report.anomalies.append(
                    "Headline uses breaking-news urgency while all referenced dates are over "
                    f"{stale_days_threshold} days old."
                )
                risk += 20.0
            elif declared_dt is not None and oldest_age_days > stale_days_threshold * 3:
                # Declared recent, body only discusses multi-year-old dates without recent context
                if (now - declared_dt).days < 30 and (declared_dt - max(all_dates)).days > 365:
                    report.stale_repost_suspect = True
                    report.anomalies.append(
                        "Article claims recent publication but only cites events over a year old."
                    )
                    risk += 16.0

        # Retro-date mismatch: body cites a date significantly AFTER declared publish date
        if declared_dt is not None:
            later_mentions = [
                m
                for m in mentions
                if not m.is_relative and (m.parsed_utc - declared_dt) > timedelta(days=30)
            ]
            if later_mentions:
                report.retro_date_mismatch = True
                report.anomalies.append(
                    "Text references events more than 30 days after the declared publish date."
                )
                risk += 18.0

        report.risk_score = min(50.0, risk)
        return report
