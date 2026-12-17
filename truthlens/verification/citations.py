"""Deterministic claim, quotation, statistic, and citation attribution extractor."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

_QUOTE_RE = re.compile(r'["“]([^"”]{12,400})["”]')
_DOI_RE = re.compile(r"\b10\.\d{4,9}/[-._;()/:A-Za-z0-9]+\b")
_ISBN_RE = re.compile(
    r"\b(?:ISBN(?:-1[03])?:?\s*)?(?:97[89][-\s]?)?\d{1,5}[-\s]?\d{1,7}[-\s]?\d{1,7}[-\s]?[\dX]\b"
)
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)
_STATISTIC_RE = re.compile(
    r"\b\d+(?:\.\d+)?(?:\s*%|\s+(?:percent|million|billion|trillion|thousand)\b)",
    re.IGNORECASE,
)

ANONYMOUS_HEDGING_PHRASES: tuple[str, ...] = (
    "sources say",
    "anonymous sources",
    "people familiar with the matter",
    "unnamed officials",
    "rumor has it",
    "many people are saying",
    "insiders claim",
    "reportedly leaked",
    "unconfirmed reports",
    "word on the street",
    "some experts claim",
)

ATTRIBUTION_VERBS: tuple[str, ...] = (
    "according to",
    "cited by",
    "published in",
    "reported by",
    "confirmed by",
    "stated in",
    "released by",
    "data from",
    "study by",
    "report from",
)

OFFICIAL_INSTITUTION_SUFFIXES: tuple[str, ...] = (
    ".gov",
    ".edu",
    ".int",
    ".ac.uk",
    ".org",
)


@dataclass(frozen=True, slots=True)
class CitationReference:
    """Extracted primary or secondary source reference."""

    kind: str  # url | doi | isbn | named_attribution
    value: str
    domain: str | None = None
    is_official_tld: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "domain": self.domain,
            "is_official_tld": self.is_official_tld,
        }


@dataclass(slots=True)
class CitationAuditReport:
    """Structured attribution, quote, statistic, and hedging analysis."""

    quotes: list[str] = field(default_factory=list)
    citations: list[CitationReference] = field(default_factory=list)
    statistics: list[str] = field(default_factory=list)
    anonymous_hedges: list[str] = field(default_factory=list)
    named_attributions: list[str] = field(default_factory=list)
    unattributed_statistics_count: int = 0
    attribution_ratio: float = 0.0
    credibility_bonus: float = 0.0
    risk_score: float = 0.0
    findings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "quotes_count": len(self.quotes),
            "citations_count": len(self.citations),
            "citations": [c.to_dict() for c in self.citations],
            "statistics_count": len(self.statistics),
            "anonymous_hedges": list(self.anonymous_hedges),
            "named_attributions": list(self.named_attributions),
            "unattributed_statistics_count": self.unattributed_statistics_count,
            "attribution_ratio": round(self.attribution_ratio, 3),
            "credibility_bonus": round(self.credibility_bonus, 2),
            "risk_score": round(self.risk_score, 2),
            "findings": list(self.findings),
        }


def _extract_sentences(text: str) -> list[str]:
    parts = re.split(r"(?<=[.!?])\s+", (text or "").strip())
    return [p.strip() for p in parts if p.strip()]


def _extract_domain(url: str) -> str | None:
    try:
        host = (urlparse(url).hostname or "").lower()
        return host or None
    except ValueError:
        return None


def _is_official_domain(domain: str | None) -> bool:
    if not domain:
        return False
    return any(domain.endswith(suffix) for suffix in OFFICIAL_INSTITUTION_SUFFIXES)


class CitationAttributionExtractor:
    """Extracts quotations, DOIs, URLs, statistics, and anonymous-source hedging."""

    def analyze(self, text: str) -> CitationAuditReport:
        body = (text or "").strip()
        report = CitationAuditReport()
        if not body:
            return report

        report.quotes = [m.group(1).strip() for m in _QUOTE_RE.finditer(body)]

        seen_refs: set[tuple[str, str]] = set()
        for url_m in _URL_RE.finditer(body):
            url = url_m.group(0).rstrip(".,;:")
            dom = _extract_domain(url)
            key = ("url", url)
            if key not in seen_refs:
                seen_refs.add(key)
                report.citations.append(
                    CitationReference(
                        kind="url",
                        value=url,
                        domain=dom,
                        is_official_tld=_is_official_domain(dom),
                    )
                )

        for doi_m in _DOI_RE.finditer(body):
            doi = doi_m.group(0).rstrip(".,;:")
            key = ("doi", doi)
            if key not in seen_refs:
                seen_refs.add(key)
                report.citations.append(
                    CitationReference(
                        kind="doi",
                        value=doi,
                        domain="doi.org",
                        is_official_tld=True,
                    )
                )

        for isbn_m in _ISBN_RE.finditer(body):
            raw_isbn = isbn_m.group(0).strip()
            digits_only = re.sub(r"[^0-9X]", "", raw_isbn.upper())
            if len(digits_only) in {10, 13}:
                key = ("isbn", digits_only)
                if key not in seen_refs:
                    seen_refs.add(key)
                    report.citations.append(
                        CitationReference(kind="isbn", value=digits_only)
                    )

        lower_body = body.lower()
        for phrase in ANONYMOUS_HEDGING_PHRASES:
            if phrase in lower_body:
                report.anonymous_hedges.append(phrase)

        sentences = _extract_sentences(body)
        attributed_sentences = 0
        for sent in sentences:
            low_sent = sent.lower()
            has_attr = any(verb in low_sent for verb in ATTRIBUTION_VERBS)
            has_ref = bool(
                _URL_RE.search(sent) or _DOI_RE.search(sent) or _QUOTE_RE.search(sent)
            )
            if has_attr:
                report.named_attributions.append(sent[:180])
            if has_attr or has_ref:
                attributed_sentences += 1

            stats_in_sent = _STATISTIC_RE.findall(sent)
            if stats_in_sent:
                report.statistics.extend(stats_in_sent)
                if not (has_attr or has_ref):
                    report.unattributed_statistics_count += len(stats_in_sent)

        total_claims = max(1, len(sentences))
        report.attribution_ratio = min(1.0, attributed_sentences / total_claims)

        risk = 0.0
        bonus = 0.0

        if report.anonymous_hedges:
            risk += min(28.0, 9.0 * len(report.anonymous_hedges))
            report.findings.append(
                f"Detected {len(report.anonymous_hedges)} anonymous/vague hedging phrase(s)."
            )

        if report.unattributed_statistics_count > 0:
            risk += min(22.0, 7.0 * report.unattributed_statistics_count)
            report.findings.append(
                f"{report.unattributed_statistics_count} numeric statistic(s) lack attribution."
            )

        official_count = sum(1 for c in report.citations if c.is_official_tld)
        if official_count > 0:
            bonus += min(18.0, 6.0 * official_count)
            report.findings.append(
                f"Found {official_count} primary/official citation reference(s) (DOI/gov/edu)."
            )
        elif report.citations:
            bonus += min(10.0, 3.0 * len(report.citations))

        if report.named_attributions and not report.anonymous_hedges:
            bonus += min(8.0, 2.5 * len(report.named_attributions))

        if len(sentences) >= 4 and not report.citations and not report.named_attributions:
            risk += 12.0
            report.findings.append(
                "Multi-sentence article contains zero citations or named attributions."
            )

        report.credibility_bonus = round(bonus, 2)
        report.risk_score = round(min(50.0, risk), 2)
        return report
