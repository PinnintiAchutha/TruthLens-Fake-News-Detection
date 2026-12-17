"""Deterministic archive snapshot parsing and URL provenance analyzer."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from truthlens.security.url_guard import (
    SUSPICIOUS_URL_TLDS,
    URL_SHORTENER_DOMAINS,
    extract_registered_domain,
    validate_url_structure,
)

TRACKING_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "fbclid",
        "gclid",
        "dclid",
        "mc_cid",
        "mc_eid",
        "igshid",
        "ref",
        "ref_src",
        "share",
        "spm",
    }
)

ARCHIVE_MIRROR_DOMAINS: frozenset[str] = frozenset(
    {
        "web.archive.org",
        "archive.org",
        "archive.is",
        "archive.today",
        "archive.ph",
        "archive.li",
        "archive.vn",
        "archive.md",
        "webcache.googleusercontent.com",
    }
)

_WAYBACK_PATH_RE = re.compile(r"^/web/(\d{4,14})(?:[a-z_]+)?/(https?://.+)$", re.IGNORECASE)
_ARCHIVE_TODAY_RE = re.compile(r"^/([A-Za-z0-9]{4,12})$")


@dataclass(frozen=True, slots=True)
class CanonicalURLInfo:
    """Normalized URL metadata with tracking parameters stripped."""

    original_url: str
    canonical_url: str
    canonical_hash: str
    domain: str
    stripped_tracking_params: tuple[str, ...]
    query_param_count: int
    path_depth: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_url": self.original_url,
            "canonical_url": self.canonical_url,
            "canonical_hash": self.canonical_hash,
            "domain": self.domain,
            "stripped_tracking_params": list(self.stripped_tracking_params),
            "query_param_count": self.query_param_count,
            "path_depth": self.path_depth,
        }


@dataclass(slots=True)
class ArchiveProvenanceReport:
    """Deterministic provenance audit for an article or citation URL."""

    canonical: CanonicalURLInfo
    is_archive_snapshot: bool = False
    archive_provider: str | None = None
    snapshot_timestamp: datetime | None = None
    embedded_original_url: str | None = None
    embedded_domain: str | None = None
    is_shortener: bool = False
    has_suspicious_tld: bool = False
    redirect_chain_risk: bool = False
    warnings: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical": self.canonical.to_dict(),
            "is_archive_snapshot": self.is_archive_snapshot,
            "archive_provider": self.archive_provider,
            "snapshot_timestamp": (
                self.snapshot_timestamp.isoformat() if self.snapshot_timestamp else None
            ),
            "embedded_original_url": self.embedded_original_url,
            "embedded_domain": self.embedded_domain,
            "is_shortener": self.is_shortener,
            "has_suspicious_tld": self.has_suspicious_tld,
            "redirect_chain_risk": self.redirect_chain_risk,
            "warnings": list(self.warnings),
            "risk_score": round(self.risk_score, 2),
        }


def canonicalize_url(raw_url: str) -> CanonicalURLInfo:
    """Strip tracking query parameters and normalize scheme/host/path."""
    validated = validate_url_structure(raw_url)
    parsed = urlparse(validated.normalized_url)

    kept_params: list[tuple[str, str]] = []
    stripped: list[str] = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=False):
        low_k = k.lower()
        if low_k in TRACKING_QUERY_PARAMS or low_k.startswith("utm_"):
            stripped.append(k)
        else:
            kept_params.append((k, v))

    kept_params.sort(key=lambda pair: (pair[0], pair[1]))
    clean_query = urlencode(kept_params)
    clean_path = parsed.path.rstrip("/") or "/"
    clean_netloc = validated.domain
    if parsed.port and not (
        (parsed.scheme == "http" and parsed.port == 80)
        or (parsed.scheme == "https" and parsed.port == 443)
    ):
        clean_netloc = f"{clean_netloc}:{parsed.port}"

    canonical_url = urlunparse(
        (parsed.scheme, clean_netloc, clean_path, "", clean_query, "")
    )
    canonical_hash = hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()
    path_depth = len([seg for seg in clean_path.split("/") if seg])

    return CanonicalURLInfo(
        original_url=raw_url,
        canonical_url=canonical_url,
        canonical_hash=canonical_hash,
        domain=validated.domain,
        stripped_tracking_params=tuple(sorted(set(stripped))),
        query_param_count=len(kept_params),
        path_depth=path_depth,
    )


def _parse_wayback_timestamp(digits: str) -> datetime | None:
    padded = (digits + "0101000000")[:14]
    try:
        return datetime.strptime(padded, "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    except ValueError:
        return None


class ArchiveProvenanceAnalyzer:
    """Inspects URL provenance, archive mirrors, redirect wrappers, and date alignment."""

    def analyze(
        self,
        raw_url: str,
        *,
        claimed_published_at: datetime | None = None,
    ) -> ArchiveProvenanceReport:
        canonical = canonicalize_url(raw_url)
        parsed = urlparse(canonical.canonical_url)
        host = (parsed.hostname or "").lower()
        domain = canonical.domain

        report = ArchiveProvenanceReport(
            canonical=canonical,
            is_shortener=domain in URL_SHORTENER_DOMAINS,
            has_suspicious_tld=any(domain.endswith(tld) for tld in SUSPICIOUS_URL_TLDS),
        )

        risk = 0.0
        if report.is_shortener:
            report.warnings.append(
                f"URL uses link-shortener domain '{domain}', obscuring final destination."
            )
            risk += 18.0

        if report.has_suspicious_tld:
            report.warnings.append(f"Domain '{domain}' uses a high-risk TLD.")
            risk += 16.0

        # Check redirect wrapper parameters (e.g. ?url=https://... or ?redirect=...)
        for k, v in parse_qsl(parsed.query):
            if k.lower() in {"url", "target", "redirect", "next", "dest", "u"} and (
                v.lower().startswith("http://") or v.lower().startswith("https://")
            ):
                report.redirect_chain_risk = True
                report.warnings.append(
                    f"URL embeds a nested redirect target in query param '{k}'."
                )
                risk += 14.0
                break

        # Detect Wayback Machine / archive mirror provenance
        if host in ARCHIVE_MIRROR_DOMAINS or domain in ARCHIVE_MIRROR_DOMAINS:
            report.is_archive_snapshot = True
            if "archive.org" in domain:
                report.archive_provider = "wayback_machine"
                wb_match = _WAYBACK_PATH_RE.match(parsed.path)
                if wb_match:
                    report.snapshot_timestamp = _parse_wayback_timestamp(wb_match.group(1))
                    embedded = wb_match.group(2)
                    report.embedded_original_url = embedded
                    emb_host = (urlparse(embedded).hostname or "").lower()
                    report.embedded_domain = extract_registered_domain(emb_host)
            elif "googleusercontent" in domain:
                report.archive_provider = "google_webcache"
            else:
                report.archive_provider = "archive_today"
                if _ARCHIVE_TODAY_RE.match(parsed.path):
                    report.warnings.append(
                        "Shortened archive.today snapshot obscures original source domain."
                    )
                    risk += 10.0

        if (
            report.snapshot_timestamp is not None
            and claimed_published_at is not None
        ):
            claimed_utc = (
                claimed_published_at.replace(tzinfo=UTC)
                if claimed_published_at.tzinfo is None
                else claimed_published_at.astimezone(UTC)
            )
            if (claimed_utc - report.snapshot_timestamp).days > 14:
                report.warnings.append(
                    "Archive snapshot predates claimed publish date by more than 14 days."
                )
                risk += 18.0

        if len(canonical.stripped_tracking_params) >= 4:
            report.warnings.append(
                "URL carries heavy viral tracking parameters typical of social-media funnels."
            )
            risk += 6.0

        report.risk_score = round(min(50.0, risk), 2)
        return report
