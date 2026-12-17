"""Deterministic domain lifecycle, TLD risk tier, and registration heuristic analyzer."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from truthlens.security.url_guard import SUSPICIOUS_URL_TLDS, extract_registered_domain

TLD_RISK_TIERS: dict[str, str] = {
    ".gov": "authoritative",
    ".edu": "authoritative",
    ".int": "authoritative",
    ".mil": "authoritative",
    ".org": "standard",
    ".com": "standard",
    ".net": "standard",
    ".co.uk": "standard",
    ".io": "elevated_scrutiny",
    ".co": "elevated_scrutiny",
    ".info": "elevated_scrutiny",
    ".biz": "elevated_scrutiny",
}

DISPOSABLE_HOST_PATTERNS: tuple[str, ...] = (
    "blogspot.",
    "wordpress.com",
    "weebly.com",
    "wixsite.com",
    "substack.com",
    "medium.com",
    "pages.dev",
    "netlify.app",
)


@dataclass(slots=True)
class DomainLifecycleReport:
    """Deterministic domain registration maturity and hosting risk profile."""

    domain: str
    tld_tier: str
    domain_age_days: int | None
    is_newly_registered: bool
    is_user_hosted_platform: bool
    has_https: bool
    has_privacy_redacted_whois: bool
    risk_score: float = 0.0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "tld_tier": self.tld_tier,
            "domain_age_days": self.domain_age_days,
            "is_newly_registered": self.is_newly_registered,
            "is_user_hosted_platform": self.is_user_hosted_platform,
            "has_https": self.has_https,
            "has_privacy_redacted_whois": self.has_privacy_redacted_whois,
            "risk_score": round(self.risk_score, 2),
            "warnings": list(self.warnings),
        }


class DomainLifecycleAnalyzer:
    """Evaluates domain age, TLD risk tier, and free-hosting/disposable markers."""

    def analyze(
        self,
        raw_domain: str,
        *,
        registered_at: datetime | None = None,
        has_https: bool = True,
        whois_privacy_redacted: bool = False,
        reference_now: datetime | None = None,
    ) -> DomainLifecycleReport:
        domain = extract_registered_domain(raw_domain or "")
        now = (reference_now or datetime.now(UTC)).astimezone(UTC)

        if any(domain.endswith(tld) for tld in SUSPICIOUS_URL_TLDS):
            tld_tier = "high_risk"
        else:
            tld_tier = next(
                (tier for suffix, tier in TLD_RISK_TIERS.items() if domain.endswith(suffix)),
                "unclassified",
            )

        age_days: int | None = None
        is_new = False
        if registered_at is not None:
            reg_utc = (
                registered_at.replace(tzinfo=UTC)
                if registered_at.tzinfo is None
                else registered_at.astimezone(UTC)
            )
            age_days = max(0, (now - reg_utc).days)
            is_new = age_days < 90

        is_user_hosted = any(pat in domain for pat in DISPOSABLE_HOST_PATTERNS)

        warnings: list[str] = []
        risk = 0.0
        if tld_tier == "high_risk":
            warnings.append("Domain uses a high-risk disposable/spam TLD.")
            risk += 20.0
        elif tld_tier == "elevated_scrutiny":
            warnings.append("Domain TLD warrants elevated editorial scrutiny.")
            risk += 6.0

        if is_new and age_days is not None:
            warnings.append(f"Newly registered domain ({age_days} days old).")
            risk += 22.0 if age_days < 30 else 14.0

        if is_user_hosted:
            warnings.append("Content hosted on shared/self-publishing subdomain platform.")
            risk += 10.0

        if not has_https:
            warnings.append("Publisher lacks HTTPS transport encryption.")
            risk += 12.0

        if whois_privacy_redacted and is_new:
            warnings.append("Newly registered domain with redacted WHOIS ownership.")
            risk += 10.0

        return DomainLifecycleReport(
            domain=domain,
            tld_tier=tld_tier,
            domain_age_days=age_days,
            is_newly_registered=is_new,
            is_user_hosted_platform=is_user_hosted,
            has_https=has_https,
            has_privacy_redacted_whois=whois_privacy_redacted,
            risk_score=round(min(60.0, risk), 2),
            warnings=warnings,
        )
