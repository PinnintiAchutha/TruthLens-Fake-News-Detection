"""Deterministic domain lexical, punycode, and typosquatting risk analyzer."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from truthlens.security.url_guard import SUSPICIOUS_URL_TLDS, extract_registered_domain

DEFAULT_TRUSTED_REFERENCE_DOMAINS: tuple[str, ...] = (
    "reuters.com",
    "apnews.com",
    "bbc.com",
    "npr.org",
    "nature.com",
    "who.int",
    "cdc.gov",
    "pbs.org",
)


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute exact Damerau-Levenshtein edit distance between two ASCII strings."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la

    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j

    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            val = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                val = min(val, dp[i - 2][j - 2] + cost)
            dp[i][j] = val
    return dp[la][lb]


@dataclass(slots=True)
class DomainHealthReport:
    """Structured lexical and impersonation risk assessment for a domain."""

    domain: str
    label_count: int
    hyphen_count: int
    digit_ratio: float
    is_punycode: bool
    has_suspicious_tld: bool
    typosquat_target: str | None = None
    edit_distance: int | None = None
    impersonation_brand_match: str | None = None
    warnings: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "label_count": self.label_count,
            "hyphen_count": self.hyphen_count,
            "digit_ratio": round(self.digit_ratio, 3),
            "is_punycode": self.is_punycode,
            "has_suspicious_tld": self.has_suspicious_tld,
            "typosquat_target": self.typosquat_target,
            "edit_distance": self.edit_distance,
            "impersonation_brand_match": self.impersonation_brand_match,
            "warnings": list(self.warnings),
            "risk_score": round(self.risk_score, 2),
        }


class DomainHealthAnalyzer:
    """Inspects domains for punycode IDN spoofing, structural anomalies, and typosquatting."""

    def __init__(
        self,
        trusted_domains: Iterable[str] = DEFAULT_TRUSTED_REFERENCE_DOMAINS,
    ) -> None:
        self.trusted_domains = tuple(
            sorted({extract_registered_domain(d) for d in trusted_domains if d})
        )

    def analyze(self, raw_domain_or_host: str) -> DomainHealthReport:
        domain = extract_registered_domain(raw_domain_or_host or "")
        labels = [p for p in domain.split(".") if p]
        hyphen_count = domain.count("-")
        alnum_chars = [c for c in domain if c.isalnum()]
        digit_chars = [c for c in alnum_chars if c.isdigit()]
        digit_ratio = len(digit_chars) / max(1, len(alnum_chars))
        is_punycode = any(lbl.startswith("xn--") for lbl in labels)
        has_suspicious_tld = any(domain.endswith(tld) for tld in SUSPICIOUS_URL_TLDS)

        report = DomainHealthReport(
            domain=domain,
            label_count=len(labels),
            hyphen_count=hyphen_count,
            digit_ratio=digit_ratio,
            is_punycode=is_punycode,
            has_suspicious_tld=has_suspicious_tld,
        )
        if not domain:
            return report

        risk = 0.0
        if is_punycode:
            report.warnings.append("Domain uses punycode (xn--) IDN encoding; verify homographs.")
            risk += 22.0

        if has_suspicious_tld:
            report.warnings.append("Domain uses a high-risk top-level domain.")
            risk += 16.0

        if len(labels) >= 4:
            report.warnings.append(
                f"Deep subdomain nesting ({len(labels)} labels) may obscure origin."
            )
            risk += 10.0

        if hyphen_count >= 3:
            report.warnings.append(f"Excessive hyphens ({hyphen_count}) in domain name.")
            risk += 12.0

        if digit_ratio >= 0.25 and len(alnum_chars) >= 6:
            report.warnings.append("High numeric character density in domain name.")
            risk += 10.0

        # Typosquatting & brand-prefix impersonation against trusted domains
        if domain not in self.trusted_domains:
            reg_base = ".".join(labels[-2:]) if len(labels) >= 2 else domain
            sld = labels[-2] if len(labels) >= 2 else domain

            best_target: str | None = None
            best_dist = 999
            for trusted in self.trusted_domains:
                t_labels = trusted.split(".")
                t_sld = t_labels[0]
                dist_full = damerau_levenshtein(reg_base, trusted)
                dist_sld = damerau_levenshtein(sld, t_sld)

                if (1 <= dist_full <= 2) or (len(t_sld) >= 4 and 1 <= dist_sld <= 1):
                    d = min(dist_full, dist_sld)
                    if d < best_dist:
                        best_dist = d
                        best_target = trusted
                elif (
                    len(t_sld) >= 4
                    and t_sld in sld
                    and reg_base != trusted
                    and report.impersonation_brand_match is None
                ):
                    report.impersonation_brand_match = trusted

            if best_target is not None:
                report.typosquat_target = best_target
                report.edit_distance = best_dist
                report.warnings.append(
                    f"Domain closely resembles trusted domain '{best_target}' "
                    f"(edit distance {best_dist})."
                )
                risk += 28.0
            elif report.impersonation_brand_match is not None:
                report.warnings.append(
                    f"Domain embeds trusted brand '{report.impersonation_brand_match}' "
                    "in an unverified hostname."
                )
                risk += 18.0

        report.risk_score = round(min(60.0, risk), 2)
        return report
