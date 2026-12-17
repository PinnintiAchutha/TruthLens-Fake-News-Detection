"""Deterministic URL structural, entropy, and deceptive path forensics."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlparse

from truthlens.security.url_guard import (
    SUSPICIOUS_URL_TLDS,
    URL_SHORTENER_DOMAINS,
    extract_registered_domain,
    validate_url_structure,
)

SUSPICIOUS_FILE_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".msi",
    ".apk",
    ".zip",
    ".rar",
    ".7z",
)

IMPERSONATED_NEWS_BRANDS: tuple[str, ...] = (
    "reuters",
    "apnews",
    "bbc",
    "cnn",
    "nytimes",
    "wsj",
    "theguardian",
    "npr",
    "who",
    "cdc",
    "nature",
)

_SENSATIONAL_SLUG_WORDS: frozenset[str] = frozenset(
    {
        "shocking",
        "exposed",
        "leaked",
        "miracle",
        "secret",
        "breaking",
        "banned",
        "urgent",
        "hoax",
        "viral",
    }
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) for a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


@dataclass(slots=True)
class URLForensicsReport:
    """Detailed deterministic URL structural and deception risk profile."""

    normalized_url: str
    domain: str
    path_entropy: float
    query_param_count: int
    subdomain_depth: int
    has_ip_literal: bool
    is_shortener: bool
    has_suspicious_tld: bool
    suspicious_extension: str | None = None
    brand_in_subdomain_or_path: str | None = None
    sensational_slug_hits: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "normalized_url": self.normalized_url,
            "domain": self.domain,
            "path_entropy": round(self.path_entropy, 3),
            "query_param_count": self.query_param_count,
            "subdomain_depth": self.subdomain_depth,
            "has_ip_literal": self.has_ip_literal,
            "is_shortener": self.is_shortener,
            "has_suspicious_tld": self.has_suspicious_tld,
            "suspicious_extension": self.suspicious_extension,
            "brand_in_subdomain_or_path": self.brand_in_subdomain_or_path,
            "sensational_slug_hits": list(self.sensational_slug_hits),
            "warnings": list(self.warnings),
            "risk_score": round(self.risk_score, 2),
        }


class URLForensicsAnalyzer:
    """Performs deterministic structural forensics on article and citation URLs."""

    def analyze(self, raw_url: str) -> URLForensicsReport:
        validated = validate_url_structure(raw_url)
        parsed = urlparse(validated.normalized_url)
        host = (parsed.hostname or "").lower()
        domain = extract_registered_domain(host)
        labels = [p for p in host.split(".") if p]
        subdomain_labels = labels[:-2] if len(labels) > 2 else []
        path_lower = (parsed.path or "/").lower()
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)

        path_ent = shannon_entropy(path_lower.strip("/"))
        susp_ext = next(
            (ext for ext in SUSPICIOUS_FILE_EXTENSIONS if path_lower.endswith(ext)),
            None,
        )

        brand_match: str | None = None
        reg_domain = ".".join(labels[-2:]) if len(labels) >= 2 else domain
        sub_str = ".".join(subdomain_labels)
        for brand in IMPERSONATED_NEWS_BRANDS:
            if brand in sub_str and not reg_domain.startswith(f"{brand}."):
                brand_match = brand
                break

        slug_tokens = set(re.findall(r"[a-z]+", path_lower))
        slug_hits = sorted(slug_tokens & _SENSATIONAL_SLUG_WORDS)

        report = URLForensicsReport(
            normalized_url=validated.normalized_url,
            domain=domain,
            path_entropy=path_ent,
            query_param_count=len(query_pairs),
            subdomain_depth=len(subdomain_labels),
            has_ip_literal=validated.has_ip_literal,
            is_shortener=domain in URL_SHORTENER_DOMAINS,
            has_suspicious_tld=any(domain.endswith(tld) for tld in SUSPICIOUS_URL_TLDS),
            suspicious_extension=susp_ext,
            brand_in_subdomain_or_path=brand_match,
            sensational_slug_hits=slug_hits,
        )

        risk = 0.0
        if report.has_ip_literal:
            report.warnings.append("URL targets a raw IP address rather than a domain name.")
            risk += 24.0
        if report.is_shortener:
            report.warnings.append("URL uses an opaque link shortener.")
            risk += 16.0
        if report.has_suspicious_tld:
            report.warnings.append("URL domain uses a high-risk TLD.")
            risk += 15.0
        if susp_ext:
            report.warnings.append(f"URL path ends with executable/archive extension '{susp_ext}'.")
            risk += 25.0
        if brand_match:
            report.warnings.append(
                f"Subdomain embeds trusted brand '{brand_match}' on unrelated domain '{domain}'."
            )
            risk += 22.0
        if report.subdomain_depth >= 3:
            report.warnings.append(f"Deep subdomain nesting ({report.subdomain_depth} levels).")
            risk += 10.0
        if len(query_pairs) >= 6:
            report.warnings.append(f"Excessive query parameters ({len(query_pairs)}).")
            risk += 8.0
        if len(path_lower) > 30 and path_ent >= 4.4:
            report.warnings.append("High-entropy obfuscated URL path.")
            risk += 8.0
        if len(slug_hits) >= 2:
            report.warnings.append("Sensationalist keywords present in URL slug.")
            risk += 8.0

        report.risk_score = round(min(70.0, risk), 2)
        return report
