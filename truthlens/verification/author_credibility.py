"""Deterministic author byline extraction and credibility consistency analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from truthlens.security.sanitizer import sanitize_plain_text

_BYLINE_RE = re.compile(
    r"^(?:by|author|written\s+by|reported\s+by)\s*:?\s+([A-Za-z][A-Za-z .'-]{2,80})$",
    re.IGNORECASE | re.MULTILINE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

GENERIC_BYLINES: frozenset[str] = frozenset(
    {
        "admin",
        "administrator",
        "staff",
        "editor",
        "editors",
        "editorial team",
        "news desk",
        "newsroom",
        "guest",
        "guest author",
        "anonymous",
        "unknown",
        "contributor",
        "webmaster",
        "team",
    }
)

WIRE_AGENCY_BYLINES: frozenset[str] = frozenset(
    {
        "associated press",
        "reuters",
        "agence france-presse",
        "afp",
        "bloomberg news",
    }
)


@dataclass(slots=True)
class AuthorCredibilityReport:
    """Structured byline quality, attribution clarity, and risk assessment."""

    resolved_author: str | None
    byline_kind: str  # named_individual | wire_agency | generic_desk | missing
    extracted_from_text: bool
    has_contact_email: bool
    email_matches_source_domain: bool | None
    token_count: int
    warnings: list[str] = field(default_factory=list)
    credibility_score: float = 50.0
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "resolved_author": self.resolved_author,
            "byline_kind": self.byline_kind,
            "extracted_from_text": self.extracted_from_text,
            "has_contact_email": self.has_contact_email,
            "email_matches_source_domain": self.email_matches_source_domain,
            "token_count": self.token_count,
            "warnings": list(self.warnings),
            "credibility_score": round(self.credibility_score, 2),
            "risk_score": round(self.risk_score, 2),
        }


class AuthorCredibilityAnalyzer:
    """Evaluates byline transparency, generic desk placeholders, and email alignment."""

    def extract_byline(self, content: str) -> str | None:
        match = _BYLINE_RE.search(content or "")
        if not match:
            return None
        candidate = sanitize_plain_text(match.group(1), max_length=100).strip(" .,-")
        return candidate or None

    def analyze(
        self,
        *,
        declared_author: str | None,
        content: str,
        source_domain: str | None = None,
    ) -> AuthorCredibilityReport:
        clean_decl = sanitize_plain_text(declared_author or "", max_length=120).strip()
        extracted = False
        author_name = clean_decl or self.extract_byline(content)
        if not clean_decl and author_name:
            extracted = True

        email_m = _EMAIL_RE.search(f"{clean_decl}\n{content or ''}")
        has_email = email_m is not None
        email_matches_domain: bool | None = None
        if email_m and source_domain:
            em_dom = email_m.group(1).lower()
            src_dom = source_domain.strip().lower().removeprefix("www.")
            email_matches_domain = em_dom == src_dom or em_dom.endswith(f".{src_dom}")

        warnings: list[str] = []
        if not author_name:
            warnings.append("Article lacks both metadata author and in-text byline.")
            return AuthorCredibilityReport(
                resolved_author=None,
                byline_kind="missing",
                extracted_from_text=False,
                has_contact_email=has_email,
                email_matches_source_domain=email_matches_domain,
                token_count=0,
                warnings=warnings,
                credibility_score=25.0,
                risk_score=18.0,
            )

        low = author_name.lower()
        tokens = [t for t in re.split(r"\s+", author_name) if t]
        risk = 0.0
        cred = 70.0

        if low in WIRE_AGENCY_BYLINES:
            kind = "wire_agency"
            cred = 88.0
        elif low in GENERIC_BYLINES or any(g == low for g in GENERIC_BYLINES):
            kind = "generic_desk"
            cred = 42.0
            risk += 14.0
            warnings.append(f"Generic placeholder byline '{author_name}' limits accountability.")
        elif len(tokens) >= 2 and all(any(c.isalpha() for c in t) for t in tokens):
            kind = "named_individual"
            cred = 82.0
        else:
            kind = "generic_desk"
            cred = 48.0
            risk += 10.0
            warnings.append(f"Single-token or non-standard byline '{author_name}'.")

        if any(ch.isdigit() for ch in author_name):
            warnings.append("Author name contains numeric characters.")
            cred -= 15.0
            risk += 10.0

        if email_matches_domain is True:
            cred += 8.0
        elif email_matches_domain is False:
            warnings.append("Author contact email domain differs from article source domain.")
            cred -= 8.0
            risk += 8.0

        return AuthorCredibilityReport(
            resolved_author=author_name,
            byline_kind=kind,
            extracted_from_text=extracted,
            has_contact_email=has_email,
            email_matches_source_domain=email_matches_domain,
            token_count=len(tokens),
            warnings=warnings,
            credibility_score=round(max(0.0, min(100.0, cred)), 2),
            risk_score=round(min(40.0, risk), 2),
        )
