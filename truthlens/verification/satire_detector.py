"""Deterministic satire, parody, and opinion-editorial classification analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from truthlens.security.url_guard import extract_registered_domain
from truthlens.verification.normalizer import normalize_unicode_text

KNOWN_SATIRE_DOMAINS: frozenset[str] = frozenset(
    {
        "theonion.com",
        "babylonbee.com",
        "clickhole.com",
        "reductress.com",
        "thedailymash.co.uk",
        "waterfordwhispersnews.com",
        "thebeaverton.com",
        "borowitzreport.com",
    }
)

SATIRE_DISCLAIMER_PHRASES: tuple[str, ...] = (
    "satire",
    "parody",
    "fictional news",
    "humor publication",
    "humour publication",
    "not intended to be taken seriously",
    "spoof",
)

OPINION_MARKERS: tuple[str, ...] = (
    "opinion:",
    "op-ed",
    "commentary:",
    "editorial:",
    "guest essay",
    "in my view",
)

_ABSURDIST_SATIRE_RE = re.compile(
    r"\b(?:area\s+man|nation'?s\s+dog|local\s+dad\s+vows|scientists\s+discover\s+nothing|"
    r"study\s+finds\s+100%\s+of\s+people\s+hate)\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class SatireAuditReport:
    """Deterministic classification distinguishing satire, opinion, and straight news."""

    classification: str  # satire | opinion | straight_news
    satire_confidence: float
    opinion_signals: list[str] = field(default_factory=list)
    satire_signals: list[str] = field(default_factory=list)
    is_known_satire_domain: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "classification": self.classification,
            "satire_confidence": round(self.satire_confidence, 2),
            "opinion_signals": list(self.opinion_signals),
            "satire_signals": list(self.satire_signals),
            "is_known_satire_domain": self.is_known_satire_domain,
        }


class SatireOpinionDetector:
    """Detects satire domains/disclaimers and opinion-column markers."""

    def analyze(
        self,
        *,
        title: str,
        content: str,
        source_domain: str | None = None,
    ) -> SatireAuditReport:
        domain = extract_registered_domain(source_domain or "")
        is_satire_dom = domain in KNOWN_SATIRE_DOMAINS
        combined = normalize_unicode_text(f"{title or ''} {content or ''}").folded_text

        satire_signals: list[str] = []
        opinion_signals: list[str] = []
        satire_score = 0.0

        if is_satire_dom:
            satire_signals.append(f"Domain '{domain}' is a known satire publication.")
            satire_score += 0.85

        for phrase in SATIRE_DISCLAIMER_PHRASES:
            if phrase in combined:
                satire_signals.append(f"Explicit satire/parody marker: '{phrase}'.")
                satire_score += 0.45

        if _ABSURDIST_SATIRE_RE.search(combined):
            satire_signals.append("Absurdist comedic headline/prose trope detected.")
            satire_score += 0.35

        for marker in OPINION_MARKERS:
            if marker in combined:
                opinion_signals.append(marker.rstrip(":"))

        satire_conf = min(1.0, satire_score)
        if satire_conf >= 0.45:
            classification = "satire"
        elif opinion_signals:
            classification = "opinion"
        else:
            classification = "straight_news"

        return SatireAuditReport(
            classification=classification,
            satire_confidence=satire_conf,
            opinion_signals=opinion_signals,
            satire_signals=satire_signals,
            is_known_satire_domain=is_satire_dom,
        )
