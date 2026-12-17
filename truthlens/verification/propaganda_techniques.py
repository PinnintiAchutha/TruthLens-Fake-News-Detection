"""Deterministic propaganda technique and rhetorical manipulation detector."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.normalizer import normalize_unicode_text


@dataclass(frozen=True, slots=True)
class PropagandaRule:
    """Compiled rhetorical technique pattern with category and severity weight."""

    technique: str
    weight: float
    pattern: re.Pattern[str]
    rationale: str


PROPAGANDA_RULES: tuple[PropagandaRule, ...] = (
    PropagandaRule(
        technique="fear_appeal",
        weight=12.0,
        pattern=re.compile(
            r"\b(?:total\s+collapse|catastrophic\s+doom|existential\s+destruction|"
            r"before\s+it'?s\s+too\s+late|everything\s+will\s+be\s+destroyed)\b",
            re.IGNORECASE,
        ),
        rationale="Uses catastrophic fear framing instead of verifiable evidence",
    ),
    PropagandaRule(
        technique="false_dilemma",
        weight=10.0,
        pattern=re.compile(
            r"\b(?:either\s+you\s+support|only\s+two\s+choices|if\s+you\s+don'?t\s+agree\s+you\s+are)\b",
            re.IGNORECASE,
        ),
        rationale="Reduces complex policy or factual questions to binary extremes",
    ),
    PropagandaRule(
        technique="whataboutism",
        weight=9.0,
        pattern=re.compile(
            r"\b(?:what\s+about\s+when\s+they|why\s+didn'?t\s+anyone\s+care\s+when)\b",
            re.IGNORECASE,
        ),
        rationale="Deflects scrutiny via unrelated counter-accusation",
    ),
    PropagandaRule(
        technique="bandwagon",
        weight=8.0,
        pattern=re.compile(
            r"\b(?:everyone\s+knows\s+that|millions\s+are\s+waking\s+up|"
            r"no\s+one\s+believes\s+the\s+official)\b",
            re.IGNORECASE,
        ),
        rationale="Asserts consensus without empirical polling or citations",
    ),
    PropagandaRule(
        technique="name_calling_loaded",
        weight=11.0,
        pattern=re.compile(
            r"\b(?:traitors\s+and\s+puppets|corrupt\s+cabal|brainwashed\s+sheep|"
            r"enemies\s+of\s+the\s+people)\b",
            re.IGNORECASE,
        ),
        rationale="Substitutes dehumanizing or loaded labels for factual critique",
    ),
    PropagandaRule(
        technique="scapegoating",
        weight=10.0,
        pattern=re.compile(
            r"\b(?:solely\s+to\s+blame\s+for\s+every|secretly\s+orchestrated\s+by)\b",
            re.IGNORECASE,
        ),
        rationale="Assigns monolithic blame without causal documentation",
    ),
)


@dataclass(frozen=True, slots=True)
class PropagandaMatch:
    """Single detected rhetorical manipulation occurrence."""

    technique: str
    matched_phrase: str
    weight: float
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique": self.technique,
            "matched_phrase": self.matched_phrase,
            "weight": round(self.weight, 2),
            "rationale": self.rationale,
        }


@dataclass(slots=True)
class PropagandaAuditReport:
    """Aggregated propaganda and rhetorical technique diagnostic."""

    matches: list[PropagandaMatch] = field(default_factory=list)
    techniques_detected: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "match_count": len(self.matches),
            "techniques_detected": list(self.techniques_detected),
            "risk_score": round(self.risk_score, 2),
            "matches": [m.to_dict() for m in self.matches],
        }


class PropagandaTechniqueDetector:
    """Rule-based detector for common rhetorical manipulation techniques."""

    def __init__(self, rules: tuple[PropagandaRule, ...] = PROPAGANDA_RULES) -> None:
        self.rules = rules

    def analyze(self, text: str) -> PropagandaAuditReport:
        folded = normalize_unicode_text(text or "").folded_text
        if not folded:
            return PropagandaAuditReport()

        matches: list[PropagandaMatch] = []
        seen_techniques: list[str] = []
        total = 0.0

        for rule in self.rules:
            found = rule.pattern.search(folded)
            if found:
                matches.append(
                    PropagandaMatch(
                        technique=rule.technique,
                        matched_phrase=found.group(0),
                        weight=rule.weight,
                        rationale=rule.rationale,
                    )
                )
                seen_techniques.append(rule.technique)
                total += rule.weight

        return PropagandaAuditReport(
            matches=matches,
            techniques_detected=seen_techniques,
            risk_score=round(min(50.0, total), 2),
        )
