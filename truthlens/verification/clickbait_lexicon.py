"""Deterministic clickbait, curiosity-gap, urgency, and hoax lexicon analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.normalizer import normalize_unicode_text


@dataclass(frozen=True, slots=True)
class LexiconPattern:
    """Single compiled deterministic pattern with category and risk weight."""

    code: str
    category: str
    weight: float
    pattern: re.Pattern[str]
    description: str


LEXICON_PATTERNS: tuple[LexiconPattern, ...] = (
    LexiconPattern(
        code="CB_CURIOSITY_BELIEVE",
        category="curiosity_gap",
        weight=12.0,
        pattern=re.compile(r"\byou\s+won'?t\s+believe\b", re.IGNORECASE),
        description="Classic curiosity-gap framing",
    ),
    LexiconPattern(
        code="CB_CURIOSITY_NEXT",
        category="curiosity_gap",
        weight=11.0,
        pattern=re.compile(r"\bwhat\s+happened\s+next\b", re.IGNORECASE),
        description="Withheld-outcome clickbait hook",
    ),
    LexiconPattern(
        code="CB_LISTICLE_SHOCK",
        category="curiosity_gap",
        weight=10.0,
        pattern=re.compile(
            r"\b(?:number\s+\d+|#\d+)\s+will\s+(?:shock|amaze|stun)\s+you\b",
            re.IGNORECASE,
        ),
        description="Listicle shock teaser",
    ),
    LexiconPattern(
        code="CB_HIDDEN_REASON",
        category="curiosity_gap",
        weight=9.0,
        pattern=re.compile(r"\bthe\s+real\s+reason\s+(?:why|they)\b", re.IGNORECASE),
        description="Withheld-explanation hook",
    ),
    LexiconPattern(
        code="URG_SHARE_DELETED",
        category="urgency",
        weight=15.0,
        pattern=re.compile(
            r"\bshare\s+(?:this\s+)?before\s+(?:it\s+gets\s+|they\s+)delete\w*\b",
            re.IGNORECASE,
        ),
        description="Artificial censorship urgency trigger",
    ),
    LexiconPattern(
        code="URG_FORWARD_CHAIN",
        category="urgency",
        weight=13.0,
        pattern=re.compile(
            r"\b(?:forward|send)\s+(?:this\s+)?to\s+(?:everyone|\d+\s+people)\b",
            re.IGNORECASE,
        ),
        description="Chain-message viral amplification prompt",
    ),
    LexiconPattern(
        code="URG_ACT_NOW",
        category="urgency",
        weight=11.0,
        pattern=re.compile(
            r"\bact\s+(?:within|before)\s+\d+\s+(?:hours?|minutes?)\b",
            re.IGNORECASE,
        ),
        description="Countdown pressure framing",
    ),
    LexiconPattern(
        code="HLTH_MIRACLE_CURE",
        category="health_hoax",
        weight=18.0,
        pattern=re.compile(
            r"\b(?:100%\s+proven\s+)?miracle\s+cure\b",
            re.IGNORECASE,
        ),
        description="Absolute unverified medical cure claim",
    ),
    LexiconPattern(
        code="HLTH_DOCTORS_HIDE",
        category="health_hoax",
        weight=15.0,
        pattern=re.compile(
            r"\bdoctors\s+(?:hate\s+this|refuse\s+to\s+tell|don'?t\s+want\s+you)\b",
            re.IGNORECASE,
        ),
        description="Anti-medical-consensus sensational claim",
    ),
    LexiconPattern(
        code="HLTH_ZERO_SIDE_EFFECTS",
        category="health_hoax",
        weight=13.0,
        pattern=re.compile(
            r"\b(?:zero|no)\s+side\s+effects?\s+guaranteed\b",
            re.IGNORECASE,
        ),
        description="Implausible zero-risk medical claim",
    ),
    LexiconPattern(
        code="FIN_GUARANTEED_RETURN",
        category="financial_scam",
        weight=17.0,
        pattern=re.compile(
            r"\b(?:guaranteed|risk[-\s]?free)\s+(?:profits?|returns?|income)\b",
            re.IGNORECASE,
        ),
        description="Implausible risk-free financial guarantee",
    ),
    LexiconPattern(
        code="FIN_DOUBLE_MONEY",
        category="financial_scam",
        weight=18.0,
        pattern=re.compile(
            r"\bdouble\s+your\s+(?:money|crypto|investment)\s+(?:overnight|in\s+\d+\s+days?)\b",
            re.IGNORECASE,
        ),
        description="High-yield investment scam pattern",
    ),
    LexiconPattern(
        code="CONSP_THEY_HIDE",
        category="conspiracy_framing",
        weight=14.0,
        pattern=re.compile(
            r"\b(?:mainstream\s+media|elites|they)\s+(?:won'?t|don'?t\s+want\s+you\s+to)\s+(?:tell|know)\b",
            re.IGNORECASE,
        ),
        description="Conspiratorial suppression framing",
    ),
    LexiconPattern(
        code="CONSP_WAKE_UP",
        category="conspiracy_framing",
        weight=10.0,
        pattern=re.compile(r"\bwake\s+up\s+people\b", re.IGNORECASE),
        description="Sloganized conspiratorial mobilization",
    ),
)


@dataclass(frozen=True, slots=True)
class LexiconHit:
    """Single matched clickbait/hoax pattern occurrence."""

    code: str
    category: str
    matched_text: str
    location: str  # title | content | both
    applied_weight: float
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "category": self.category,
            "matched_text": self.matched_text,
            "location": self.location,
            "applied_weight": round(self.applied_weight, 2),
            "description": self.description,
        }


@dataclass(slots=True)
class ClickbaitAuditReport:
    """Aggregated clickbait and hoax lexicon evaluation."""

    hits: list[LexiconHit] = field(default_factory=list)
    category_scores: dict[str, float] = field(default_factory=dict)
    title_hit_count: int = 0
    total_score: float = 0.0
    dominant_category: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "hit_count": len(self.hits),
            "title_hit_count": self.title_hit_count,
            "total_score": round(self.total_score, 2),
            "dominant_category": self.dominant_category,
            "category_scores": {k: round(v, 2) for k, v in self.category_scores.items()},
            "hits": [h.to_dict() for h in self.hits],
        }


class ClickbaitLexiconAnalyzer:
    """Evaluates titles and body text against weighted clickbait & hoax patterns."""

    def __init__(
        self,
        patterns: tuple[LexiconPattern, ...] = LEXICON_PATTERNS,
        *,
        title_multiplier: float = 1.5,
        max_total_score: float = 55.0,
    ) -> None:
        self.patterns = patterns
        self.title_multiplier = title_multiplier
        self.max_total_score = max_total_score

    def analyze(self, *, title: str, content: str) -> ClickbaitAuditReport:
        norm_title = normalize_unicode_text(title or "").folded_text
        norm_body = normalize_unicode_text(content or "").folded_text

        report = ClickbaitAuditReport()
        cat_totals: dict[str, float] = {}
        raw_sum = 0.0

        for pat in self.patterns:
            t_match = pat.pattern.search(norm_title) if norm_title else None
            b_match = pat.pattern.search(norm_body) if norm_body else None
            if not t_match and not b_match:
                continue

            if t_match and b_match:
                loc = "both"
                applied = pat.weight * self.title_multiplier
                matched_text = t_match.group(0)
                report.title_hit_count += 1
            elif t_match:
                loc = "title"
                applied = pat.weight * self.title_multiplier
                matched_text = t_match.group(0)
                report.title_hit_count += 1
            else:
                loc = "content"
                applied = pat.weight
                assert b_match is not None
                matched_text = b_match.group(0)

            report.hits.append(
                LexiconHit(
                    code=pat.code,
                    category=pat.category,
                    matched_text=matched_text,
                    location=loc,
                    applied_weight=applied,
                    description=pat.description,
                )
            )
            cat_totals[pat.category] = cat_totals.get(pat.category, 0.0) + applied
            raw_sum += applied

        report.category_scores = cat_totals
        report.total_score = round(min(self.max_total_score, raw_sum), 2)
        if cat_totals:
            report.dominant_category = max(
                cat_totals.items(), key=lambda kv: kv[1]
            )[0]
        return report
