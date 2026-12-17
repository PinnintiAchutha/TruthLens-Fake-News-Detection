"""Deterministic headline emotional-hook, exaggeration, and clickbait analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.normalizer import normalize_unicode_text

_SUPERLATIVE_RE = re.compile(
    r"\b(?:unbelievable|mind[-\s]?blowing|catastrophic|apocalyptic|miraculous|"
    r"explosive|bombshell|earth[-\s]?shattering|devastating|insane|shocking|stunning)\b",
    re.IGNORECASE,
)
_ABSOLUTIST_RE = re.compile(
    r"(?<!\w)(?:always|never|every\s+single|100%|zero\s+chance|proven\s+beyond\s+doubt|"
    r"completely\s+destroyed|totally\s+eliminated)(?!\w)",
    re.IGNORECASE,
)
_CLICKBAIT_QUESTION_RE = re.compile(
    r"^(?:is|are|will|can|did|why|what|how)\b.*\?\s*$",
    re.IGNORECASE,
)
_IMPERATIVE_HOOK_RE = re.compile(
    r"^(?:watch|look|see|read|discover|stop|warning)\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class HeadlineHookReport:
    """Structured headline linguistic intensity and clickbait structure profile."""

    title_length: int
    word_count: int
    all_caps_words: int
    exclamation_count: int
    question_count: int
    superlative_hits: list[str] = field(default_factory=list)
    absolutist_hits: list[str] = field(default_factory=list)
    is_betteridge_question: bool = False
    has_imperative_hook: bool = False
    risk_score: float = 0.0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "title_length": self.title_length,
            "word_count": self.word_count,
            "all_caps_words": self.all_caps_words,
            "exclamation_count": self.exclamation_count,
            "question_count": self.question_count,
            "superlative_hits": list(self.superlative_hits),
            "absolutist_hits": list(self.absolutist_hits),
            "is_betteridge_question": self.is_betteridge_question,
            "has_imperative_hook": self.has_imperative_hook,
            "risk_score": round(self.risk_score, 2),
            "warnings": list(self.warnings),
        }


class HeadlineHookAnalyzer:
    """Analyzes headline exaggeration, absolutist phrasing, and clickbait hooks."""

    def analyze(self, title: str) -> HeadlineHookReport:
        raw = (title or "").strip()
        norm = normalize_unicode_text(raw).normalized_text
        words = [w for w in norm.split() if w]
        caps = sum(
            1
            for w in words
            for clean_w in [w.strip(".,:;!?\"'()[]")]
            if len(clean_w) >= 3 and clean_w.isalpha() and clean_w.isupper()
        )
        excl = norm.count("!")
        ques = norm.count("?")

        superlatives = sorted({m.group(0).lower() for m in _SUPERLATIVE_RE.finditer(norm)})
        absolutists = sorted({m.group(0).lower() for m in _ABSOLUTIST_RE.finditer(norm)})
        is_question = bool(_CLICKBAIT_QUESTION_RE.match(norm))
        is_imperative = bool(_IMPERATIVE_HOOK_RE.match(norm))

        warnings: list[str] = []
        risk = 0.0
        if superlatives:
            warnings.append(f"Sensationalist superlatives: {', '.join(superlatives)}.")
            risk += min(24.0, 9.0 * len(superlatives))
        if absolutists:
            warnings.append(f"Absolutist framing: {', '.join(absolutists)}.")
            risk += min(20.0, 10.0 * len(absolutists))
        if caps >= 2:
            warnings.append(f"Headline uses {caps} ALL-CAPS emphasis words.")
            risk += min(16.0, 5.0 * caps)
        if excl >= 1:
            warnings.append("Headline contains exclamation punctuation.")
            risk += min(12.0, 6.0 * excl)
        if is_question:
            warnings.append("Headline uses speculative question framing (Betteridge indicator).")
            risk += 8.0
        if is_imperative:
            warnings.append("Headline opens with an imperative engagement hook.")
            risk += 7.0

        return HeadlineHookReport(
            title_length=len(norm),
            word_count=len(words),
            all_caps_words=caps,
            exclamation_count=excl,
            question_count=ques,
            superlative_hits=superlatives,
            absolutist_hits=absolutists,
            is_betteridge_question=is_question,
            has_imperative_hook=is_imperative,
            risk_score=round(min(60.0, risk), 2),
            warnings=warnings,
        )
