"""Deterministic readability, lexical diversity, and structural entropy analyzer."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.similarity import tokenize_words

_SENTENCE_SPLIT_RE = re.compile(r"[.!?]+(?:\s+|$)")
_VOWEL_GROUP_RE = re.compile(r"[aeiouy]+", re.IGNORECASE)
_BURST_PUNCT_RE = re.compile(r"[!?]{2,}")

BOILERPLATE_CTA_PHRASES: tuple[str, ...] = (
    "subscribe now",
    "click the link below",
    "share with everyone",
    "like and subscribe",
    "comment below",
    "join our telegram",
    "buy now",
)


def estimate_syllables(word: str) -> int:
    """Deterministic vowel-group syllable heuristic for English words."""
    clean = re.sub(r"[^a-z]", "", (word or "").lower())
    if not clean:
        return 0
    if len(clean) <= 3:
        return 1
    if clean.endswith(("es", "ed")) and len(clean) > 4:
        clean = clean[:-2]
    elif clean.endswith("e") and not clean.endswith("le"):
        clean = clean[:-1]
    groups = _VOWEL_GROUP_RE.findall(clean)
    return max(1, len(groups))


@dataclass(slots=True)
class ReadabilityProfile:
    """Deterministic readability, vocabulary diversity, and stylistic burst metrics."""

    word_count: int
    sentence_count: int
    avg_sentence_length: float
    sentence_length_std: float
    flesch_reading_ease: float
    flesch_kincaid_grade: float
    type_token_ratio: float
    hapax_ratio: float
    uppercase_word_ratio: float
    burst_punctuation_count: int
    boilerplate_hits: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "word_count": self.word_count,
            "sentence_count": self.sentence_count,
            "avg_sentence_length": round(self.avg_sentence_length, 2),
            "sentence_length_std": round(self.sentence_length_std, 2),
            "flesch_reading_ease": round(self.flesch_reading_ease, 2),
            "flesch_kincaid_grade": round(self.flesch_kincaid_grade, 2),
            "type_token_ratio": round(self.type_token_ratio, 3),
            "hapax_ratio": round(self.hapax_ratio, 3),
            "uppercase_word_ratio": round(self.uppercase_word_ratio, 3),
            "burst_punctuation_count": self.burst_punctuation_count,
            "boilerplate_hits": list(self.boilerplate_hits),
            "warnings": list(self.warnings),
            "risk_score": round(self.risk_score, 2),
        }


class ReadabilityAnalyzer:
    """Measures reading complexity, lexical repetition, and sensationalist formatting."""

    def analyze(self, text: str) -> ReadabilityProfile:
        raw = (text or "").strip()
        if not raw:
            return ReadabilityProfile(
                word_count=0,
                sentence_count=0,
                avg_sentence_length=0.0,
                sentence_length_std=0.0,
                flesch_reading_ease=0.0,
                flesch_kincaid_grade=0.0,
                type_token_ratio=0.0,
                hapax_ratio=0.0,
                uppercase_word_ratio=0.0,
                burst_punctuation_count=0,
            )

        words = tokenize_words(raw)
        word_count = len(words)
        sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(raw) if s.strip()]
        sentence_count = max(1, len(sentences))

        sent_lengths = [len(tokenize_words(s)) for s in sentences] or [word_count]
        avg_sent_len = word_count / sentence_count
        variance = sum((length - avg_sent_len) ** 2 for length in sent_lengths) / len(sent_lengths)
        sent_std = math.sqrt(variance)

        total_syllables = sum(estimate_syllables(w) for w in words)
        syll_per_word = total_syllables / max(1, word_count)

        flesch_ease = max(
            0.0,
            min(100.0, 206.835 - 1.015 * avg_sent_len - 84.6 * syll_per_word),
        )
        fk_grade = max(
            0.0,
            0.39 * avg_sent_len + 11.8 * syll_per_word - 15.59,
        )

        freq = Counter(words)
        ttr = len(freq) / max(1, word_count)
        hapax = sum(1 for c in freq.values() if c == 1) / max(1, len(freq))

        raw_alpha_tokens = [tok for tok in raw.split() if any(ch.isalpha() for ch in tok)]
        upper_tokens = [
            tok for tok in raw_alpha_tokens if len(tok) >= 3 and tok.isupper()
        ]
        upper_ratio = len(upper_tokens) / max(1, len(raw_alpha_tokens))
        burst_punct = len(_BURST_PUNCT_RE.findall(raw))

        low_raw = raw.lower()
        boilerplate = [p for p in BOILERPLATE_CTA_PHRASES if p in low_raw]

        warnings: list[str] = []
        risk = 0.0

        if word_count >= 35 and ttr < 0.42:
            warnings.append(
                f"Low lexical diversity (TTR {ttr:.2f}) indicates repetitive template prose."
            )
            risk += 14.0

        if upper_ratio >= 0.15 and len(upper_tokens) >= 2:
            warnings.append(
                f"High ALL-CAPS word ratio ({upper_ratio:.0%}) signals sensationalist framing."
            )
            risk += min(20.0, upper_ratio * 45.0)

        if burst_punct >= 2:
            warnings.append(
                f"Found {burst_punct} repeated exclamation/question bursts."
            )
            risk += min(15.0, 4.0 * burst_punct)

        if boilerplate:
            warnings.append(
                f"Detected viral call-to-action boilerplate: {', '.join(boilerplate)}."
            )
            risk += min(18.0, 6.0 * len(boilerplate))

        if sentence_count >= 4 and sent_std < 1.5 and avg_sent_len < 9.0:
            warnings.append("Uniformly short, low-variance sloganized sentences.")
            risk += 8.0

        return ReadabilityProfile(
            word_count=word_count,
            sentence_count=sentence_count,
            avg_sentence_length=round(avg_sent_len, 2),
            sentence_length_std=round(sent_std, 2),
            flesch_reading_ease=round(flesch_ease, 2),
            flesch_kincaid_grade=round(fk_grade, 2),
            type_token_ratio=round(ttr, 3),
            hapax_ratio=round(hapax, 3),
            uppercase_word_ratio=round(upper_ratio, 3),
            burst_punctuation_count=burst_punct,
            boilerplate_hits=boilerplate,
            warnings=warnings,
            risk_score=round(min(50.0, risk), 2),
        )
