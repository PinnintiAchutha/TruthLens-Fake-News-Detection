"""Deterministic multi-language stopword, script profile, and spoofing analyzer."""

from __future__ import annotations

import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.normalizer import normalize_unicode_text, tokenize_unicode_words

STOPWORD_PACKS: dict[str, frozenset[str]] = {
    "en": frozenset(
        {
            "the",
            "and",
            "for",
            "that",
            "with",
            "this",
            "from",
            "have",
            "was",
            "were",
            "are",
            "been",
            "will",
            "would",
            "could",
            "should",
            "their",
            "about",
            "which",
            "there",
            "when",
            "after",
            "before",
            "into",
            "over",
            "according",
            "reported",
            "said",
        }
    ),
    "es": frozenset(
        {
            "los",
            "las",
            "una",
            "uno",
            "para",
            "por",
            "con",
            "que",
            "del",
            "como",
            "pero",
            "sobre",
            "entre",
            "esta",
            "este",
            "estos",
            "fueron",
            "tiene",
            "desde",
            "segun",
            "dijo",
            "tambien",
            "cuando",
            "porque",
            "donde",
            "hacia",
            "todos",
        }
    ),
    "fr": frozenset(
        {
            "les",
            "des",
            "une",
            "pour",
            "dans",
            "avec",
            "sur",
            "par",
            "qui",
            "que",
            "est",
            "sont",
            "cette",
            "mais",
            "plus",
            "apres",
            "avant",
            "selon",
            "entre",
            "comme",
            "nous",
            "vous",
            "leurs",
            "etre",
            "avoir",
            "fait",
            "tout",
        }
    ),
    "de": frozenset(
        {
            "der",
            "die",
            "das",
            "und",
            "den",
            "dem",
            "des",
            "ein",
            "eine",
            "einer",
            "mit",
            "fuer",
            "auf",
            "ist",
            "sind",
            "war",
            "werden",
            "nach",
            "uber",
            "auch",
            "nicht",
            "als",
            "durch",
            "wird",
            "sich",
            "von",
            "bei",
        }
    ),
    "pt": frozenset(
        {
            "dos",
            "das",
            "uma",
            "para",
            "com",
            "que",
            "por",
            "como",
            "mais",
            "sobre",
            "entre",
            "esta",
            "esse",
            "foram",
            "tem",
            "desde",
            "segundo",
            "disse",
            "tambem",
            "quando",
            "porque",
            "onde",
            "todos",
            "pela",
            "pelo",
            "nao",
        }
    ),
    "it": frozenset(
        {
            "gli",
            "dei",
            "delle",
            "una",
            "per",
            "con",
            "che",
            "non",
            "sono",
            "stato",
            "come",
            "dopo",
            "prima",
            "secondo",
            "tra",
            "fra",
            "questo",
            "questa",
            "anche",
            "molto",
            "tutti",
            "hanno",
            "dalla",
            "nella",
            "sul",
        }
    ),
}

SCRIPT_DEFAULT_LANGUAGES: dict[str, str] = {
    "DEVANAGARI": "hi",
    "ARABIC": "ar",
    "CYRILLIC": "ru",
    "CJK": "zh",
    "HANGUL": "ko",
    "HEBREW": "he",
    "GREEK": "el",
}

REGION_EXPECTED_LANGUAGES: dict[str, tuple[str, ...]] = {
    "us": ("en", "es"),
    "usa": ("en", "es"),
    "uk": ("en",),
    "gb": ("en",),
    "ca": ("en", "fr"),
    "au": ("en",),
    "es": ("es",),
    "mx": ("es",),
    "fr": ("fr",),
    "de": ("de",),
    "br": ("pt",),
    "pt": ("pt",),
    "it": ("it",),
    "in": ("en", "hi"),
    "global": ("en", "es", "fr", "de", "pt", "it"),
}


@dataclass(slots=True)
class LanguageProfile:
    """Detected language, script breakdown, and spoofing diagnostics."""

    detected_language: str
    confidence: float
    token_count: int
    stopword_hits: dict[str, int] = field(default_factory=dict)
    script_counts: dict[str, int] = field(default_factory=dict)
    zero_width_chars: int = 0
    homoglyph_count: int = 0
    mixed_script_tokens: int = 0
    region_mismatch: bool = False
    warnings: list[str] = field(default_factory=list)
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "detected_language": self.detected_language,
            "confidence": round(self.confidence, 3),
            "token_count": self.token_count,
            "stopword_hits": dict(self.stopword_hits),
            "script_counts": dict(self.script_counts),
            "zero_width_chars": self.zero_width_chars,
            "homoglyph_count": self.homoglyph_count,
            "mixed_script_tokens": self.mixed_script_tokens,
            "region_mismatch": self.region_mismatch,
            "warnings": list(self.warnings),
            "risk_score": round(self.risk_score, 2),
        }


def _classify_char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for family in (
        "LATIN",
        "CYRILLIC",
        "GREEK",
        "ARABIC",
        "DEVANAGARI",
        "HEBREW",
        "CJK",
        "HANGUL",
        "HIRAGANA",
        "KATAKANA",
    ):
        if family in name:
            if family in {"HIRAGANA", "KATAKANA"}:
                return "JAPANESE"
            return family
    return "OTHER"


class MultiLanguageAnalyzer:
    """Rule-based language detector and Unicode spoofing analyzer (zero ML)."""

    def __init__(self, extra_stopwords: dict[str, frozenset[str]] | None = None) -> None:
        self.stopword_packs: dict[str, frozenset[str]] = dict(STOPWORD_PACKS)
        if extra_stopwords:
            for lang, words in extra_stopwords.items():
                existing = self.stopword_packs.get(lang, frozenset())
                self.stopword_packs[lang] = existing | words

    def count_scripts(self, text: str) -> tuple[dict[str, int], int]:
        """Count alphabetic characters by Unicode script and tokens mixing multiple scripts."""
        counts: Counter[str] = Counter()
        mixed_tokens = 0
        for raw_token in (text or "").split():
            token_scripts: set[str] = set()
            for ch in raw_token:
                family = _classify_char_script(ch)
                if family is not None:
                    counts[family] += 1
                    token_scripts.add(family)
            if len(token_scripts) > 1:
                mixed_tokens += 1
        return dict(counts), mixed_tokens

    def analyze(
        self,
        text: str,
        *,
        declared_region: str | None = None,
        declared_language: str | None = None,
    ) -> LanguageProfile:
        """Analyze text language, script composition, obfuscation, and region consistency."""
        norm = normalize_unicode_text(text or "")
        tokens = tokenize_unicode_words(text or "")
        script_counts, mixed_tokens = self.count_scripts(norm.normalized_text)

        stopword_hits: dict[str, int] = {}
        for lang, pack in self.stopword_packs.items():
            hits = sum(1 for tok in tokens if tok in pack)
            if hits > 0:
                stopword_hits[lang] = hits

        total_alpha = sum(script_counts.values())
        dominant_script = (
            max(script_counts.items(), key=lambda kv: kv[1])[0] if script_counts else "UNKNOWN"
        )

        detected_lang = "unknown"
        confidence = 0.0
        if dominant_script == "LATIN" or (
            dominant_script == "UNKNOWN" and stopword_hits
        ):
            if stopword_hits:
                best_lang, best_hits = max(stopword_hits.items(), key=lambda kv: kv[1])
                total_hits = sum(stopword_hits.values())
                detected_lang = best_lang
                confidence = min(0.99, (best_hits / max(1, total_hits)) * 0.85 + 0.14)
            elif tokens:
                detected_lang = "en"
                confidence = 0.35
        elif dominant_script == "JAPANESE":
            detected_lang = "ja"
            confidence = script_counts[dominant_script] / max(1, total_alpha)
        elif dominant_script in SCRIPT_DEFAULT_LANGUAGES:
            detected_lang = SCRIPT_DEFAULT_LANGUAGES[dominant_script]
            confidence = script_counts[dominant_script] / max(1, total_alpha)

        warnings: list[str] = []
        risk = 0.0

        if norm.zero_width_removed > 0:
            warnings.append(
                f"Removed {norm.zero_width_removed} invisible zero-width character(s)."
            )
            risk += min(25.0, 5.0 * norm.zero_width_removed)

        if norm.homoglyph_replacements > 0:
            warnings.append(
                f"Detected {norm.homoglyph_replacements} cross-script homoglyph substitution(s)."
            )
            risk += min(30.0, 8.0 * norm.homoglyph_replacements)

        if mixed_tokens > 0:
            warnings.append(
                f"Detected {mixed_tokens} mixed-script token(s) indicative of filter evasion."
            )
            risk += min(25.0, 10.0 * mixed_tokens)

        region_mismatch = False
        if declared_language and detected_lang != "unknown":
            decl_norm = declared_language.strip().lower()[:2]
            if decl_norm and decl_norm != detected_lang and confidence >= 0.65:
                region_mismatch = True
                warnings.append(
                    f"Declared language '{decl_norm}' conflicts with detected '{detected_lang}'."
                )
                risk += 14.0

        if declared_region and detected_lang != "unknown":
            reg_key = declared_region.strip().lower().split("/")[0]
            expected = REGION_EXPECTED_LANGUAGES.get(reg_key)
            if expected and detected_lang not in expected and confidence >= 0.70:
                region_mismatch = True
                warnings.append(
                    f"Language '{detected_lang}' unexpected for region '{declared_region}'."
                )
                risk += 12.0

        return LanguageProfile(
            detected_language=detected_lang,
            confidence=confidence,
            token_count=len(tokens),
            stopword_hits=stopword_hits,
            script_counts=script_counts,
            zero_width_chars=norm.zero_width_removed,
            homoglyph_count=norm.homoglyph_replacements,
            mixed_script_tokens=mixed_tokens,
            region_mismatch=region_mismatch,
            warnings=warnings,
            risk_score=min(60.0, risk),
        )
