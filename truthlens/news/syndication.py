"""Deterministic wire-service attribution and syndication chain detector."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.normalizer import tokenize_unicode_words
from truthlens.verification.similarity import build_word_ngrams, jaccard_similarity

WIRE_PREFIX_PATTERNS: dict[str, re.Pattern[str]] = {
    "Associated Press": re.compile(
        r"\b(?:associated\s+press|\(ap\)|ap\s+news)\b",
        re.IGNORECASE,
    ),
    "Reuters": re.compile(r"\b(?:reuters|\(reuters\)|thomson\s+reuters)\b", re.IGNORECASE),
    "Agence France-Presse": re.compile(r"\b(?:afp|agence\s+france-presse)\b", re.IGNORECASE),
    "Bloomberg": re.compile(r"\b(?:bloomberg\s+news|\(bloomberg\))\b", re.IGNORECASE),
}

_DATELINE_RE = re.compile(r"^\s*([A-Z][A-Z\s,.-]{2,35})\s*(?:—|--|-)\s+")


@dataclass(slots=True)
class SyndicationProfile:
    """Wire-service attribution and rewrite-overlap assessment."""

    detected_wire_agencies: list[str] = field(default_factory=list)
    dateline_location: str | None = None
    is_wire_syndicated: bool = False
    is_likely_uncredited_reprint: bool = False
    max_source_overlap: float = 0.0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detected_wire_agencies": list(self.detected_wire_agencies),
            "dateline_location": self.dateline_location,
            "is_wire_syndicated": self.is_wire_syndicated,
            "is_likely_uncredited_reprint": self.is_likely_uncredited_reprint,
            "max_source_overlap": round(self.max_source_overlap, 4),
            "notes": list(self.notes),
        }


class WireSyndicationAnalyzer:
    """Detects wire attribution markers, datelines, and uncredited copy-paste reprints."""

    def analyze(
        self,
        *,
        content: str,
        author: str | None = None,
        reference_wire_texts: list[str] | None = None,
    ) -> SyndicationProfile:
        combined = f"{author or ''}\n{content or ''}".strip()
        agencies: list[str] = []
        for agency, pat in WIRE_PREFIX_PATTERNS.items():
            if pat.search(combined):
                agencies.append(agency)

        dateline_m = _DATELINE_RE.match(content or "")
        dateline = dateline_m.group(1).strip() if dateline_m else None

        max_overlap = 0.0
        if reference_wire_texts and content:
            art_shingles = build_word_ngrams(tokenize_unicode_words(content), n=3)
            for ref in reference_wire_texts:
                ref_shingles = build_word_ngrams(tokenize_unicode_words(ref), n=3)
                max_overlap = max(max_overlap, jaccard_similarity(art_shingles, ref_shingles))

        uncredited = max_overlap >= 0.55 and not agencies
        notes: list[str] = []
        if agencies:
            notes.append(f"Credits wire agency: {', '.join(agencies)}.")
        if dateline:
            notes.append(f"Standard newsroom dateline detected: {dateline}.")
        if uncredited:
            notes.append(
                f"High 3-gram overlap ({max_overlap:.0%}) with wire copy without attribution."
            )

        return SyndicationProfile(
            detected_wire_agencies=agencies,
            dateline_location=dateline,
            is_wire_syndicated=bool(agencies),
            is_likely_uncredited_reprint=uncredited,
            max_source_overlap=round(max_overlap, 4),
            notes=notes,
        )
