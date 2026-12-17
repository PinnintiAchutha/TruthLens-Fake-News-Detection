"""Language-independent Unicode normalization and obfuscation detection (zero AI/ML)."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_WHITESPACE_RE = re.compile(r"\s+")
_UNICODE_WORD_RE = re.compile(r"[^\W_]+(?:'[^\W_]+)*", re.UNICODE)

# Common Cyrillic/Greek lookalike homoglyphs used to evade keyword filters
HOMOGLYPH_MAP: dict[str, str] = {
    "\u0430": "a",  # Cyrillic small a
    "\u0410": "A",
    "\u0435": "e",  # Cyrillic small ie
    "\u0415": "E",
    "\u0456": "i",  # Cyrillic small dotted i
    "\u0406": "I",
    "\u043e": "o",  # Cyrillic small o
    "\u041e": "O",
    "\u0440": "p",  # Cyrillic small er
    "\u0420": "P",
    "\u0441": "c",  # Cyrillic small es
    "\u0421": "C",
    "\u0443": "y",  # Cyrillic small u
    "\u0445": "x",  # Cyrillic small ha
    "\u0425": "X",
    "\u043a": "k",  # Cyrillic small ka
    "\u041c": "M",
    "\u0422": "T",
    "\u041d": "H",
    "\u0412": "B",
    "\u03b1": "a",  # Greek alpha
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03b5": "e",  # Greek epsilon
    "\u03ba": "k",  # Greek kappa
}


@dataclass(frozen=True, slots=True)
class TextNormalizationResult:
    """Normalized text variants and script/obfuscation diagnostics."""

    original_length: int
    normalized_text: str
    folded_text: str
    zero_width_removed: int
    homoglyph_replacements: int
    scripts_detected: tuple[str, ...]
    is_mixed_script_word_present: bool


def _char_script_family(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "DEVANAGARI", "CJK", "HANGUL"):
        if script in name:
            return script
    return "OTHER"


def strip_diacritics(text: str) -> str:
    """Fold accented characters (e.g. café -> cafe) deterministically using NFKD."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def normalize_unicode_text(text: str) -> TextNormalizationResult:
    """Normalize arbitrary Unicode text cleanly while flagging zero-width/homoglyph evasion."""
    raw = text or ""
    nfkc = unicodedata.normalize("NFKC", raw)

    zw_matches = _ZERO_WIDTH_RE.findall(nfkc)
    cleaned = _ZERO_WIDTH_RE.sub("", nfkc)

    # Detect mixed-script words (strong indicator of intentional homoglyph spoofing)
    mixed_script_found = False
    scripts: set[str] = set()
    for word in _UNICODE_WORD_RE.findall(cleaned):
        word_scripts = {s for ch in word if (s := _char_script_family(ch)) is not None}
        scripts.update(word_scripts)
        if len(word_scripts) > 1:
            mixed_script_found = True

    # Apply homoglyph folding only on words mixing Latin with Cyrillic/Greek lookalikes,
    # or produce folded_text with full homoglyph + diacritic folding for matching.
    replaced_chars: list[str] = []
    homoglyph_count = 0
    for ch in cleaned:
        mapped = HOMOGLYPH_MAP.get(ch)
        if mapped is not None and ("LATIN" in scripts or mixed_script_found):
            replaced_chars.append(mapped)
            homoglyph_count += 1
        else:
            replaced_chars.append(ch)

    homoglyph_folded = "".join(replaced_chars)
    normalized_text = _WHITESPACE_RE.sub(" ", cleaned).strip()
    folded_text = _WHITESPACE_RE.sub(" ", strip_diacritics(homoglyph_folded)).strip().lower()

    return TextNormalizationResult(
        original_length=len(raw),
        normalized_text=normalized_text,
        folded_text=folded_text,
        zero_width_removed=len(zw_matches),
        homoglyph_replacements=homoglyph_count,
        scripts_detected=tuple(sorted(scripts)),
        is_mixed_script_word_present=mixed_script_found,
    )


def tokenize_unicode_words(text: str) -> list[str]:
    """Language-independent word tokenization using Unicode word boundaries."""
    norm = normalize_unicode_text(text)
    return _UNICODE_WORD_RE.findall(norm.folded_text)
