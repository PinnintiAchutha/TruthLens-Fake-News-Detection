"""Traditional, TF-IDF-free text analysis and Jaccard similarity algorithms."""

from __future__ import annotations

import re
from collections import Counter

_WORD_RE = re.compile(r"[A-Za-z0-9']+")
_RAW_TOKEN_RE = re.compile(r"\S+")
_MULTI_PUNCT_RE = re.compile(r"[!?]{2,}")

ENGLISH_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "he",
        "in",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "were",
        "will",
        "with",
        "who",
        "what",
        "when",
        "where",
        "why",
        "how",
        "but",
        "not",
        "they",
        "their",
        "you",
        "your",
        "we",
        "our",
    }
)


def tokenize_words(text: str) -> list[str]:
    """Extract lowercase alphanumeric tokens."""
    return _WORD_RE.findall((text or "").lower())


def content_tokens(text: str) -> list[str]:
    """Extract meaningful tokens excluding common English stopwords and 1-char noise."""
    return [tok for tok in tokenize_words(text) if len(tok) > 1 and tok not in ENGLISH_STOPWORDS]


def build_word_ngrams(tokens: list[str], n: int = 3) -> set[tuple[str, ...]]:
    """Construct a set of contiguous word n-grams for Jaccard shingle comparison."""
    if not tokens:
        return set()
    if len(tokens) < n:
        return {tuple(tokens)}
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


def jaccard_similarity(set_a: set[tuple[str, ...]], set_b: set[tuple[str, ...]]) -> float:
    """Compute exact Jaccard similarity |A ∩ B| / |A ∪ B| in [0.0, 1.0]."""
    if not set_a and not set_b:
        return 0.0
    union = set_a | set_b
    if not union:
        return 0.0
    return len(set_a & set_b) / len(union)


def text_jaccard_similarity(text_a: str, text_b: str, *, ngram_size: int = 3) -> float:
    """Compute traditional word n-gram Jaccard similarity between two texts."""
    shingles_a = build_word_ngrams(tokenize_words(text_a), n=ngram_size)
    shingles_b = build_word_ngrams(tokenize_words(text_b), n=ngram_size)
    return round(jaccard_similarity(shingles_a, shingles_b), 4)


def repeated_phrase_metrics(text: str, *, ngram_size: int = 3) -> dict[str, float | int]:
    """Measure repeated multi-word phrases indicative of spam or template copy."""
    tokens = tokenize_words(text)
    if len(tokens) < ngram_size * 2:
        return {"total_ngrams": 0, "repeated_occurrences": 0, "repetition_ratio": 0.0}

    ngrams = [tuple(tokens[i : i + ngram_size]) for i in range(len(tokens) - ngram_size + 1)]
    counts = Counter(ngrams)
    repeated_occurrences = sum(cnt - 1 for cnt in counts.values() if cnt > 1)
    ratio = repeated_occurrences / len(ngrams)
    return {
        "total_ngrams": len(ngrams),
        "repeated_occurrences": repeated_occurrences,
        "repetition_ratio": round(ratio, 4),
    }


def punctuation_and_caps_metrics(title: str, content: str) -> dict[str, float | int]:
    """Compute exclamation/question burst counts and uppercase shouting token ratio."""
    combined = f"{title or ''} {content or ''}".strip()
    exclamations = combined.count("!")
    questions = combined.count("?")
    multi_bursts = len(_MULTI_PUNCT_RE.findall(combined))

    raw_tokens = _RAW_TOKEN_RE.findall(combined)
    alpha_tokens = [tok for tok in raw_tokens if any(ch.isalpha() for ch in tok)]
    caps_tokens = [
        tok
        for tok in alpha_tokens
        if len(tok) >= 3 and tok.isupper()
    ]
    caps_ratio = (len(caps_tokens) / len(alpha_tokens)) if alpha_tokens else 0.0
    punct_density = (exclamations + questions) / max(1, len(alpha_tokens))

    return {
        "exclamation_count": exclamations,
        "question_count": questions,
        "multi_punct_bursts": multi_bursts,
        "all_caps_tokens": len(caps_tokens),
        "caps_ratio": round(caps_ratio, 4),
        "punct_density": round(punct_density, 4),
    }


def headline_body_overlap(title: str, content: str) -> dict[str, float | int]:
    """Measure meaningful headline-word containment within the article body."""
    title_terms = set(content_tokens(title))
    body_terms = set(content_tokens(content))
    if not title_terms or not body_terms:
        return {"title_term_count": len(title_terms), "matched_terms": 0, "overlap_ratio": 0.0}
    matched = title_terms & body_terms
    return {
        "title_term_count": len(title_terms),
        "matched_terms": len(matched),
        "overlap_ratio": round(len(matched) / len(title_terms), 4),
    }
