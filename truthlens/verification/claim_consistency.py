"""Deterministic cross-paragraph and multi-article claim consistency analyzer."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from truthlens.verification.normalizer import normalize_unicode_text
from truthlens.verification.similarity import content_tokens, jaccard_similarity

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_NUMBER_RE = re.compile(r"\b\d+(?:[.,]\d+)?%?\b")

NEGATION_MARKERS: frozenset[str] = frozenset(
    {
        "not",
        "never",
        "no",
        "none",
        "neither",
        "cannot",
        "can't",
        "won't",
        "didn't",
        "doesn't",
        "isn't",
        "aren't",
        "denied",
        "denies",
        "false",
        "fabricated",
        "debunked",
        "refuted",
    }
)

AFFIRMATION_MARKERS: frozenset[str] = frozenset(
    {
        "confirmed",
        "verified",
        "proven",
        "approved",
        "enacted",
        "passed",
        "true",
        "authentic",
        "official",
    }
)


@dataclass(frozen=True, slots=True)
class ClaimConflict:
    """Detected contradiction or numeric discrepancy between two statements."""

    conflict_type: str  # polarity_flip | numeric_discrepancy | stance_conflict
    statement_a: str
    statement_b: str
    shared_terms: tuple[str, ...]
    severity: float
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "conflict_type": self.conflict_type,
            "statement_a": self.statement_a,
            "statement_b": self.statement_b,
            "shared_terms": list(self.shared_terms),
            "severity": round(self.severity, 2),
            "explanation": self.explanation,
        }


@dataclass(slots=True)
class ConsistencyReport:
    """Structured consistency audit for internal paragraphs or multi-source clusters."""

    statement_count: int
    conflicts: list[ClaimConflict] = field(default_factory=list)
    consistency_score: float = 100.0
    risk_score: float = 0.0
    summary: str = "No internal claim contradictions detected."

    def to_dict(self) -> dict[str, Any]:
        return {
            "statement_count": self.statement_count,
            "conflict_count": len(self.conflicts),
            "consistency_score": round(self.consistency_score, 2),
            "risk_score": round(self.risk_score, 2),
            "summary": self.summary,
            "conflicts": [c.to_dict() for c in self.conflicts],
        }


def _extract_statements(text: str) -> list[str]:
    norm = normalize_unicode_text(text or "").normalized_text
    if not norm:
        return []
    return [s.strip() for s in _SENTENCE_SPLIT_RE.split(norm) if len(s.strip()) >= 12]


def _polarity_state(tokens: set[str]) -> str:
    has_neg = bool(tokens & NEGATION_MARKERS)
    has_aff = bool(tokens & AFFIRMATION_MARKERS)
    if has_neg:
        return "negative"
    if has_aff:
        return "affirmative"
    return "neutral"


def _numeric_tokens(text: str) -> set[str]:
    return {m.group(0).rstrip(".,") for m in _NUMBER_RE.finditer(text)}


class ClaimConsistencyAnalyzer:
    """Detects internal contradictions and cross-article stance/number discrepancies."""

    def __init__(self, *, min_shared_ratio: float = 0.30) -> None:
        self.min_shared_ratio = min_shared_ratio

    def _compare_pair(self, stmt_a: str, stmt_b: str) -> list[ClaimConflict]:
        toks_a = {
            t
            for t in content_tokens(stmt_a)
            if t not in NEGATION_MARKERS and t not in AFFIRMATION_MARKERS and not t.isdigit()
        }
        toks_b = {
            t
            for t in content_tokens(stmt_b)
            if t not in NEGATION_MARKERS and t not in AFFIRMATION_MARKERS and not t.isdigit()
        }
        if len(toks_a) < 3 or len(toks_b) < 3:
            return []

        shared = sorted(toks_a & toks_b)
        overlap = jaccard_similarity(
            {(t,) for t in toks_a},
            {(t,) for t in toks_b},
        )
        if len(shared) < 2 or overlap < self.min_shared_ratio:
            return []

        conflicts: list[ClaimConflict] = []
        raw_a = set(normalize_unicode_text(stmt_a).folded_text.split())
        raw_b = set(normalize_unicode_text(stmt_b).folded_text.split())
        pol_a = _polarity_state(raw_a)
        pol_b = _polarity_state(raw_b)

        if {pol_a, pol_b} == {"affirmative", "negative"} or (
            ("negative" in {pol_a, pol_b}) and pol_a != pol_b and overlap >= self.min_shared_ratio
        ):
            conflicts.append(
                ClaimConflict(
                    conflict_type="polarity_flip",
                    statement_a=stmt_a[:220],
                    statement_b=stmt_b[:220],
                    shared_terms=tuple(shared[:8]),
                    severity=18.0,
                    explanation="Statements share core subject terms with opposing polarity.",
                )
            )

        nums_a = _numeric_tokens(stmt_a)
        nums_b = _numeric_tokens(stmt_b)
        if nums_a and nums_b and nums_a != nums_b and overlap >= self.min_shared_ratio:
            conflicts.append(
                ClaimConflict(
                    conflict_type="numeric_discrepancy",
                    statement_a=stmt_a[:220],
                    statement_b=stmt_b[:220],
                    shared_terms=tuple(shared[:8]),
                    severity=14.0,
                    explanation=(
                        f"Conflicting figures reported ({sorted(nums_a)} vs {sorted(nums_b)})."
                    ),
                )
            )
        return conflicts

    def analyze_article(self, *, title: str, content: str) -> ConsistencyReport:
        """Check internal claim consistency across title and body statements."""
        statements = _extract_statements(f"{title or ''}. {content or ''}")
        conflicts: list[ClaimConflict] = []
        for idx in range(len(statements)):
            for jdx in range(idx + 1, len(statements)):
                conflicts.extend(self._compare_pair(statements[idx], statements[jdx]))

        total_sev = sum(c.severity for c in conflicts)
        risk = round(min(50.0, total_sev), 2)
        consistency = round(max(0.0, 100.0 - risk * 1.6), 2)
        summary = (
            f"Detected {len(conflicts)} internal claim conflict(s)."
            if conflicts
            else "No internal claim contradictions detected."
        )
        return ConsistencyReport(
            statement_count=len(statements),
            conflicts=conflicts,
            consistency_score=consistency,
            risk_score=risk,
            summary=summary,
        )

    def compare_articles(
        self, articles: list[tuple[str, str]]
    ) -> ConsistencyReport:
        """Compare claims across multiple (title, content) articles."""
        extracted: list[tuple[int, list[str]]] = [
            (idx, _extract_statements(f"{t}. {c}")) for idx, (t, c) in enumerate(articles)
        ]
        total_stmts = sum(len(stmts) for _, stmts in extracted)
        conflicts: list[ClaimConflict] = []
        for i in range(len(extracted)):
            _, stmts_i = extracted[i]
            for j in range(i + 1, len(extracted)):
                _, stmts_j = extracted[j]
                for sa in stmts_i:
                    for sb in stmts_j:
                        conflicts.extend(self._compare_pair(sa, sb))

        total_sev = sum(c.severity for c in conflicts)
        risk = round(min(60.0, total_sev), 2)
        consistency = round(max(0.0, 100.0 - risk * 1.4), 2)
        summary = (
            f"Detected {len(conflicts)} cross-article contradiction(s)."
            if conflicts
            else "Corroborated articles show consistent core claims."
        )
        return ConsistencyReport(
            statement_count=total_stmts,
            conflicts=conflicts,
            consistency_score=consistency,
            risk_score=risk,
            summary=summary,
        )
