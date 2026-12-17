"""Structured multi-audience deterministic explanation formatter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class FormattedExplanation:
    """Multi-audience deterministic verification summary bundle."""

    audience: str
    headline: str
    summary_text: str
    bullet_points: list[str]
    disclaimer: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "audience": self.audience,
            "headline": self.headline,
            "summary_text": self.summary_text,
            "bullet_points": list(self.bullet_points),
            "disclaimer": self.disclaimer,
        }


EPISTEMIC_NOTE = (
    "Deterministic rule-based heuristics only (zero AI/ML). "
    "Scores reflect structural risk indicators, not automated truth verdicts."
)


class ExplanationTemplateFormatter:
    """Formats rule evaluation breakdowns for analysts, executives, and readers."""

    def format_for_audience(
        self,
        *,
        audience: str,
        title: str,
        suspicion_score: float,
        assessment: str,
        rule_details: list[dict[str, Any]],
        indicators: list[str],
    ) -> FormattedExplanation:
        aud = (audience or "analyst").strip().lower()
        triggered = [r for r in rule_details if r.get("triggered")]
        triggered.sort(key=lambda r: abs(float(r.get("score_delta", 0.0))), reverse=True)

        if aud == "executive":
            top_factors = [
                f"{r.get('rule_name', r.get('rule_code'))}: {float(r.get('score_delta', 0)):+.1f}"
                for r in triggered[:3]
            ]
            summary = (
                f"Article '{title[:80]}' scored {suspicion_score:.1f}/100 ({assessment}) "
                f"with {len(triggered)} rule(s) triggered."
            )
            return FormattedExplanation(
                audience="executive",
                headline=f"{assessment} ({suspicion_score:.1f}/100)",
                summary_text=summary,
                bullet_points=top_factors or ["No risk rules triggered."],
                disclaimer=EPISTEMIC_NOTE,
            )

        if aud == "public":
            bullets = list(indicators[:5]) if indicators else [
                "No major structural or source-registry red flags were triggered."
            ]
            summary = (
                f"TruthLens assigned a {assessment.lower()} profile "
                f"({suspicion_score:.1f}/100) based on {len(triggered)} transparent rule checks."
            )
            return FormattedExplanation(
                audience="public",
                headline=f"Verification Transparency Card: {assessment}",
                summary_text=summary,
                bullet_points=bullets,
                disclaimer=EPISTEMIC_NOTE,
            )

        # Default: technical analyst brief
        bullets = [
            (
                f"[{r.get('rule_code')}] ({float(r.get('score_delta', 0)):+.1f}) "
                f"{r.get('explanation', '')}"
            ).strip()
            for r in triggered
        ]
        summary = (
            f"Technical Rule Audit for '{title[:80]}': score={suspicion_score:.2f}, "
            f"assessment='{assessment}', triggered={len(triggered)}/{len(rule_details)}."
        )
        return FormattedExplanation(
            audience="analyst",
            headline=f"Analyst Audit: {assessment} ({suspicion_score:.2f})",
            summary_text=summary,
            bullet_points=bullets or ["All executed rules returned neutral/negative risk."],
            disclaimer=EPISTEMIC_NOTE,
        )
