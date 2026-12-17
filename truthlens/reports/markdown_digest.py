"""Deterministic Markdown briefing and audit digest generator for newsrooms."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class MarkdownDigestGenerator:
    """Renders structured Markdown briefings for verifications and weekly digests."""

    def render_article_brief(
        self,
        *,
        article_id: int,
        title: str,
        source_domain: str | None,
        suspicion_score: float,
        assessment: str,
        explanation: str,
        indicators: list[str],
        rule_details: list[dict[str, Any]],
    ) -> str:
        ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
        lines = [
            f"# TruthLens Verification Brief — Article #{article_id}",
            "",
            f"- **Headline:** {title}",
            f"- **Source Domain:** `{source_domain or 'Direct Text'}`",
            f"- **Suspicion Score:** `{suspicion_score:.2f} / 100`",
            f"- **Assessment:** **{assessment}**",
            f"- **Generated:** {ts}",
            "",
            "## Summary",
            explanation,
            "",
            "## Warning Indicators",
        ]
        if indicators:
            lines.extend(f"- {ind}" for ind in indicators)
        else:
            lines.append("- None triggered.")

        lines.extend(
            [
                "",
                "## Rule Evaluation Table",
                "",
                "| Rule Code | Triggered | Delta | Explanation |",
                "|---|---:|---:|---|",
            ]
        )
        for rd in rule_details:
            code = str(rd.get("rule_code") or "")
            trig = "Yes" if rd.get("triggered") else "No"
            delta = float(rd.get("score_delta") or 0.0)
            expl = str(rd.get("explanation") or "").replace("|", "\\|")
            lines.append(f"| `{code}` | {trig} | {delta:+.1f} | {expl} |")
        return "\n".join(lines) + "\n"

    def write_markdown(self, content: str, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")
        return output_path
