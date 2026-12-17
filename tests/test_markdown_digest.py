"""Unit tests for Phase 69 Markdown digest generator."""

from __future__ import annotations

from pathlib import Path

from truthlens.reports.markdown_digest import MarkdownDigestGenerator


def test_markdown_digest_rendering_and_write(tmp_path: Path) -> None:
    gen = MarkdownDigestGenerator()
    md = gen.render_article_brief(
        article_id=42,
        title="Parliament approves grid budget",
        source_domain="reuters.com",
        suspicion_score=12.0,
        assessment="Low suspicion",
        explanation="Whitelisted domain with strong citations.",
        indicators=[],
        rule_details=[
            {
                "rule_code": "DOMAIN_WHITELIST",
                "triggered": True,
                "score_delta": -20.0,
                "explanation": "Trusted domain match | primary wire.",
            }
        ],
    )
    assert "# TruthLens Verification Brief — Article #42" in md
    assert "| `DOMAIN_WHITELIST` | Yes | -20.0 |" in md
    out = gen.write_markdown(md, tmp_path / "brief_42.md")
    assert out.exists()
