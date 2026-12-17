"""Unit tests for Phase 68 standalone HTML verification dossier generator."""

from __future__ import annotations

from pathlib import Path

from truthlens.reports.html_dossier import HTMLDossierGenerator


def test_html_dossier_escaping_and_output(tmp_path: Path) -> None:
    gen = HTMLDossierGenerator()
    html = gen.render(
        article_id=7,
        title="<script>alert(1)</script> Breaking Claim",
        source_domain="bad.example",
        author="<b>Anon</b>",
        suspicion_score=72.5,
        assessment="High suspicion",
        explanation="Matched <img src=x onerror=alert(1)>",
        indicators=["<script>x</script> indicator"],
        rule_details=[
            {
                "rule_code": "DOMAIN_BLACKLIST",
                "rule_name": "Blocked Domain",
                "triggered": True,
                "score_delta": 40.0,
                "explanation": "Listed in blacklist",
            }
        ],
    )
    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "DOMAIN_BLACKLIST" in html

    saved = gen.write(html, tmp_path / "dossier_7.html")
    assert saved.exists()
