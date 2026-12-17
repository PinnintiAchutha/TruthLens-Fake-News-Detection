"""Self-contained offline HTML verification dossier generator with strict XSS escaping."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from truthlens.security.sanitizer import escape_html


class HTMLDossierGenerator:
    """Renders standalone printable HTML dossiers for verified news articles."""

    def render(
        self,
        *,
        article_id: int,
        title: str,
        source_domain: str | None,
        author: str | None,
        suspicion_score: float,
        assessment: str,
        explanation: str,
        indicators: list[str],
        rule_details: list[dict[str, Any]],
    ) -> str:
        safe_title = escape_html(title)
        safe_domain = escape_html(source_domain or "Direct Text")
        safe_author = escape_html(author or "Unknown")
        safe_assess = escape_html(assessment)
        safe_expl = escape_html(explanation)
        generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

        ind_items = "".join(f"<li>{escape_html(i)}</li>" for i in indicators) or (
            "<li>No suspicious indicators triggered.</li>"
        )
        rows = []
        for rd in rule_details:
            code = escape_html(str(rd.get("rule_code") or ""))
            name = escape_html(str(rd.get("rule_name") or ""))
            trig = "Triggered" if rd.get("triggered") else "Clear"
            delta = float(rd.get("score_delta") or 0.0)
            expl = escape_html(str(rd.get("explanation") or ""))
            rows.append(
                f"<tr><td><code>{code}</code></td><td>{name}</td>"
                f"<td>{trig}</td><td>{delta:+.1f}</td><td>{expl}</td></tr>"
            )
        rules_html = "\n".join(rows)

        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>TruthLens Dossier #{article_id}</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:920px;margin:2rem auto;"
            "color:#0f172a;line-height:1.5}table{width:100%;border-collapse:collapse}"
            "th,td{border:1px solid #cbd5e1;padding:.5rem;text-align:left;font-size:.9rem}"
            "th{background:#f1f5f9}.badge{padding:.25rem .6rem;border-radius:4px;"
            "background:#e2e8f0;font-weight:600}</style></head><body>"
            f"<h1>TruthLens Verification Dossier #{article_id}</h1>"
            f"<p><strong>Title:</strong> {safe_title}<br>"
            f"<strong>Domain:</strong> {safe_domain} | <strong>Author:</strong> {safe_author}<br>"
            f"<strong>Generated:</strong> {generated}</p>"
            f"<p><span class='badge'>{safe_assess} ({suspicion_score:.1f}/100)</span></p>"
            f"<p>{safe_expl}</p>"
            f"<h2>Indicators</h2><ul>{ind_items}</ul>"
            "<h2>Rule Breakdown</h2><table><thead><tr><th>Code</th><th>Rule</th>"
            "<th>Status</th><th>Delta</th><th>Explanation</th></tr></thead>"
            f"<tbody>{rules_html}</tbody></table></body></html>"
        )

    def write(self, html_content: str, output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(html_content, encoding="utf-8")
        return output_path
