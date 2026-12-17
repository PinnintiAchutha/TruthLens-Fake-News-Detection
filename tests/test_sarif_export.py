"""Unit tests for Phase 67 SARIF v2.1.0 and JSON-LD ClaimReview exporter."""

from __future__ import annotations

import json
from pathlib import Path

from truthlens.reports.sarif_export import StructuredBundleExporter


def test_sarif_and_jsonld_export(tmp_path: Path) -> None:
    exporter = StructuredBundleExporter()
    details = [
        {
            "rule_code": "DOMAIN_BLACKLIST",
            "rule_name": "Blocked Domain",
            "category": "source",
            "triggered": True,
            "score_delta": 40.0,
            "explanation": "Domain is blacklisted.",
        },
        {
            "rule_code": "SUSPICIOUS_KEYWORDS",
            "rule_name": "Suspicious Keywords",
            "category": "language",
            "triggered": False,
            "score_delta": 0.0,
            "explanation": "None.",
        },
    ]

    sarif = exporter.to_sarif(
        article_id=12,
        title="Hoax alert",
        source_url="https://hoax.example/story",
        suspicion_score=65.0,
        assessment="High suspicion",
        rule_details=details,
    )
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["level"] == "error"

    out_file = exporter.write_sarif_file(sarif, tmp_path / "audit.sarif")
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["runs"][0]["properties"]["article_id"] == 12

    jsonld = exporter.to_jsonld_claim_review(
        article_id=12,
        title="Hoax alert",
        source_url="https://hoax.example/story",
        suspicion_score=65.0,
        assessment="High suspicion",
        explanation="Deterministic rule indicators triggered.",
    )
    assert jsonld["@type"] == "ClaimReview"
    assert jsonld["reviewRating"]["ratingValue"] == 65.0
