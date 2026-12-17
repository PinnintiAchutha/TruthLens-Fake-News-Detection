"""Deterministic SARIF v2.1.0 and JSON-LD structured verification exporter."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


class StructuredBundleExporter:
    """Exports verification results as SARIF v2.1.0 or JSON-LD ClaimReview artifacts."""

    def to_sarif(
        self,
        *,
        article_id: int,
        title: str,
        source_url: str | None,
        suspicion_score: float,
        assessment: str,
        rule_details: list[dict[str, Any]],
        engine_version: str = "1.0.0",
    ) -> dict[str, Any]:
        rules_meta: list[dict[str, Any]] = []
        results: list[dict[str, Any]] = []
        seen_rule_ids: set[str] = set()

        for rd in rule_details:
            code = str(rd.get("rule_code") or "RULE")
            if code not in seen_rule_ids:
                seen_rule_ids.add(code)
                rules_meta.append(
                    {
                        "id": code,
                        "name": str(rd.get("rule_name") or code),
                        "shortDescription": {"text": str(rd.get("rule_name") or code)},
                        "properties": {"category": str(rd.get("category") or "general")},
                    }
                )
            if rd.get("triggered"):
                delta = float(rd.get("score_delta") or 0.0)
                level = "error" if delta >= 25.0 else ("warning" if delta > 0 else "note")
                results.append(
                    {
                        "ruleId": code,
                        "level": level,
                        "message": {"text": str(rd.get("explanation") or "")},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": source_url or f"truthlens://article/{article_id}"
                                    }
                                }
                            }
                        ],
                        "properties": {"score_delta": round(delta, 2)},
                    }
                )

        return {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "TruthLens Deterministic Engine",
                            "semanticVersion": engine_version,
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                    "properties": {
                        "article_id": article_id,
                        "title": title,
                        "suspicion_score": round(suspicion_score, 2),
                        "assessment": assessment,
                        "generated_at": datetime.now(UTC).isoformat(),
                    },
                }
            ],
        }

    def to_jsonld_claim_review(
        self,
        *,
        article_id: int,
        title: str,
        source_url: str | None,
        suspicion_score: float,
        assessment: str,
        explanation: str,
    ) -> dict[str, Any]:
        return {
            "@context": "https://schema.org",
            "@type": "ClaimReview",
            "identifier": f"truthlens-article-{article_id}",
            "datePublished": datetime.now(UTC).date().isoformat(),
            "claimReviewed": title,
            "itemReviewed": {
                "@type": "CreativeWork",
                "url": source_url or f"truthlens://article/{article_id}",
            },
            "author": {
                "@type": "Organization",
                "name": "TruthLens Deterministic Verification Platform",
            },
            "reviewRating": {
                "@type": "Rating",
                "ratingValue": round(suspicion_score, 2),
                "bestRating": 0,
                "worstRating": 100,
                "alternateName": assessment,
            },
            "reviewBody": explanation,
        }

    def write_sarif_file(self, payload: dict[str, Any], output_path: Path) -> Path:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return output_path
