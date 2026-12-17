"""Prometheus/OpenMetrics text exposition formatter for TruthLens telemetry."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from truthlens.database.models import (
    BlockedDomain,
    ErrorLog,
    NewsArticle,
    TrustedDomain,
    VerificationResult,
)


def _prom_line(name: str, value: float | int, labels: dict[str, str] | None = None) -> str:
    if labels:
        lbl_str = ",".join(
            f'{k}="{str(v).replace(chr(34), "")}"' for k, v in sorted(labels.items())
        )
        return f"{name}{{{lbl_str}}} {value}"
    return f"{name} {value}"


class PrometheusMetricsExporter:
    """Formats deterministic TruthLens platform metrics in OpenMetrics text format."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def render_text(self) -> str:
        total_articles = int(
            self.session.scalar(select(func.count()).select_from(NewsArticle)) or 0
        )
        total_results = int(
            self.session.scalar(select(func.count()).select_from(VerificationResult)) or 0
        )
        avg_exec_ms = float(
            self.session.scalar(select(func.avg(VerificationResult.execution_ms))) or 0.0
        )
        open_errors = int(
            self.session.scalar(
                select(func.count()).select_from(ErrorLog).where(ErrorLog.resolved.is_(False))
            )
            or 0
        )
        trusted_count = int(
            self.session.scalar(select(func.count()).select_from(TrustedDomain)) or 0
        )
        blocked_count = int(
            self.session.scalar(select(func.count()).select_from(BlockedDomain)) or 0
        )

        assessment_rows = self.session.execute(
            select(VerificationResult.assessment, func.count(VerificationResult.id)).group_by(
                VerificationResult.assessment
            )
        ).all()

        lines = [
            "# HELP truthlens_articles_total Total ingested news articles",
            "# TYPE truthlens_articles_total counter",
            _prom_line("truthlens_articles_total", total_articles),
            "# HELP truthlens_verifications_total Total completed rule-based verifications",
            "# TYPE truthlens_verifications_total counter",
            _prom_line("truthlens_verifications_total", total_results),
            "# HELP truthlens_verification_avg_duration_ms Mean engine evaluation latency",
            "# TYPE truthlens_verification_avg_duration_ms gauge",
            _prom_line("truthlens_verification_avg_duration_ms", round(avg_exec_ms, 3)),
            "# HELP truthlens_open_errors_total Unresolved application error count",
            "# TYPE truthlens_open_errors_total gauge",
            _prom_line("truthlens_open_errors_total", open_errors),
            "# HELP truthlens_registry_domains_total Domains in trusted/blocked registries",
            "# TYPE truthlens_registry_domains_total gauge",
            _prom_line("truthlens_registry_domains_total", trusted_count, {"list": "trusted"}),
            _prom_line("truthlens_registry_domains_total", blocked_count, {"list": "blocked"}),
            "# HELP truthlens_verifications_by_assessment Verifications grouped by assessment",
            "# TYPE truthlens_verifications_by_assessment gauge",
        ]
        for assess, cnt in assessment_rows:
            lines.append(
                _prom_line(
                    "truthlens_verifications_by_assessment",
                    int(cnt),
                    {"assessment": str(assess)},
                )
            )
        return "\n".join(lines) + "\n"
