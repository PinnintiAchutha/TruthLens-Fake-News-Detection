"""Phase 32 Deterministic Batch CSV & JSON News Ingestion Service."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from dateutil import parser as date_parser
from sqlalchemy.orm import Session

from truthlens.database.models import User
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.exceptions import TruthLensError, ValidationError
from truthlens.news.service import NewsService
from truthlens.verification.engine import VerificationService
from truthlens.verification.policies import VerificationPolicyService

MAX_BATCH_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap
MAX_BATCH_ROWS = 200


class BatchIngestionService:
    """Validates, ingests, and optionally verifies CSV/JSON article batches."""

    def __init__(self, session: Session) -> None:
        self.session = session
        self.news = NewsService(session=session)
        self.verifier = VerificationService(session=session)
        self.policies = VerificationPolicyService(session=session)
        self.audit = AuditService(session=session)

    @staticmethod
    def parse_csv(raw_text: str) -> list[dict[str, Any]]:
        if len(raw_text.encode("utf-8", errors="ignore")) > MAX_BATCH_BYTES:
            raise ValidationError("Batch CSV payload exceeds 2 MiB limit.")
        stripped = raw_text.lstrip("\ufeff").strip()
        if not stripped:
            raise ValidationError("Batch CSV payload cannot be empty.")

        reader = csv.DictReader(io.StringIO(stripped))
        if not reader.fieldnames:
            raise ValidationError("CSV header row is missing.")
        normalized_headers = {h.strip().lower() for h in reader.fieldnames if h}
        if "title" not in normalized_headers or "content" not in normalized_headers:
            raise ValidationError("CSV must contain 'title' and 'content' columns.")

        rows: list[dict[str, Any]] = []
        for raw_row in reader:
            cleaned = {
                (k.strip().lower() if k else ""): (v.strip() if isinstance(v, str) else v)
                for k, v in raw_row.items()
                if k
            }
            if not any(cleaned.values()):
                continue
            rows.append(cleaned)
            if len(rows) > MAX_BATCH_ROWS:
                raise ValidationError(f"Batch exceeds maximum of {MAX_BATCH_ROWS} rows.")

        if not rows:
            raise ValidationError("CSV contains zero data rows.")
        return rows

    @staticmethod
    def parse_json(raw_text: str) -> list[dict[str, Any]]:
        if len(raw_text.encode("utf-8", errors="ignore")) > MAX_BATCH_BYTES:
            raise ValidationError("Batch JSON payload exceeds 2 MiB limit.")
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid JSON batch payload: {exc.msg}") from exc

        items = parsed.get("articles") if isinstance(parsed, dict) else parsed
        if not isinstance(items, list) or not items:
            raise ValidationError("JSON batch must be a non-empty list or {'articles': [...]}.")
        if len(items) > MAX_BATCH_ROWS:
            raise ValidationError(f"Batch exceeds maximum of {MAX_BATCH_ROWS} rows.")
        if not all(isinstance(item, dict) for item in items):
            raise ValidationError("Every JSON batch item must be an object.")
        return items

    def ingest_records(
        self,
        records: list[dict[str, Any]],
        *,
        verify_immediately: bool = True,
        policy_slug: str | None = None,
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> dict[str, Any]:
        if not records:
            raise ValidationError("Batch must contain at least one article record.")
        if len(records) > MAX_BATCH_ROWS:
            raise ValidationError(f"Batch exceeds maximum of {MAX_BATCH_ROWS} rows.")

        clean_policy_slug = policy_slug.strip() if isinstance(policy_slug, str) else None
        if clean_policy_slug:
            self.policies.ensure_defaults()
            self.policies.get_by_slug(clean_policy_slug)

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0

        for idx, row in enumerate(records, start=1):
            try:
                pub_dt = None
                raw_pub = row.get("published_at")
                if isinstance(raw_pub, str) and raw_pub.strip():
                    try:
                        pub_dt = date_parser.parse(raw_pub.strip())
                    except (ValueError, TypeError) as exc:
                        raise ValidationError(f"Invalid published_at '{raw_pub}'.") from exc

                raw_cat = row.get("category_id")
                cat_id = int(raw_cat) if raw_cat not in (None, "") else None

                article = self.news.submit_text_article(
                    title=str(row.get("title") or ""),
                    content=str(row.get("content") or ""),
                    source_url=str(row.get("source_url") or "").strip() or None,
                    author=str(row.get("author") or "").strip() or None,
                    published_at=pub_dt,
                    category_id=cat_id,
                    actor=actor,
                    ip_address=ip_address,
                )

                score: float | None = None
                assessment: str | None = None
                if verify_immediately:
                    ver = self.verifier.verify_article(
                        article,
                        actor=actor,
                        trigger_reason="batch_ingestion",
                        ip_address=ip_address,
                    )
                    if clean_policy_slug:
                        evaluated = self.policies.evaluate_with_policy(
                            article,
                            policy_slug=clean_policy_slug,
                        )
                        score = float(evaluated.suspicion_score)
                        assessment = str(evaluated.assessment)
                    else:
                        score = ver.suspicion_score
                        assessment = ver.assessment

                succeeded += 1
                results.append(
                    {
                        "row_index": idx,
                        "status": "created",
                        "article_id": article.id,
                        "title": article.title,
                        "suspicion_score": score,
                        "assessment": assessment,
                        "error": None,
                    }
                )
            except (TruthLensError, ValueError) as exc:
                failed += 1
                msg = exc.message if isinstance(exc, TruthLensError) else str(exc)
                results.append(
                    {
                        "row_index": idx,
                        "status": "error",
                        "article_id": None,
                        "title": str(row.get("title") or "")[:80],
                        "suspicion_score": None,
                        "assessment": None,
                        "error": msg,
                    }
                )

        self.audit.log(
            action="news.batch_ingested",
            resource_type="news_article",
            actor=actor,
            ip_address=ip_address,
            details={"total": len(records), "succeeded": succeeded, "failed": failed},
        )
        return {
            "total_rows": len(records),
            "succeeded": succeeded,
            "failed": failed,
            "results": results,
        }

    def ingest_payload(
        self,
        raw_text: str,
        *,
        fmt: str,
        verify_immediately: bool = True,
        policy_slug: str | None = None,
        actor: User | None = None,
        ip_address: str | None = None,
    ) -> dict[str, Any]:
        clean_fmt = fmt.strip().lower()
        if clean_fmt == "csv":
            records = self.parse_csv(raw_text)
        elif clean_fmt == "json":
            records = self.parse_json(raw_text)
        else:
            raise ValidationError("Batch format must be 'csv' or 'json'.")

        return self.ingest_records(
            records,
            verify_immediately=verify_immediately,
            policy_slug=policy_slug,
            actor=actor,
            ip_address=ip_address,
        )
