"""Internal Python REST API Blueprint (/api/v1/...) for TruthLens."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request
from flask_login import current_user, login_required, login_user, logout_user

from truthlens.admin.diagnostics import RuntimeDiagnosticsService
from truthlens.admin.policies import PolicyService, UserActivityReportService
from truthlens.analytics.cohort import CohortAnalyticsService
from truthlens.analytics.domain_leaderboard import DomainLeaderboardService
from truthlens.analytics.executive_summary import ExecutiveSummaryService
from truthlens.analytics.service import AnalyticsService
from truthlens.analytics.trends import AdvancedAnalyticsService
from truthlens.auth.service import AuthService
from truthlens.database.extensions import db
from truthlens.database.maintenance import BackupAutomationService, DatabaseOptimizerService
from truthlens.jobs.runner import job_runner
from truthlens.jobs.scheduler import LocalTaskScheduler
from truthlens.monitoring.error_tracker import PerformanceMonitorService
from truthlens.monitoring.exceptions import NotFoundError, ValidationError
from truthlens.monitoring.health import PlatformMonitorService
from truthlens.monitoring.metrics_exporter import PrometheusMetricsExporter
from truthlens.news.batch_ingestion import BatchIngestionService
from truthlens.news.extractor import URLExtractor
from truthlens.news.intelligence import NewsIntelligenceService
from truthlens.news.research import NewsResearchService
from truthlens.news.service import NewsService
from truthlens.notifications.service import NotificationService
from truthlens.reports.builder import CustomReportBuilder, ScheduledReportService
from truthlens.reports.html_dossier import HTMLDossierGenerator
from truthlens.reports.markdown_digest import MarkdownDigestGenerator
from truthlens.reports.sarif_export import StructuredBundleExporter
from truthlens.reports.templates_service import (
    DashboardCustomizationService,
    HistoricalComparisonReportService,
    ReportTemplateService,
)
from truthlens.security.rbac import permission_required
from truthlens.sources.credibility_matrix import SourceCredibilityMatrixService
from truthlens.sources.intelligence import SourceIntelligenceService
from truthlens.sources.service import SourceRegistryService
from truthlens.users.governance import AdminAuditReportService, OrganizationGovernanceService
from truthlens.users.organizations import OrganizationService, PermissionMatrixService
from truthlens.users.teams import TeamService, UserAnalyticsService
from truthlens.verification.coverage_auditor import RuleCoverageAuditor
from truthlens.verification.engine import VerificationService
from truthlens.verification.factcheck import FactCheckRegistryService
from truthlens.verification.policies import VerificationAnalyticsService, VerificationPolicyService
from truthlens.verification.rule_management import RuleManagementService
from truthlens.verification.rule_packs import RulePackEvaluator

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")


def _json_body() -> dict[str, Any]:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ValidationError("Request body must be valid JSON object.")
    return data


@api_bp.get("/health")
def health_check():
    """Lightweight service health endpoint."""
    return jsonify({"status": "ok", "service": "TruthLens", "mode": "rule-based-zero-ai"})


@api_bp.post("/auth/login")
def api_login():
    """Authenticate user session via JSON credentials."""
    payload = _json_body()
    user = AuthService().authenticate(
        identifier=str(payload.get("identifier", "")),
        password=str(payload.get("password", "")),
        ip_address=request.remote_addr,
    )
    login_user(user)
    return jsonify(
        {
            "id": user.id,
            "username": user.username,
            "role": user.role_name,
        }
    )


@api_bp.post("/auth/logout")
@login_required
def api_logout():
    """Terminate the current authenticated session."""
    logout_user()
    return jsonify({"status": "logged_out"})


@api_bp.post("/verify/text")
@permission_required("verify:news")
def api_verify_text():
    """Submit article text and return deterministic verification breakdown."""
    payload = _json_body()
    news_svc = NewsService()
    verifier = VerificationService()

    article = news_svc.submit_text_article(
        title=str(payload.get("title", "")),
        content=str(payload.get("content", "")),
        source_url=payload.get("source_url"),
        author=payload.get("author"),
        category_id=payload.get("category_id"),
        actor=current_user,
        ip_address=request.remote_addr,
    )
    result = verifier.verify_article(
        article,
        actor=current_user,
        trigger_reason="api_text",
        ip_address=request.remote_addr,
    )
    return jsonify(
        {
            "article_id": article.id,
            "verification_result_id": result.id,
            "suspicion_score": result.suspicion_score,
            "assessment": result.assessment,
            "disclaimer": result.confidence_note,
            "explanation": result.explanation,
            "indicators": json.loads(result.indicators_json),
            "rule_details": json.loads(result.rule_details_json),
            "source_reliability": json.loads(result.source_reliability_json),
        }
    ), 201


@api_bp.post("/verify/url")
@permission_required("verify:news")
def api_verify_url():
    """Fetch a public URL safely (SSRF-guarded), extract content, and verify."""
    payload = _json_body()
    url = str(payload.get("url", "")).strip()
    if not url:
        raise ValidationError("'url' field is required.")

    extractor = URLExtractor(
        timeout_seconds=current_app.config["URL_FETCH_TIMEOUT_SECONDS"],
        max_bytes=current_app.config["URL_FETCH_MAX_BYTES"],
        max_redirects=current_app.config["URL_FETCH_MAX_REDIRECTS"],
        allow_private_network=current_app.config["ALLOW_PRIVATE_NETWORK_FETCH"],
    )
    news_svc = NewsService(extractor=extractor)
    verifier = VerificationService()

    article = news_svc.submit_url_article(
        url=url,
        category_id=payload.get("category_id"),
        actor=current_user,
        ip_address=request.remote_addr,
    )
    result = verifier.verify_article(
        article,
        actor=current_user,
        trigger_reason="api_url",
        ip_address=request.remote_addr,
    )
    return jsonify(
        {
            "article_id": article.id,
            "verification_result_id": result.id,
            "title": article.title,
            "source_domain": article.source_domain,
            "suspicion_score": result.suspicion_score,
            "assessment": result.assessment,
            "disclaimer": result.confidence_note,
            "indicators": json.loads(result.indicators_json),
        }
    ), 201


@api_bp.get("/articles")
@permission_required("view:history")
def api_list_articles():
    """Paginated list of submitted articles."""
    page = request.args.get("page", default=1, type=int)
    per_page = request.args.get("per_page", default=20, type=int)
    search = request.args.get("q")
    status = request.args.get("status")
    pager = NewsService().list_articles(
        search=search, moderation_status=status, page=page, per_page=per_page
    )
    return jsonify(
        {
            "page": pager.page,
            "pages": pager.pages,
            "total": pager.total,
            "items": [
                {
                    "id": a.id,
                    "title": a.title,
                    "source_domain": a.source_domain,
                    "submission_type": a.submission_type,
                    "moderation_status": a.moderation_status,
                    "word_count": a.word_count,
                    "created_at": a.created_at.isoformat() if a.created_at else None,
                }
                for a in pager.items
            ],
        }
    )


@api_bp.get("/articles/<int:article_id>")
@permission_required("view:history")
def api_get_article(article_id: int):
    """Retrieve a single article and its latest verification result."""
    article = NewsService().get_article(article_id)
    latest = article.verification_results[-1] if article.verification_results else None
    return jsonify(
        {
            "id": article.id,
            "title": article.title,
            "content": article.content,
            "source_url": article.source_url,
            "source_domain": article.source_domain,
            "author": article.author,
            "moderation_status": article.moderation_status,
            "latest_verification": (
                {
                    "id": latest.id,
                    "suspicion_score": latest.suspicion_score,
                    "assessment": latest.assessment,
                    "indicators": json.loads(latest.indicators_json),
                    "rule_details": json.loads(latest.rule_details_json),
                }
                if latest
                else None
            ),
        }
    )


@api_bp.get("/analytics/summary")
@permission_required("view:analytics")
def api_analytics_summary():
    """Return Chart.js-ready analytics summary."""
    return jsonify(AnalyticsService(db.session).get_dashboard_summary())


@api_bp.get("/analytics/advanced")
@permission_required("view:analytics")
def api_analytics_advanced():
    """Return windowed trends, keyword analytics, and source reliability analytics."""
    days = request.args.get("days", default=30, type=int)
    return jsonify(AdvancedAnalyticsService(db.session).get_full_analytics_pack(days=days))


@api_bp.get("/sources/trusted")
@permission_required("view:history")
def api_trusted_sources():
    pager = SourceRegistryService().list_trusted_domains(
        search=request.args.get("q"),
        page=request.args.get("page", default=1, type=int),
    )
    return jsonify(
        {
            "total": pager.total,
            "items": [
                {
                    "id": d.id,
                    "domain": d.domain,
                    "organization_name": d.organization_name,
                    "trust_weight": d.trust_weight,
                    "is_active": d.is_active,
                }
                for d in pager.items
            ],
        }
    )


@api_bp.get("/sources/blocked")
@permission_required("view:history")
def api_blocked_sources():
    pager = SourceRegistryService().list_blocked_domains(
        search=request.args.get("q"),
        page=request.args.get("page", default=1, type=int),
    )
    return jsonify(
        {
            "total": pager.total,
            "items": [
                {
                    "id": d.id,
                    "domain": d.domain,
                    "reason": d.reason,
                    "severity": d.severity,
                    "is_active": d.is_active,
                }
                for d in pager.items
            ],
        }
    )


@api_bp.get("/sources/intelligence/<path:domain>")
@permission_required("view:history")
def api_source_intelligence_profile(domain: str):
    return jsonify(SourceIntelligenceService().get_domain_profile(domain))


@api_bp.get("/sources/history")
@permission_required("view:history")
def api_source_change_history():
    pager = SourceIntelligenceService().list_source_changes(
        domain=request.args.get("domain"),
        page=request.args.get("page", default=1, type=int),
    )
    return jsonify(
        {
            "total": pager.total,
            "items": [
                {
                    "entity_type": c.entity_type,
                    "domain": c.domain,
                    "field_changed": c.field_changed,
                    "old_value": c.old_value,
                    "new_value": c.new_value,
                    "reason": c.reason,
                }
                for c in pager.items
            ],
        }
    )


@api_bp.get("/notifications")
@permission_required("view:history")
def api_notifications():
    svc = NotificationService()
    pager = svc.list_for_user(
        user_id=current_user.id,
        unread_only=request.args.get("unread") == "1",
    )
    return jsonify(
        {
            "unread_count": svc.unread_count(current_user.id),
            "items": [
                {
                    "id": n.id,
                    "title": n.title,
                    "message": n.message,
                    "level": n.level,
                    "is_read": n.is_read,
                    "link_url": n.link_url,
                }
                for n in pager.items
            ],
        }
    )


@api_bp.post("/notifications/read-all")
@permission_required("view:history")
def api_notifications_read_all():
    updated = NotificationService().mark_all_read(current_user.id)
    return jsonify({"marked_read": updated})


@api_bp.get("/monitoring/performance")
@permission_required("view:audit")
def api_performance_summary():
    return jsonify(PerformanceMonitorService().get_summary())


@api_bp.route("/admin/organizations", methods=["GET", "POST"])
@permission_required("manage:users")
def api_organizations():
    svc = OrganizationService()
    if request.method == "POST":
        payload = _json_body()
        org = svc.create_organization(
            name=str(payload.get("name", "")),
            plan_tier=str(payload.get("plan_tier", "enterprise")),
            max_members=int(payload.get("max_members", 50)),
            notes=str(payload.get("notes", "")),
            actor=current_user,
        )
        return jsonify({"id": org.id, "name": org.name, "slug": org.slug}), 201
    pager = svc.list_organizations(page=request.args.get("page", default=1, type=int))
    return jsonify(
        {
            "total": pager.total,
            "items": [
                {"id": o.id, "name": o.name, "slug": o.slug, "plan_tier": o.plan_tier}
                for o in pager.items
            ],
        }
    )


@api_bp.get("/admin/policies")
@permission_required("manage:system")
def api_policies():
    svc = PolicyService()
    svc.ensure_defaults()
    return jsonify(
        {
            "items": [
                {
                    "policy_code": p.policy_code,
                    "name": p.name,
                    "enforcement_mode": p.enforcement_mode,
                    "is_active": p.is_active,
                }
                for p in svc.list_policies()
            ]
        }
    )


@api_bp.get("/admin/rbac/matrix")
@permission_required("manage:users")
def api_rbac_matrix():
    return jsonify(PermissionMatrixService().get_matrix())


@api_bp.get("/admin/activity-report")
@permission_required("view:audit")
def api_user_activity_report():
    svc = UserActivityReportService(db.session)
    return jsonify(
        {
            "users": svc.get_user_activity_report(),
            "audit_summary": svc.get_audit_dashboard_summary(),
        }
    )


@api_bp.get("/admin/user-analytics")
@permission_required("view:audit")
def api_user_analytics():
    svc = UserAnalyticsService(db.session)
    return jsonify(
        {
            "analytics": svc.get_user_analytics(),
            "admin_monitor": svc.get_admin_activity_monitor(),
            "teams": [
                {"id": t.id, "organization_id": t.organization_id, "name": t.name}
                for t in TeamService().list_teams()
            ],
        }
    )


@api_bp.get("/monitoring/system")
@permission_required("view:audit")
def api_monitoring_system():
    svc = PlatformMonitorService(db.session)
    data = svc.readiness_check()
    data["endpoint_latency"] = svc.endpoint_latency_breakdown()
    return jsonify(data)


@api_bp.get("/admin/db-optimize")
@permission_required("manage:system")
def api_db_optimize():
    opt = DatabaseOptimizerService(db.session)
    return jsonify(
        {
            "analyze": opt.run_analyze(),
            "index_counts": {k: len(v) for k, v in opt.get_index_inventory().items()},
            "query_plans": opt.explain_hot_queries(),
        }
    )


@api_bp.post("/admin/recovery-drill/<int:backup_id>")
@permission_required("manage:system")
def api_recovery_drill(backup_id: int):
    result = BackupAutomationService(db.session).run_recovery_drill(backup_id, actor=current_user)
    return jsonify(result)


@api_bp.get("/admin/rules/suite")
@permission_required("manage:system")
def api_run_rule_suite():
    return jsonify({"results": RuleManagementService().run_builtin_rule_suite()})


@api_bp.post("/admin/rules/sandbox")
@permission_required("manage:system")
def api_rule_sandbox():
    payload = _json_body()
    ev = RuleManagementService().run_rule_sandbox(
        rule_code=str(payload.get("rule_code", "")),
        title=str(payload.get("title", "")),
        content=str(payload.get("content", "")),
        source_url=payload.get("source_url"),
        author=payload.get("author"),
    )
    return jsonify(ev.to_dict())


@api_bp.get("/news/clusters")
@permission_required("view:history")
def api_news_clusters():
    return jsonify({"clusters": NewsIntelligenceService().build_duplicate_clusters()})


@api_bp.get("/news/<int:article_id>/intelligence")
@permission_required("view:history")
def api_news_intelligence(article_id: int):
    svc = NewsIntelligenceService()
    article = NewsService().get_article(article_id)
    headline_report = svc.analyze_headline_consistency(article.title, article.content)
    timeline = svc.analyze_publication_timeline(article_id)
    versions = svc.list_versions(article_id)
    return jsonify(
        {
            "article_id": article.id,
            "headline_analysis": {
                "overlap_ratio": headline_report.overlap_ratio,
                "unverified_headline_numbers": headline_report.unverified_headline_numbers,
                "negation_mismatch": headline_report.negation_mismatch,
                "consistency_assessment": headline_report.consistency_assessment,
            },
            "timeline": timeline,
            "version_count": len(versions),
        }
    )


@api_bp.route("/reports/schedules", methods=["GET", "POST"])
@permission_required("export:reports")
def api_report_schedules():
    svc = ScheduledReportService()
    if request.method == "POST":
        payload = _json_body()
        sched = svc.create_schedule(
            name=str(payload.get("name", "Scheduled Report")),
            report_type=str(payload.get("report_type", "verification_trends")),
            report_format=str(payload.get("report_format", "csv")),
            interval_minutes=int(payload.get("interval_minutes", 1440)),
            filters=payload.get("filters"),
            actor=current_user,
        )
        return jsonify({"id": sched.id, "name": sched.name}), 201
    return jsonify(
        {
            "items": [
                {
                    "id": s.id,
                    "name": s.name,
                    "report_type": s.report_type,
                    "report_format": s.report_format,
                    "interval_minutes": s.interval_minutes,
                }
                for s in svc.list_schedules()
            ]
        }
    )


@api_bp.post("/reports/custom")
@permission_required("export:reports")
def api_custom_report():
    payload = _json_body()
    rep = CustomReportBuilder().build_custom_report(
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        title=str(payload.get("title", "API Custom Report")),
        columns=payload.get("columns"),
        assessment=payload.get("assessment"),
        domain=payload.get("domain"),
        min_score=payload.get("min_score"),
        fmt=str(payload.get("fmt", "json")),
        actor=current_user,
    )
    return (
        jsonify(
            {"report_id": rep.id, "format": rep.report_format, "size": rep.file_size_bytes}
        ),
        201,
    )


@api_bp.route("/verification/policies", methods=["GET", "POST"])
@permission_required("manage:system")
def api_verification_policies():
    svc = VerificationPolicyService()
    svc.ensure_defaults()
    if request.method == "POST":
        payload = _json_body()
        policy = svc.create_policy(
            name=str(payload.get("name", "")),
            pipeline_name=str(payload.get("pipeline_name", "default")),
            low_max=float(payload.get("low_max", 29.99)),
            medium_max=float(payload.get("medium_max", 59.99)),
            min_words=int(payload.get("min_words", 25)),
            auto_flag_threshold=float(payload.get("auto_flag_threshold", 60.0)),
            disabled_rules=payload.get("disabled_rules"),
            description=str(payload.get("description", "")),
            actor=current_user,
        )
        return jsonify({"id": policy.id, "slug": policy.slug}), 201
    return jsonify(
        {
            "items": [
                {
                    "id": p.id,
                    "name": p.name,
                    "slug": p.slug,
                    "pipeline_name": p.pipeline_name,
                    "low_max": p.low_max,
                    "medium_max": p.medium_max,
                    "is_default": p.is_default,
                }
                for p in svc.list_policies()
            ]
        }
    )


@api_bp.get("/verification/analytics")
@permission_required("view:analytics")
def api_verification_analytics():
    svc = VerificationAnalyticsService(db.session)
    return jsonify(
        {
            "rule_execution": svc.get_rule_execution_analytics(),
            "performance": svc.get_verification_performance_stats(),
            "suspicious_patterns": svc.get_suspicious_pattern_report(),
        }
    )


@api_bp.route("/research/events", methods=["GET", "POST"])
@permission_required("view:history")
def api_research_events():
    svc = NewsResearchService()
    if request.method == "POST":
        if not current_user.has_permission("verify:news"):
            from truthlens.monitoring.exceptions import AuthorizationError

            raise AuthorizationError("Requires verify:news permission to create events.")
        payload = _json_body()
        ev = svc.create_event(
            title=str(payload.get("title", "")),
            summary=str(payload.get("summary", "")),
            actor=current_user,
        )
        return jsonify({"id": ev.id, "slug": ev.slug}), 201
    pager = svc.list_events(page=request.args.get("page", default=1, type=int))
    return jsonify(
        {
            "total": pager.total,
            "items": [{"id": e.id, "title": e.title, "status": e.status} for e in pager.items],
        }
    )


@api_bp.route("/research/articles/<int:article_id>/evidence", methods=["GET", "POST"])
@permission_required("view:history")
def api_article_evidence(article_id: int):
    svc = NewsResearchService()
    if request.method == "POST":
        payload = _json_body()
        ev = svc.add_evidence(
            article_id=article_id,
            citation_title=str(payload.get("citation_title", "")),
            reference_url=payload.get("reference_url"),
            evidence_type=str(payload.get("evidence_type", "primary_document")),
            stance=str(payload.get("stance", "supporting")),
            notes=str(payload.get("notes", "")),
            actor=current_user,
        )
        return jsonify({"id": ev.id, "domain": ev.source_domain}), 201
    items = svc.list_evidence(article_id)
    return jsonify(
        {
            "items": [
                {
                    "id": e.id,
                    "citation_title": e.citation_title,
                    "reference_url": e.reference_url,
                    "stance": e.stance,
                    "verification_status": e.verification_status,
                }
                for e in items
            ]
        }
    )


@api_bp.get("/research/articles/<int:article_id>/lineage")
@permission_required("view:history")
def api_article_lineage(article_id: int):
    return jsonify(NewsResearchService().get_article_source_lineage(article_id))


@api_bp.route("/admin/organizations/<int:org_id>/policy", methods=["GET", "PUT"])
@permission_required("manage:users")
def api_org_policy(org_id: int):
    svc = OrganizationGovernanceService()
    if request.method == "PUT":
        payload = _json_body()
        policy = svc.set_org_policy(
            organization_id=org_id,
            default_verification_policy_slug=str(
                payload.get("default_verification_policy_slug", "balanced-editorial")
            ),
            require_url_verification=bool(payload.get("require_url_verification", False)),
            allow_external_exports=bool(payload.get("allow_external_exports", True)),
            audit_retention_days=int(payload.get("audit_retention_days", 365)),
            allowed_domains=payload.get("allowed_domains"),
            actor=current_user,
        )
        return jsonify(
            {
                "organization_id": org_id,
                "policy": policy.default_verification_policy_slug,
            }
        )
    policy = svc.get_org_policy(org_id)
    return jsonify(
        {
            "organization_id": org_id,
            "policy": (
                {
                    "default_verification_policy_slug": policy.default_verification_policy_slug,
                    "require_url_verification": policy.require_url_verification,
                    "allow_external_exports": policy.allow_external_exports,
                    "audit_retention_days": policy.audit_retention_days,
                }
                if policy
                else None
            ),
        }
    )


@api_bp.post("/admin/audit-report")
@permission_required("view:audit")
def api_generate_admin_audit_report():
    payload = _json_body()
    rep = AdminAuditReportService(db.session).generate_audit_report(
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        days=int(payload.get("days", 30)),
        fmt=str(payload.get("fmt", "csv")),
        actor=current_user,
    )
    return jsonify({"report_id": rep.id, "format": rep.report_format}), 201


@api_bp.route("/reports/templates", methods=["GET", "POST"])
@permission_required("export:reports")
def api_report_templates():
    svc = ReportTemplateService()
    if request.method == "POST":
        payload = _json_body()
        tpl = svc.create_template(
            name=str(payload.get("name", "")),
            report_format=str(payload.get("report_format", "csv")),
            columns=payload.get("columns"),
            filters=payload.get("filters"),
            description=str(payload.get("description", "")),
            actor=current_user,
        )
        return jsonify({"id": tpl.id, "slug": tpl.slug}), 201
    return jsonify(
        {
            "items": [
                {"id": t.id, "name": t.name, "report_format": t.report_format}
                for t in svc.list_templates()
            ]
        }
    )


@api_bp.post("/reports/templates/<int:template_id>/run")
@permission_required("export:reports")
def api_run_report_template(template_id: int):
    rep = ReportTemplateService().execute_template(
        template_id=template_id,
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        actor=current_user,
    )
    return jsonify({"report_id": rep.id, "format": rep.report_format}), 201


@api_bp.post("/reports/historical-comparison")
@permission_required("export:reports")
def api_historical_comparison_report():
    payload = _json_body()
    rep = HistoricalComparisonReportService(db.session).export_comparison_report(
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        recent_days=int(payload.get("recent_days", 7)),
        previous_days=int(payload.get("previous_days", 7)),
        fmt=str(payload.get("fmt", "csv")),
        actor=current_user,
    )
    return jsonify({"report_id": rep.id, "format": rep.report_format}), 201


@api_bp.route("/dashboard/preferences", methods=["GET", "PUT"])
@login_required
def api_dashboard_preferences():
    svc = DashboardCustomizationService()
    if request.method == "PUT":
        payload = _json_body()
        updated = svc.update_preferences(
            user_id=current_user.id,
            default_window_days=int(payload.get("default_window_days", 30)),
            visible_widgets=payload.get("visible_widgets"),
            chart_type=str(payload.get("chart_type", "line")),
            items_per_page=int(payload.get("items_per_page", 15)),
            compact_mode=bool(payload.get("compact_mode", False)),
        )
        return jsonify(updated)
    return jsonify(svc.get_preferences(current_user.id))


@api_bp.get("/jobs")
@permission_required("manage:system")
def api_list_jobs():
    return jsonify(
        {
            "stats": job_runner.get_stats(),
            "items": [
                {
                    "job_id": j.job_id,
                    "name": j.name,
                    "status": j.status,
                    "attempts": j.attempts,
                    "error": j.error,
                }
                for j in job_runner.list_jobs()[:50]
            ],
        }
    )


@api_bp.post("/jobs/run-maintenance")
@permission_required("manage:system")
def api_run_maintenance_tick():
    payload = request.get_json(silent=True) or {}
    report_dir = Path(current_app.config["REPORT_EXPORT_DIR"])
    backup_dir = Path(current_app.config["BACKUP_DIR"])
    report_dir.mkdir(parents=True, exist_ok=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    scheduler = LocalTaskScheduler(runner=job_runner)
    summary = scheduler.run_maintenance_tick(
        db.session,
        report_dir=report_dir,
        backup_dir=backup_dir,
        keep_backups=int(payload.get("keep_backups", 10)),
        keep_metric_days=int(payload.get("keep_metric_days", 30)),
        create_backup=bool(payload.get("create_backup", True)),
        actor=current_user,
    )
    return jsonify(summary)


@api_bp.post("/monitoring/cache-warm")
@permission_required("manage:system")
def api_warm_registry_cache():
    svc = DatabaseOptimizerService(db.session)
    return jsonify(svc.warm_registry_cache())


@api_bp.post("/news/batch")
@permission_required("verify:news")
def api_batch_ingest_news():
    svc = BatchIngestionService(db.session)
    if "file" in request.files and request.files["file"].filename:
        uploaded = request.files["file"]
        raw_text = uploaded.read().decode("utf-8", errors="replace")
        fmt = request.form.get("format") or (
            "json" if uploaded.filename.lower().endswith(".json") else "csv"
        )
        verify_now = request.form.get("verify_immediately", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        policy_slug = request.form.get("policy_slug")
        result = svc.ingest_payload(
            raw_text,
            fmt=fmt,
            verify_immediately=verify_now,
            policy_slug=policy_slug,
            actor=current_user,
            ip_address=request.remote_addr,
        )
        return jsonify(result), 201

    payload = request.get_json(silent=True)
    if isinstance(payload, list):
        result = svc.ingest_records(payload, actor=current_user, ip_address=request.remote_addr)
        return jsonify(result), 201
    if isinstance(payload, dict) and "raw_text" in payload and "format" in payload:
        result = svc.ingest_payload(
            str(payload.get("raw_text") or ""),
            fmt=str(payload.get("format") or "csv"),
            verify_immediately=bool(payload.get("verify_immediately", True)),
            policy_slug=payload.get("policy_slug"),
            actor=current_user,
            ip_address=request.remote_addr,
        )
        return jsonify(result), 201
    if isinstance(payload, dict) and isinstance(payload.get("articles"), list):
        result = svc.ingest_records(
            payload["articles"],
            verify_immediately=bool(payload.get("verify_immediately", True)),
            policy_slug=payload.get("policy_slug"),
            actor=current_user,
            ip_address=request.remote_addr,
        )
        return jsonify(result), 201

    raise ValidationError(
        "Provide a multipart CSV/JSON file, JSON articles array, or {'format', 'raw_text'}."
    )


@api_bp.route("/factchecks", methods=["GET", "POST"])
@permission_required("view:history")
def api_factchecks():
    svc = FactCheckRegistryService(db.session)
    if request.method == "POST":
        if not current_user.has_permission("manage:sources"):
            from truthlens.monitoring.exceptions import AuthorizationError

            raise AuthorizationError("Requires manage:sources permission to register fact-checks.")
        payload = _json_body()
        entry = svc.register_factcheck(
            claim_text=str(payload.get("claim_text", "")),
            raw_rating=str(payload.get("raw_rating", "")),
            publisher_name=str(payload.get("publisher_name", "")),
            reference_url=str(payload.get("reference_url", "")),
            language=str(payload.get("language", "en")),
            actor=current_user,
        )
        return jsonify(
            {
                "id": entry.id,
                "normalized_verdict": entry.normalized_verdict,
                "claim_fingerprint": entry.claim_fingerprint,
            }
        ), 201

    pager = svc.list_factchecks(
        verdict=request.args.get("verdict"),
        publisher_domain=request.args.get("publisher_domain"),
        page=request.args.get("page", default=1, type=int),
    )
    return jsonify(
        {
            "total": pager.total,
            "items": [
                {
                    "id": item.id,
                    "claim_text": item.claim_text,
                    "normalized_verdict": item.normalized_verdict,
                    "publisher_name": item.publisher_name,
                    "reference_url": item.reference_url,
                }
                for item in pager.items
            ],
        }
    )


@api_bp.post("/factchecks/match")
@permission_required("verify:news")
def api_match_factchecks():
    payload = _json_body()
    matches = FactCheckRegistryService(db.session).match_article_claims(
        title=str(payload.get("title", "")),
        content=str(payload.get("content", "")),
        min_similarity=float(payload.get("min_similarity", 0.25)),
    )
    return jsonify({"count": len(matches), "matches": [m.to_dict() for m in matches]})


@api_bp.get("/verification/rule-packs")
@permission_required("view:history")
def api_list_rule_packs():
    evaluator = RulePackEvaluator()
    return jsonify({"items": [p.to_dict() for p in evaluator.list_packs()]})


@api_bp.get("/sources/credibility-matrix")
@permission_required("view:analytics")
def api_sources_credibility_matrix():
    limit = request.args.get("limit", default=50, type=int)
    svc = SourceCredibilityMatrixService(db.session)
    return jsonify(svc.build_matrix(limit=max(1, min(200, limit))))


@api_bp.post("/verification/rule-packs/evaluate")
@permission_required("verify:news")
def api_evaluate_rule_pack():
    payload = _json_body()
    evaluator = RulePackEvaluator()
    res = evaluator.evaluate(
        title=str(payload.get("title", "")),
        content=str(payload.get("content", "")),
        source_url=payload.get("source_url"),
        source_domain=payload.get("source_domain"),
        declared_published_at=payload.get("declared_published_at"),
        declared_region=payload.get("declared_region"),
        declared_language=payload.get("declared_language"),
        pack_slug=str(payload.get("pack_slug", "general_editorial")),
    )
    return jsonify(res.to_dict())


@api_bp.get("/monitoring/metrics")
@permission_required("manage:system")
def api_prometheus_metrics():
    body = PrometheusMetricsExporter(db.session).render_text()
    return Response(body, mimetype="text/plain; version=0.0.4; charset=utf-8")


@api_bp.get("/analytics/leaderboard")
@permission_required("view:analytics")
def api_analytics_leaderboard():
    min_articles = request.args.get("min_articles", default=1, type=int)
    limit = request.args.get("limit", default=20, type=int)
    highest = request.args.get("highest_risk_first", default="true").lower() != "false"
    rows = DomainLeaderboardService(db.session).get_leaderboard(
        min_articles=min_articles,
        limit=limit,
        highest_risk_first=highest,
    )
    return jsonify({"items": [r.to_dict() for r in rows]})


@api_bp.get("/analytics/executive-digest")
@permission_required("view:analytics")
def api_analytics_executive_digest():
    days = request.args.get("days", default=7, type=int)
    digest = ExecutiveSummaryService(db.session).build_digest(period_days=max(1, min(90, days)))
    return jsonify(digest.to_dict())


@api_bp.get("/analytics/cohorts")
@permission_required("view:analytics")
def api_analytics_cohorts():
    days = request.args.get("days", default=90, type=int)
    report = CohortAnalyticsService(db.session).compute_weekly_cohorts(
        window_days=max(7, min(365, days))
    )
    return jsonify(report.to_dict())


@api_bp.get("/admin/diagnostics")
@permission_required("manage:system")
def api_admin_diagnostics():
    report = RuntimeDiagnosticsService(db.session, app=current_app).run()
    return jsonify(report.to_dict())


@api_bp.get("/verification/rule-coverage")
@permission_required("manage:system")
def api_verification_rule_coverage():
    report = RuleCoverageAuditor(db.session).audit()
    return jsonify(report.to_dict())


def _load_article_result_parts(article_id: int):
    art = NewsService(db.session).get_article(article_id)
    latest = art.verification_results[-1] if art.verification_results else None
    if latest is None:
        raise NotFoundError(f"Article #{article_id} has no verification results yet.")
    indicators = json.loads(latest.indicators_json or "[]")
    rule_details = json.loads(latest.rule_details_json or "[]")
    return art, latest, indicators, rule_details


@api_bp.get("/articles/<int:article_id>/sarif")
@permission_required("export:reports")
def api_article_sarif(article_id: int):
    art, latest, _, rule_details = _load_article_result_parts(article_id)
    sarif = StructuredBundleExporter().to_sarif(
        article_id=art.id,
        title=art.title,
        source_url=art.source_url,
        suspicion_score=latest.suspicion_score,
        assessment=latest.assessment,
        rule_details=rule_details,
    )
    return jsonify(sarif)


@api_bp.get("/articles/<int:article_id>/jsonld")
@permission_required("export:reports")
def api_article_jsonld(article_id: int):
    art, latest, _, _ = _load_article_result_parts(article_id)
    payload = StructuredBundleExporter().to_jsonld_claim_review(
        article_id=art.id,
        title=art.title,
        source_url=art.source_url,
        suspicion_score=latest.suspicion_score,
        assessment=latest.assessment,
        explanation=latest.explanation,
    )
    return jsonify(payload)


@api_bp.get("/articles/<int:article_id>/brief.md")
@permission_required("export:reports")
def api_article_markdown_brief(article_id: int):
    art, latest, indicators, rule_details = _load_article_result_parts(article_id)
    md = MarkdownDigestGenerator().render_article_brief(
        article_id=art.id,
        title=art.title,
        source_domain=art.source_domain,
        suspicion_score=latest.suspicion_score,
        assessment=latest.assessment,
        explanation=latest.explanation,
        indicators=indicators,
        rule_details=rule_details,
    )
    return Response(md, mimetype="text/markdown; charset=utf-8")


@api_bp.get("/articles/<int:article_id>/dossier.html")
@permission_required("export:reports")
def api_article_html_dossier(article_id: int):
    art, latest, indicators, rule_details = _load_article_result_parts(article_id)
    html = HTMLDossierGenerator().render(
        article_id=art.id,
        title=art.title,
        source_domain=art.source_domain,
        author=art.author,
        suspicion_score=latest.suspicion_score,
        assessment=latest.assessment,
        explanation=latest.explanation,
        indicators=indicators,
        rule_details=rule_details,
    )
    return Response(html, mimetype="text/html; charset=utf-8")
