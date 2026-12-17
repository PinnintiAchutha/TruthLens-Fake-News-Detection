"""Enterprise Web UI Blueprint routes for all 16 TruthLens pages."""

from __future__ import annotations

import json
from pathlib import Path

from dateutil import parser as date_parser
from flask import (
    Blueprint,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user, login_required, login_user, logout_user

from truthlens.admin.diagnostics import RuntimeDiagnosticsService
from truthlens.admin.service import AdminService
from truthlens.admin.sla_monitor import SLAComplianceMonitor
from truthlens.analytics.domain_leaderboard import DomainLeaderboardService
from truthlens.analytics.service import AnalyticsService
from truthlens.analytics.trends import AdvancedAnalyticsService
from truthlens.auth.service import AuthService
from truthlens.database.extensions import db
from truthlens.database.models import DuplicateRecord, NewsArticle, VerificationHistory
from truthlens.monitoring.audit import AuditService
from truthlens.monitoring.error_tracker import ErrorTrackerService, PerformanceMonitorService
from truthlens.monitoring.exceptions import TruthLensError
from truthlens.news.batch_ingestion import BatchIngestionService
from truthlens.news.extractor import URLExtractor
from truthlens.news.service import NewsService
from truthlens.notifications.service import NotificationService
from truthlens.reports.builder import CustomReportBuilder, ScheduledReportService
from truthlens.reports.service import ReportService
from truthlens.security.rbac import permission_required
from truthlens.sources.service import SourceRegistryService
from truthlens.users.governance import OrganizationGovernanceService
from truthlens.users.organizations import OrganizationService, PermissionMatrixService
from truthlens.users.review_queue import ModerationCandidate, ModerationQueuePrioritizer
from truthlens.users.service import UserService
from truthlens.users.teams import TeamService, UserAnalyticsService
from truthlens.verification.engine import VerificationService
from truthlens.verification.factcheck import FactCheckRegistryService
from truthlens.verification.policies import VerificationPolicyService
from truthlens.verification.rule_management import RuleManagementService
from truthlens.web.forms import (
    BlockedDomainForm,
    CategoryForm,
    ChangePasswordForm,
    FeedbackForm,
    KeywordForm,
    LoginForm,
    ProfileForm,
    PublisherSourceForm,
    RegisterForm,
    TrustedDomainForm,
    VerifyTextForm,
    VerifyURLForm,
)

web_bp = Blueprint("web", __name__)


@web_bp.app_context_processor
def inject_ui_globals():
    unread_notes = 0
    if getattr(current_user, "is_authenticated", False):
        unread_notes = NotificationService(db.session).unread_count(current_user.id)
    return {
        "app_name": current_app.config.get("APP_NAME", "TruthLens"),
        "unread_notification_count": unread_notes,
    }


def _category_choices() -> list[tuple[int, str]]:
    cats = SourceRegistryService(db.session).list_categories()
    return [(0, "-- Uncategorized --")] + [(c.id, c.name) for c in cats]


# 1. Login
@web_bp.route("/auth/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("web.dashboard"))
    form = LoginForm()
    if form.validate_on_submit():
        try:
            user = AuthService(db.session).authenticate(
                identifier=form.identifier.data or "",
                password=form.password.data or "",
                ip_address=request.remote_addr,
            )
            login_user(user, remember=bool(form.remember_me.data))
            flash(f"Welcome back, {user.full_name or user.username}.", "success")
            next_url = request.args.get("next")
            if next_url and next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("web.dashboard"))
        except TruthLensError as exc:
            flash(exc.message, "danger")
    return render_template("auth/login.html", form=form)


# 2. Registration
@web_bp.route("/auth/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("web.dashboard"))
    form = RegisterForm()
    if form.validate_on_submit():
        try:
            user = AuthService(db.session).register_user(
                username=form.username.data or "",
                email=form.email.data or "",
                password=form.password.data or "",
                full_name=form.full_name.data or "",
                ip_address=request.remote_addr,
            )
            login_user(user)
            flash("Account created successfully.", "success")
            return redirect(url_for("web.dashboard"))
        except TruthLensError as exc:
            flash(exc.message, "danger")
    return render_template("auth/register.html", form=form)


@web_bp.post("/auth/logout")
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("web.login"))


# 3. Main Dashboard
@web_bp.get("/")
@login_required
def dashboard():
    summary = AnalyticsService(db.session).get_dashboard_summary()
    recent = VerificationService(db.session).list_history(page=1, per_page=8).items
    return render_template("dashboard/index.html", summary=summary, recent_results=recent)


# 4. News Verification (Text)
@web_bp.route("/verify/text", methods=["GET", "POST"])
@permission_required("verify:news")
def verify_text():
    form = VerifyTextForm()
    form.category_id.choices = _category_choices()
    if form.validate_on_submit():
        try:
            pub_dt = None
            if form.published_at.data and form.published_at.data.strip():
                try:
                    pub_dt = date_parser.parse(form.published_at.data.strip())
                except (ValueError, TypeError):
                    flash("Invalid publication date format; use YYYY-MM-DD.", "warning")
                    return render_template("verification/submit_text.html", form=form)

            cat_id = form.category_id.data if form.category_id.data else None
            article = NewsService(db.session).submit_text_article(
                title=form.title.data or "",
                content=form.content.data or "",
                source_url=form.source_url.data,
                author=form.author.data,
                published_at=pub_dt,
                category_id=cat_id or None,
                actor=current_user,
                ip_address=request.remote_addr,
            )
            VerificationService(db.session).verify_article(
                article,
                actor=current_user,
                trigger_reason="web_text",
                ip_address=request.remote_addr,
            )
            flash("Rule-based verification complete.", "success")
            return redirect(url_for("web.verification_result", article_id=article.id))
        except TruthLensError as exc:
            flash(exc.message, "danger")
    return render_template("verification/submit_text.html", form=form)


# 5. URL Verification
@web_bp.route("/verify/url", methods=["GET", "POST"])
@permission_required("verify:news")
def verify_url():
    form = VerifyURLForm()
    form.category_id.choices = _category_choices()
    if form.validate_on_submit():
        try:
            extractor = URLExtractor(
                timeout_seconds=current_app.config["URL_FETCH_TIMEOUT_SECONDS"],
                max_bytes=current_app.config["URL_FETCH_MAX_BYTES"],
                max_redirects=current_app.config["URL_FETCH_MAX_REDIRECTS"],
                allow_private_network=current_app.config["ALLOW_PRIVATE_NETWORK_FETCH"],
            )
            cat_id = form.category_id.data if form.category_id.data else None
            article = NewsService(db.session, extractor=extractor).submit_url_article(
                url=form.url.data or "",
                category_id=cat_id or None,
                actor=current_user,
                ip_address=request.remote_addr,
            )
            VerificationService(db.session).verify_article(
                article,
                actor=current_user,
                trigger_reason="web_url",
                ip_address=request.remote_addr,
            )
            flash("URL extracted and verified safely.", "success")
            return redirect(url_for("web.verification_result", article_id=article.id))
        except TruthLensError as exc:
            flash(exc.message, "danger")
    return render_template("verification/submit_url.html", form=form)


@web_bp.route("/verify/batch", methods=["GET", "POST"])
@permission_required("verify:news")
def verify_batch():
    batch_result = None
    selected_format = "csv"
    payload_text = ""
    if request.method == "POST":
        selected_format = (request.form.get("format") or "csv").strip().lower()
        payload_text = request.form.get("payload_text") or ""
        uploaded = request.files.get("batch_file")
        raw_text = payload_text
        if uploaded and uploaded.filename:
            raw_text = uploaded.read().decode("utf-8", errors="replace")
            if uploaded.filename.lower().endswith(".json"):
                selected_format = "json"
            elif uploaded.filename.lower().endswith(".csv"):
                selected_format = "csv"
        verify_immediately = request.form.get("verify_immediately") in {"1", "true", "on", "yes"}
        try:
            batch_result = BatchIngestionService(db.session).ingest_payload(
                raw_text,
                fmt=selected_format,
                verify_immediately=verify_immediately,
                actor=current_user,
                ip_address=request.remote_addr,
            )
            flash(
                f"Batch processed: {batch_result['succeeded']} succeeded, "
                f"{batch_result['failed']} failed.",
                "success" if batch_result["failed"] == 0 else "warning",
            )
        except TruthLensError as exc:
            flash(exc.message, "danger")
    return render_template(
        "verification/batch_upload.html",
        batch_result=batch_result,
        selected_format=selected_format,
        payload_text=payload_text,
    )


# 6. Verification Results
@web_bp.route("/verification/results/<int:article_id>", methods=["GET", "POST"])
@permission_required("view:history")
def verification_result(article_id: int):
    news_svc = NewsService(db.session)
    article = news_svc.get_article(article_id)
    latest = article.verification_results[-1] if article.verification_results else None
    feedback_form = FeedbackForm()

    if feedback_form.validate_on_submit():
        try:
            news_svc.submit_feedback(
                article_id=article.id,
                rating=int(feedback_form.rating.data or 3),
                comment=feedback_form.comment.data or "",
                feedback_type=feedback_form.feedback_type.data or "accuracy_note",
                actor=current_user,
            )
            flash("Feedback recorded for moderator review.", "success")
            return redirect(url_for("web.verification_result", article_id=article.id))
        except TruthLensError as exc:
            flash(exc.message, "danger")

    indicators = json.loads(latest.indicators_json) if latest else []
    rule_details = json.loads(latest.rule_details_json) if latest else []
    source_reliability = json.loads(latest.source_reliability_json) if latest else {}
    duplicates = (
        db.session.query(DuplicateRecord)
        .filter(DuplicateRecord.article_id == article.id)
        .all()
    )
    history = (
        db.session.query(VerificationHistory)
        .filter(VerificationHistory.article_id == article.id)
        .order_by(VerificationHistory.created_at.desc())
        .all()
    )
    return render_template(
        "verification/result_detail.html",
        article=article,
        result=latest,
        indicators=indicators,
        rule_details=rule_details,
        source_reliability=source_reliability,
        duplicates=duplicates,
        history=history,
        feedback_form=feedback_form,
    )


@web_bp.post("/verification/reverify/<int:article_id>")
@permission_required("verify:news")
def reverify_article(article_id: int):
    article = NewsService(db.session).get_article(article_id)
    VerificationService(db.session).verify_article(
        article,
        actor=current_user,
        trigger_reason="manual_reverify",
        ip_address=request.remote_addr,
    )
    flash("Article re-evaluated against current rules and registries.", "success")
    return redirect(url_for("web.verification_result", article_id=article_id))


@web_bp.post("/verification/moderate/<int:article_id>")
@permission_required("moderate:news")
def moderate_article(article_id: int):
    status = request.form.get("moderation_status", "pending_review")
    notes = request.form.get("moderation_notes", "")
    try:
        NewsService(db.session).moderate_article(
            article_id=article_id,
            status=status,
            notes=notes,
            actor=current_user,
            ip_address=request.remote_addr,
        )
        flash(f"Moderation status updated to '{status}'.", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.verification_result", article_id=article_id))


# 7. News History
@web_bp.get("/history")
@permission_required("view:history")
def news_history():
    page = request.args.get("page", default=1, type=int)
    search = request.args.get("q", default="").strip()
    mod_status = request.args.get("status", default="").strip()
    pager = NewsService(db.session).list_articles(
        search=search or None,
        moderation_status=mod_status or None,
        page=page,
        per_page=15,
    )
    return render_template(
        "verification/history.html",
        pager=pager,
        search=search,
        mod_status=mod_status,
    )


# 8. Source Management
@web_bp.route("/sources", methods=["GET", "POST"])
@permission_required("view:history")
def source_management():
    svc = SourceRegistryService(db.session)
    trusted_form = TrustedDomainForm(prefix="trusted")
    blocked_form = BlockedDomainForm(prefix="blocked")
    publisher_form = PublisherSourceForm(prefix="pub")
    category_form = CategoryForm(prefix="cat")

    if request.method == "POST":
        if not current_user.has_permission("manage:sources"):
            flash("Moderator or Admin permission required to edit source registries.", "danger")
            return redirect(url_for("web.source_management"))
        try:
            if "trusted-submit" in request.form and trusted_form.validate_on_submit():
                svc.add_trusted_domain(
                    domain=trusted_form.domain.data or "",
                    organization_name=trusted_form.organization_name.data or "",
                    trust_weight=float(trusted_form.trust_weight.data or 25.0),
                    category=trusted_form.category.data or "General",
                    actor=current_user,
                )
                flash("Trusted domain added.", "success")
                return redirect(url_for("web.source_management"))
            if "blocked-submit" in request.form and blocked_form.validate_on_submit():
                svc.add_blocked_domain(
                    domain=blocked_form.domain.data or "",
                    reason=blocked_form.reason.data or "",
                    severity=blocked_form.severity.data or "high",
                    penalty_weight=float(blocked_form.penalty_weight.data or 40.0),
                    actor=current_user,
                )
                flash("Blocked domain added.", "warning")
                return redirect(url_for("web.source_management"))
            if "pub-submit" in request.form and publisher_form.validate_on_submit():
                svc.upsert_source(
                    name=publisher_form.name.data or "",
                    domain=publisher_form.domain.data or "",
                    country=publisher_form.country.data or "Global",
                    editorial_tier=publisher_form.editorial_tier.data or "standard",
                    reliability_score=float(publisher_form.reliability_score.data or 70.0),
                    has_editorial_policy=bool(publisher_form.has_editorial_policy.data),
                    has_contact_info=bool(publisher_form.has_contact_info.data),
                    actor=current_user,
                )
                flash("Publisher source saved.", "success")
                return redirect(url_for("web.source_management"))
            if "cat-submit" in request.form and category_form.validate_on_submit():
                svc.add_category(
                    name=category_form.name.data or "",
                    description=category_form.description.data or "",
                    actor=current_user,
                )
                flash("Category created.", "success")
                return redirect(url_for("web.source_management"))
        except TruthLensError as exc:
            flash(exc.message, "danger")

    search = request.args.get("q", default="").strip()
    trusted = svc.list_trusted_domains(search=search or None, per_page=50).items
    blocked = svc.list_blocked_domains(search=search or None, per_page=50).items
    publishers = svc.list_sources(search=search or None, per_page=50).items
    categories = svc.list_categories(active_only=False)
    return render_template(
        "sources/manage.html",
        trusted=trusted,
        blocked=blocked,
        publishers=publishers,
        categories=categories,
        trusted_form=trusted_form,
        blocked_form=blocked_form,
        publisher_form=publisher_form,
        category_form=category_form,
        search=search,
    )


@web_bp.post("/sources/trusted/<int:domain_id>/delete")
@permission_required("manage:sources")
def delete_trusted_domain(domain_id: int):
    SourceRegistryService(db.session).delete_trusted_domain(domain_id, actor=current_user)
    flash("Trusted domain removed.", "info")
    return redirect(url_for("web.source_management"))


@web_bp.post("/sources/blocked/<int:domain_id>/delete")
@permission_required("manage:sources")
def delete_blocked_domain(domain_id: int):
    SourceRegistryService(db.session).delete_blocked_domain(domain_id, actor=current_user)
    flash("Blocked domain removed.", "info")
    return redirect(url_for("web.source_management"))


# 9. Keyword Management
@web_bp.route("/keywords", methods=["GET", "POST"])
@permission_required("view:history")
def keyword_management():
    svc = SourceRegistryService(db.session)
    form = KeywordForm()
    if form.validate_on_submit():
        if not current_user.has_permission("manage:keywords"):
            flash("Moderator or Admin permission required to modify keywords.", "danger")
            return redirect(url_for("web.keyword_management"))
        try:
            svc.add_keyword(
                phrase=form.phrase.data or "",
                category=form.category.data or "clickbait",
                weight=float(form.weight.data or 10.0),
                is_regex=bool(form.is_regex.data),
                description=form.description.data or "",
                actor=current_user,
            )
            flash("Suspicious keyword added.", "success")
            return redirect(url_for("web.keyword_management"))
        except TruthLensError as exc:
            flash(exc.message, "danger")

    search = request.args.get("q", default="").strip()
    category = request.args.get("category", default="").strip()
    page = request.args.get("page", default=1, type=int)
    pager = svc.list_keywords(
        search=search or None, category=category or None, page=page, per_page=25
    )
    return render_template(
        "sources/keywords.html",
        form=form,
        pager=pager,
        search=search,
        category=category,
    )


@web_bp.post("/keywords/<int:keyword_id>/toggle")
@permission_required("manage:keywords")
def toggle_keyword(keyword_id: int):
    SourceRegistryService(db.session).toggle_keyword(keyword_id, actor=current_user)
    flash("Keyword status toggled.", "info")
    return redirect(url_for("web.keyword_management"))


@web_bp.post("/keywords/<int:keyword_id>/delete")
@permission_required("manage:keywords")
def delete_keyword(keyword_id: int):
    SourceRegistryService(db.session).delete_keyword(keyword_id, actor=current_user)
    flash("Keyword deleted.", "info")
    return redirect(url_for("web.keyword_management"))


# 10. User Management
@web_bp.get("/admin/users")
@permission_required("manage:users")
def user_management():
    svc = UserService(db.session)
    search = request.args.get("q", default="").strip()
    page = request.args.get("page", default=1, type=int)
    pager = svc.list_users(search=search or None, page=page, per_page=20)
    roles = svc.list_roles()
    return render_template("admin/users.html", pager=pager, roles=roles, search=search)


@web_bp.post("/admin/users/<int:user_id>/role")
@permission_required("manage:users")
def update_user_role(user_id: int):
    role_name = request.form.get("role_name", "analyst")
    try:
        UserService(db.session).set_user_role(
            target_user_id=user_id,
            role_name=role_name,
            actor=current_user,
            ip_address=request.remote_addr,
        )
        flash("User role updated.", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.user_management"))


@web_bp.post("/admin/users/<int:user_id>/toggle-active")
@permission_required("manage:users")
def toggle_user_active(user_id: int):
    svc = UserService(db.session)
    target = svc.get_user(user_id)
    try:
        svc.set_user_active(
            target_user_id=user_id,
            active=not target.is_active_account,
            actor=current_user,
            ip_address=request.remote_addr,
        )
        flash("User account status updated.", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.user_management"))


@web_bp.get("/admin/organizations")
@permission_required("manage:users")
def admin_organizations_page():
    org_svc = OrganizationService(db.session)
    team_svc = TeamService(db.session)
    ua_svc = UserAnalyticsService(db.session)
    gov_svc = OrganizationGovernanceService(db.session)
    orgs = org_svc.list_organizations(per_page=50).items
    users = UserService(db.session).list_users(per_page=100).items
    org_policies = {o.id: gov_svc.get_org_policy(o.id) for o in orgs}
    return render_template(
        "admin/organizations.html",
        organizations=orgs,
        teams=team_svc.list_teams(),
        users=users,
        org_policies=org_policies,
        rbac_matrix=PermissionMatrixService(db.session).get_matrix(),
        user_analytics=ua_svc.get_user_analytics(),
        admin_monitor=ua_svc.get_admin_activity_monitor(),
    )


@web_bp.post("/admin/organizations/create")
@permission_required("manage:users")
def admin_create_organization():
    try:
        OrganizationService(db.session).create_organization(
            name=request.form.get("name", ""),
            plan_tier=request.form.get("plan_tier", "enterprise"),
            actor=current_user,
        )
        flash("Organization created.", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.admin_organizations_page"))


@web_bp.post("/admin/teams/create")
@permission_required("manage:users")
def admin_create_team():
    try:
        TeamService(db.session).create_team(
            organization_id=int(request.form.get("organization_id", 0)),
            name=request.form.get("name", ""),
            actor=current_user,
        )
        flash("Team created.", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.admin_organizations_page"))


@web_bp.post("/admin/organizations/members/add")
@permission_required("manage:users")
def admin_add_org_member():
    try:
        OrganizationService(db.session).add_member(
            organization_id=int(request.form.get("organization_id", 0)),
            user_id=int(request.form.get("user_id", 0)),
            org_role=request.form.get("org_role", "member"),
            actor=current_user,
        )
        flash("User added to organization.", "success")
    except (TruthLensError, ValueError) as exc:
        msg = exc.message if isinstance(exc, TruthLensError) else str(exc)
        flash(msg, "danger")
    return redirect(url_for("web.admin_organizations_page"))


@web_bp.post("/admin/teams/members/add")
@permission_required("manage:users")
def admin_add_team_member():
    try:
        TeamService(db.session).add_member(
            team_id=int(request.form.get("team_id", 0)),
            user_id=int(request.form.get("user_id", 0)),
            team_role=request.form.get("team_role", "member"),
            actor=current_user,
        )
        flash("User added to team.", "success")
    except (TruthLensError, ValueError) as exc:
        msg = exc.message if isinstance(exc, TruthLensError) else str(exc)
        flash(msg, "danger")
    return redirect(url_for("web.admin_organizations_page"))


@web_bp.post("/admin/organizations/policy")
@permission_required("manage:users")
def admin_update_org_policy():
    try:
        domains = [
            d.strip()
            for d in (request.form.get("allowed_domains") or "").split(",")
            if d.strip()
        ]
        OrganizationGovernanceService(db.session).set_org_policy(
            organization_id=int(request.form.get("organization_id", 0)),
            default_verification_policy_slug=request.form.get(
                "default_verification_policy_slug", "balanced-editorial"
            ),
            require_url_verification=request.form.get("require_url_verification") == "on",
            allow_external_exports=request.form.get("allow_external_exports") == "on",
            audit_retention_days=int(request.form.get("audit_retention_days", "365")),
            allowed_domains=domains,
            actor=current_user,
        )
        flash("Organization governance policy updated.", "success")
    except (TruthLensError, ValueError) as exc:
        msg = exc.message if isinstance(exc, TruthLensError) else str(exc)
        flash(msg, "danger")
    return redirect(url_for("web.admin_organizations_page"))


# 11. Admin Dashboard
@web_bp.get("/admin")
@permission_required("manage:system")
def admin_dashboard():
    admin_svc = AdminService(db.session)
    diagnostics = admin_svc.get_database_diagnostics()
    backups = admin_svc.list_backups()
    perf = PerformanceMonitorService(db.session).get_summary()
    errors = ErrorTrackerService(db.session).list_errors(resolved=False, page=1, per_page=10).items
    flagged = NewsService(db.session).list_articles(moderation_status="flagged", per_page=10).items
    feedback = NewsService(db.session).list_feedback(status="open", per_page=10).items
    return render_template(
        "admin/dashboard.html",
        diagnostics=diagnostics,
        backups=backups,
        perf=perf,
        errors=errors,
        flagged_articles=flagged,
        open_feedback=feedback,
    )


@web_bp.post("/admin/backups/create")
@permission_required("manage:system")
def create_backup():
    notes = request.form.get("notes", "")
    AdminService(db.session).create_snapshot_backup(
        backup_dir=Path(current_app.config["BACKUP_DIR"]),
        actor=current_user,
        notes=notes,
        ip_address=request.remote_addr,
    )
    flash("Database JSON snapshot backup created.", "success")
    return redirect(url_for("web.admin_dashboard"))


@web_bp.post("/admin/backups/<int:backup_id>/restore")
@permission_required("manage:system")
def restore_backup(backup_id: int):
    try:
        res = AdminService(db.session).restore_snapshot_backup(
            backup_id=backup_id,
            actor=current_user,
            ip_address=request.remote_addr,
        )
        flash(f"Backup restored cleanly: {res}", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.admin_dashboard"))


@web_bp.post("/admin/errors/<int:error_id>/resolve")
@permission_required("manage:system")
def resolve_error(error_id: int):
    ErrorTrackerService(db.session).mark_resolved(error_id)
    flash(f"Error #{error_id} marked resolved.", "info")
    return redirect(url_for("web.admin_dashboard"))


@web_bp.post("/admin/feedback/<int:feedback_id>/resolve")
@permission_required("moderate:news")
def resolve_feedback(feedback_id: int):
    NewsService(db.session).resolve_feedback(
        feedback_id=feedback_id, status="reviewed", actor=current_user
    )
    flash("Feedback marked reviewed.", "info")
    return redirect(url_for("web.admin_dashboard"))


# 12. Analytics
@web_bp.get("/analytics")
@permission_required("view:analytics")
def analytics_page():
    days = request.args.get("days", default=30, type=int)
    pack = AdvancedAnalyticsService(db.session).get_full_analytics_pack(days=days)
    return render_template(
        "analytics/index.html",
        summary=pack["summary"],
        advanced=pack,
        days=days,
    )


@web_bp.post("/analytics/export")
@permission_required("export:reports")
def export_analytics_dashboard():
    fmt = request.form.get("fmt", "json")
    days = request.form.get("days", default=30, type=int)
    report = AdvancedAnalyticsService(db.session).export_dashboard(
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        fmt=fmt,
        days=days,
        actor=current_user,
    )
    return redirect(url_for("web.download_report", report_id=report.id))


# 13. Reports
@web_bp.get("/reports")
@permission_required("export:reports")
def reports_page():
    page = request.args.get("page", default=1, type=int)
    pager = ReportService(db.session).list_reports(page=page, per_page=20)
    schedules = ScheduledReportService(db.session).list_schedules()
    return render_template("reports/index.html", pager=pager, schedules=schedules)


@web_bp.post("/reports/custom")
@permission_required("export:reports")
def build_custom_report():
    try:
        min_score_raw = request.form.get("min_score", "").strip()
        report = CustomReportBuilder(db.session).build_custom_report(
            output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
            title=request.form.get("title", "Custom Verification Report"),
            assessment=request.form.get("assessment", "").strip() or None,
            domain=request.form.get("domain", "").strip() or None,
            min_score=float(min_score_raw) if min_score_raw else None,
            fmt=request.form.get("fmt", "csv"),
            actor=current_user,
        )
        return redirect(url_for("web.download_report", report_id=report.id))
    except TruthLensError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("web.reports_page"))


@web_bp.post("/reports/trends")
@permission_required("export:reports")
def generate_trend_report_web():
    report = CustomReportBuilder(db.session).generate_trend_report(
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        days=request.form.get("days", default=30, type=int),
        fmt=request.form.get("fmt", "pdf"),
        actor=current_user,
    )
    return redirect(url_for("web.download_report", report_id=report.id))


@web_bp.post("/reports/sources")
@permission_required("export:reports")
def generate_source_reliability_report_web():
    report = CustomReportBuilder(db.session).generate_source_reliability_report(
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        fmt=request.form.get("fmt", "pdf"),
        actor=current_user,
    )
    return redirect(url_for("web.download_report", report_id=report.id))


@web_bp.post("/reports/pdf/<int:result_id>")
@permission_required("export:reports")
def generate_pdf_report(result_id: int):
    report = ReportService(db.session).generate_pdf_report(
        verification_result_id=result_id,
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        actor=current_user,
    )
    flash("PDF verification report generated.", "success")
    return redirect(url_for("web.download_report", report_id=report.id))


@web_bp.post("/reports/csv")
@permission_required("export:reports")
def generate_csv_report():
    assessment_filter = request.form.get("assessment", "").strip() or None
    report = ReportService(db.session).generate_csv_export(
        output_dir=Path(current_app.config["REPORT_EXPORT_DIR"]),
        assessment_filter=assessment_filter,
        actor=current_user,
    )
    flash("CSV export generated.", "success")
    return redirect(url_for("web.download_report", report_id=report.id))


@web_bp.get("/reports/download/<int:report_id>")
@permission_required("export:reports")
def download_report(report_id: int):
    report = ReportService(db.session).get_report(report_id)
    return send_file(Path(report.file_path), as_attachment=True)


# 14. Audit Logs
@web_bp.get("/admin/audit-logs")
@permission_required("view:audit")
def audit_logs():
    page = request.args.get("page", default=1, type=int)
    action = request.args.get("action", default="").strip()
    actor = request.args.get("actor", default="").strip()
    pager = AuditService(db.session).list_logs(
        action=action or None,
        actor_username=actor or None,
        page=page,
        per_page=25,
    )
    return render_template("admin/audit_logs.html", pager=pager, action=action, actor=actor)


# 15. Settings
@web_bp.route("/admin/settings", methods=["GET", "POST"])
@permission_required("manage:system")
def settings_page():
    admin_svc = AdminService(db.session)
    verifier = VerificationService(db.session)
    if request.method == "POST":
        try:
            if "setting_key" in request.form:
                admin_svc.update_setting(
                    key=request.form["setting_key"],
                    value=request.form.get("setting_value", ""),
                    actor=current_user,
                    ip_address=request.remote_addr,
                )
                flash("System setting updated.", "success")
            elif "rule_id" in request.form:
                verifier.update_rule(
                    rule_id=int(request.form["rule_id"]),
                    weight=float(request.form.get("weight", 10.0)),
                    max_impact=float(request.form.get("max_impact", 25.0)),
                    threshold_value=float(request.form.get("threshold_value", 0.0)),
                    is_enabled=request.form.get("is_enabled") == "on",
                    actor=current_user,
                )
                flash("Verification rule configuration updated.", "success")
            return redirect(url_for("web.settings_page"))
        except TruthLensError as exc:
            flash(exc.message, "danger")

    return render_template(
        "admin/settings.html",
        settings=admin_svc.list_settings(),
        rules=verifier.list_rules(),
    )


def _render_admin_rules(
    *,
    suite_results=None,
    sandbox_result=None,
):
    mgr = RuleManagementService(db.session)
    pol_svc = VerificationPolicyService(db.session)
    pol_svc.ensure_defaults()
    rules = VerificationService(db.session).list_rules()
    versions_by_rule = {r.id: mgr.list_versions(r.id) for r in rules}
    return render_template(
        "admin/rules.html",
        rules=rules,
        versions_by_rule=versions_by_rule,
        dependencies=mgr.list_dependencies(),
        exec_logs=mgr.list_execution_history(per_page=25).items,
        policies=pol_svc.list_policies(),
        suite_results=suite_results,
        sandbox_result=sandbox_result,
    )


@web_bp.get("/admin/rules")
@permission_required("manage:system")
def admin_rules_dashboard():
    return _render_admin_rules()


@web_bp.post("/admin/rules/<int:rule_id>/update")
@permission_required("manage:system")
def admin_rule_update(rule_id: int):
    try:
        _, ver = RuleManagementService(db.session).update_rule_versioned(
            rule_id=rule_id,
            weight=float(request.form.get("weight", 10.0)),
            max_impact=float(request.form.get("max_impact", 25.0)),
            threshold_value=float(request.form.get("threshold_value", 0.0)),
            is_enabled=request.form.get("is_enabled") == "on",
            change_note=request.form.get("change_note", ""),
            actor=current_user,
        )
        flash(f"Rule updated and saved as v{ver.version_number}.", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.admin_rules_dashboard"))


@web_bp.post("/admin/rules/dependencies/add")
@permission_required("manage:system")
def admin_rule_add_dependency():
    try:
        RuleManagementService(db.session).add_dependency(
            rule_code=request.form.get("rule_code", ""),
            depends_on_code=request.form.get("depends_on_code", ""),
            condition_mode=request.form.get("condition_mode", "always"),
            actor=current_user,
        )
        flash("Rule dependency added.", "success")
    except TruthLensError as exc:
        flash(exc.message, "danger")
    return redirect(url_for("web.admin_rules_dashboard"))


@web_bp.post("/admin/rules/dependencies/<int:dep_id>/delete")
@permission_required("manage:system")
def admin_rule_delete_dependency(dep_id: int):
    RuleManagementService(db.session).delete_dependency(dep_id, actor=current_user)
    flash("Rule dependency removed.", "info")
    return redirect(url_for("web.admin_rules_dashboard"))


@web_bp.post("/admin/rules/self-test")
@permission_required("manage:system")
def run_rule_self_tests():
    mgr = RuleManagementService(db.session)
    return _render_admin_rules(suite_results=mgr.run_builtin_rule_suite())


@web_bp.post("/admin/rules/<int:rule_id>/rollback")
@permission_required("manage:system")
def admin_rule_rollback(rule_id: int):
    try:
        ver_num = int(request.form.get("version_number", "1"))
        _, new_ver = RuleManagementService(db.session).rollback_to_version(
            rule_id=rule_id,
            version_number=ver_num,
            actor=current_user,
        )
        flash(f"Rolled back rule to v{ver_num} (saved as v{new_ver.version_number}).", "success")
    except (TruthLensError, ValueError) as exc:
        msg = exc.message if isinstance(exc, TruthLensError) else str(exc)
        flash(msg, "danger")
    return redirect(url_for("web.admin_rules_dashboard"))


@web_bp.post("/admin/rules/sandbox")
@permission_required("manage:system")
def admin_rule_sandbox():
    mgr = RuleManagementService(db.session)
    try:
        evaluation = mgr.run_rule_sandbox(
            rule_code=request.form.get("rule_code", ""),
            title=request.form.get("title", ""),
            content=request.form.get("content", ""),
            source_url=request.form.get("source_url") or None,
            author=request.form.get("author") or None,
        )
        return _render_admin_rules(sandbox_result=evaluation)
    except TruthLensError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("web.admin_rules_dashboard"))


@web_bp.post("/admin/rules/policies")
@permission_required("manage:system")
def admin_create_verification_policy():
    pol_svc = VerificationPolicyService(db.session)
    try:
        disabled = [
            c.strip()
            for c in (request.form.get("disabled_rules") or "").split(",")
            if c.strip()
        ]
        pol_svc.create_policy(
            name=request.form.get("name", ""),
            pipeline_name=request.form.get("pipeline_name", "default"),
            low_max=float(request.form.get("low_max", "29.99")),
            medium_max=float(request.form.get("medium_max", "59.99")),
            min_words=int(request.form.get("min_words", "25")),
            disabled_rules=disabled,
            description=request.form.get("description", ""),
            actor=current_user,
        )
        flash("Verification policy created.", "success")
    except (TruthLensError, ValueError) as exc:
        msg = exc.message if isinstance(exc, TruthLensError) else str(exc)
        flash(msg, "danger")
    return redirect(url_for("web.admin_rules_dashboard"))


# 16. User Profile & Notifications
@web_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile_page():
    profile_form = ProfileForm(prefix="prof", obj=current_user)
    pw_form = ChangePasswordForm(prefix="pw")

    if request.method == "POST":
        try:
            if "prof-submit" in request.form and profile_form.validate_on_submit():
                UserService(db.session).update_profile(
                    user=current_user,
                    full_name=profile_form.full_name.data or "",
                    email=profile_form.email.data or "",
                    ip_address=request.remote_addr,
                )
                flash("Profile updated.", "success")
                return redirect(url_for("web.profile_page"))
            if "pw-submit" in request.form and pw_form.validate_on_submit():
                AuthService(db.session).change_password(
                    user=current_user,
                    current_password=pw_form.current_password.data or "",
                    new_password=pw_form.new_password.data or "",
                    ip_address=request.remote_addr,
                )
                flash("Password updated.", "success")
                return redirect(url_for("web.profile_page"))
        except TruthLensError as exc:
            flash(exc.message, "danger")

    notifications = NotificationService(db.session).list_for_user(
        user_id=current_user.id, page=1, per_page=20
    ).items
    return render_template(
        "users/profile.html",
        profile_form=profile_form,
        pw_form=pw_form,
        notifications=notifications,
    )


@web_bp.post("/notifications/read-all")
@login_required
def mark_all_notifications_read():
    NotificationService(db.session).mark_all_read(current_user.id)
    flash("All notifications marked as read.", "info")
    return redirect(url_for("web.profile_page"))


# 17. Fact-Check Cross-Reference Registry UI
@web_bp.route("/factchecks", methods=["GET", "POST"])
@permission_required("view:history")
def factchecks_page():
    svc = FactCheckRegistryService(db.session)
    match_results = None
    if request.method == "POST":
        action = request.form.get("action", "register")
        try:
            if action == "match":
                match_results = svc.match_article_claims(
                    title=request.form.get("match_title", ""),
                    content=request.form.get("match_content", ""),
                    min_similarity=0.20,
                )
            else:
                if not current_user.has_permission("manage:sources"):
                    flash("Moderator or Admin permission required to register claims.", "danger")
                    return redirect(url_for("web.factchecks_page"))
                svc.register_factcheck(
                    claim_text=request.form.get("claim_text", ""),
                    raw_rating=request.form.get("raw_rating", "false"),
                    publisher_name=request.form.get("publisher_name", ""),
                    reference_url=request.form.get("reference_url", ""),
                    language=request.form.get("language", "en"),
                    actor=current_user,
                )
                flash("Fact-check reference registered.", "success")
                return redirect(url_for("web.factchecks_page"))
        except TruthLensError as exc:
            flash(exc.message, "danger")

    verdict = request.args.get("verdict", default="").strip() or None
    page = request.args.get("page", default=1, type=int)
    pager = svc.list_factchecks(verdict=verdict, page=page, per_page=20)
    return render_template(
        "sources/factchecks.html",
        pager=pager,
        verdict=verdict or "",
        match_results=match_results,
    )


@web_bp.post("/factchecks/<int:reference_id>/deactivate")
@permission_required("manage:sources")
def deactivate_factcheck_web(reference_id: int):
    FactCheckRegistryService(db.session).deactivate_factcheck(reference_id, actor=current_user)
    flash("Fact-check reference deactivated.", "info")
    return redirect(url_for("web.factchecks_page"))


# 18. Moderation Triage Queue & Runtime Diagnostics UI
@web_bp.get("/admin/triage")
@permission_required("moderate:news")
def admin_triage_page():
    articles = (
        db.session.query(NewsArticle)
        .filter(NewsArticle.moderation_status.in_(["pending", "flagged"]))
        .order_by(NewsArticle.id.desc())
        .limit(100)
        .all()
    )
    src_svc = SourceRegistryService(db.session)
    candidates: list[ModerationCandidate] = []
    latencies: list[float] = []
    for art in articles:
        latest = art.verification_results[-1] if art.verification_results else None
        score = float(latest.suspicion_score) if latest else 25.0
        if latest:
            latencies.append(float(latest.execution_ms))
        open_fb = sum(1 for fb in art.feedback_items if fb.status == "open")
        is_blocked = bool(
            art.source_domain and src_svc.find_blocked_match(art.source_domain) is not None
        )
        candidates.append(
            ModerationCandidate(
                article_id=art.id,
                title=art.title,
                suspicion_score=score,
                moderation_status=art.moderation_status,
                open_feedback_count=open_fb,
                created_at=art.created_at,
                is_blocked_domain=is_blocked,
            )
        )

    queue = ModerationQueuePrioritizer().rank(candidates)
    sla = SLAComplianceMonitor().evaluate(latencies)
    diagnostics = RuntimeDiagnosticsService(db.session, app=current_app).run()
    leaderboard = DomainLeaderboardService(db.session).get_leaderboard(limit=10)
    return render_template(
        "admin/triage.html",
        queue=queue,
        sla=sla,
        diagnostics=diagnostics,
        leaderboard=leaderboard,
    )
