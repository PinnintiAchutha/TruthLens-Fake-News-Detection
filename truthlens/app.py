"""Flask Application Factory for TruthLens."""

from __future__ import annotations

import time
import uuid

from flask import Flask, g, jsonify, render_template, request
from flask_login import current_user
from werkzeug.exceptions import HTTPException

from truthlens.api.routes import api_bp
from truthlens.config.settings import get_config
from truthlens.database.extensions import csrf, db, login_manager
from truthlens.database.models import User
from truthlens.monitoring.error_tracker import ErrorTrackerService, PerformanceMonitorService
from truthlens.monitoring.exceptions import TruthLensError
from truthlens.monitoring.logger import configure_logging
from truthlens.security.rate_limiter import rate_limiter
from truthlens.web.routes import web_bp


def create_app(config_name: str | None = None, *, init_db_tables: bool = False) -> Flask:
    """Application Factory pattern creating a configured Flask instance."""
    app = Flask(
        __name__,
        template_folder="web/templates",
        static_folder="web/static",
    )
    cfg = get_config(config_name)
    app.config.from_object(cfg)

    configure_logging(app.config.get("LOG_DIR") if not app.testing else None)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    login_manager.login_view = "web.login"
    login_manager.login_message_category = "warning"

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        try:
            return db.session.get(User, int(user_id))
        except (ValueError, TypeError):
            return None

    @login_manager.unauthorized_handler
    def handle_unauthorized():
        if request.path.startswith("/api/"):
            return jsonify(
                {
                    "error": "authentication_error",
                    "message": "Authentication required.",
                    "status_code": 401,
                }
            ), 401
        from flask import redirect, url_for

        return redirect(url_for("web.login", next=request.path))

    # Exempt stateless JSON API endpoints from CSRF while enforcing strict CSRF on HTML forms
    csrf.exempt(api_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(web_bp)

    @app.before_request
    def _before_request() -> None:
        g.request_id = uuid.uuid4().hex[:12]
        g.request_started_at = time.perf_counter()
        if request.endpoint == "static":
            return
        client_key = f"ip:{request.remote_addr or 'unknown'}"
        limit = app.config.get("RATE_LIMIT_DEFAULT_PER_MINUTE", 120)
        rate_limiter.enforce(client_key, limit=limit, window_seconds=60)

    @app.after_request
    def _after_request(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if hasattr(g, "request_started_at") and request.endpoint != "static":
            elapsed_ms = (time.perf_counter() - g.request_started_at) * 1000.0
            if not app.testing:
                try:
                    PerformanceMonitorService(db.session).record(
                        endpoint=(request.endpoint or request.path)[:160],
                        method=request.method,
                        status_code=response.status_code,
                        duration_ms=elapsed_ms,
                    )
                except Exception:  # noqa: BLE001
                    db.session.rollback()
        return response

    @app.errorhandler(TruthLensError)
    def _handle_domain_error(exc: TruthLensError):
        if request.path.startswith("/api/"):
            return jsonify(exc.to_dict()), exc.status_code
        return (
            render_template(
                "errors/error.html",
                status_code=exc.status_code,
                error_code=exc.error_code,
                message=exc.message,
            ),
            exc.status_code,
        )

    @app.errorhandler(HTTPException)
    def _handle_http_exception(exc: HTTPException):
        code = exc.code or 400
        err_name = exc.name.lower().replace(" ", "_")
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": err_name,
                        "message": exc.description,
                        "status_code": code,
                    }
                ),
                code,
            )
        return (
            render_template(
                "errors/error.html",
                status_code=code,
                error_code=err_name,
                message=exc.description,
            ),
            code,
        )

    @app.errorhandler(Exception)
    def _handle_unexpected_error(exc: Exception):
        db.session.rollback()
        uid = current_user.id if getattr(current_user, "is_authenticated", False) else None
        try:
            ErrorTrackerService(db.session).capture(
                error_code="unhandled_exception",
                message=str(exc),
                path=request.path,
                method=request.method,
                exc=exc,
                user_id=uid,
            )
        except Exception:  # noqa: BLE001
            db.session.rollback()
        if request.path.startswith("/api/"):
            return (
                jsonify(
                    {
                        "error": "internal_error",
                        "message": "An unexpected server error occurred.",
                        "status_code": 500,
                    }
                ),
                500,
            )
        return (
            render_template(
                "errors/error.html",
                status_code=500,
                error_code="internal_error",
                message="An unexpected server error occurred.",
            ),
            500,
        )

    if init_db_tables:
        with app.app_context():
            db.create_all()

    return app
