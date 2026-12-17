"""Flask blueprint route security posture auditor (auth, RBAC, CSRF enforcement)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from flask import Flask

PUBLIC_SAFE_ENDPOINTS: frozenset[str] = frozenset(
    {
        "static",
        "web.index",
        "web.login",
        "web.register",
        "api.api_health",
        "api.health_check",
        "api.api_login",
        "api.api_logout",
        "api.api_register",
    }
)


@dataclass(slots=True)
class RoutePostureFinding:
    """Single route endpoint security inspection result."""

    endpoint: str
    rule: str
    methods: tuple[str, ...]
    is_protected: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "rule": self.rule,
            "methods": list(self.methods),
            "is_protected": self.is_protected,
            "reason": self.reason,
        }


@dataclass(slots=True)
class BlueprintSecurityAuditReport:
    """Consolidated Flask route authentication & CSRF configuration audit."""

    total_routes: int
    unprotected_routes: list[RoutePostureFinding] = field(default_factory=list)
    csrf_enabled: bool = False
    passed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_routes": self.total_routes,
            "unprotected_count": len(self.unprotected_routes),
            "csrf_enabled": self.csrf_enabled,
            "passed": self.passed,
            "unprotected_routes": [r.to_dict() for r in self.unprotected_routes],
        }


def audit_flask_security_posture(app: Flask) -> BlueprintSecurityAuditReport:
    """Inspect all registered Flask view functions for auth wrappers and CSRF."""
    unprotected: list[RoutePostureFinding] = []
    total = 0
    for rule in app.url_map.iter_rules():
        endpoint = rule.endpoint
        if endpoint == "static":
            continue
        total += 1
        if endpoint in PUBLIC_SAFE_ENDPOINTS:
            continue
        view_fn = app.view_functions.get(endpoint)
        # Flask-Login / RBAC decorators wrap view functions with __wrapped__
        has_wrapper = hasattr(view_fn, "__wrapped__")
        if not has_wrapper:
            unprotected.append(
                RoutePostureFinding(
                    endpoint=endpoint,
                    rule=rule.rule,
                    methods=tuple(sorted(m for m in rule.methods if m not in {"HEAD", "OPTIONS"})),
                    is_protected=False,
                    reason="View function lacks @login_required or @permission_required wrapper.",
                )
            )

    csrf_ext = app.extensions.get("csrf") is not None
    return BlueprintSecurityAuditReport(
        total_routes=total,
        unprotected_routes=unprotected,
        csrf_enabled=csrf_ext,
        passed=(len(unprotected) == 0 and csrf_ext),
    )
