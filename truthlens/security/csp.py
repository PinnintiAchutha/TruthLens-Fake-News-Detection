"""Content-Security-Policy, Permissions-Policy, and security header builder & auditor."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class SecurityHeaderAudit:
    """Audit result verifying mandatory HTTP security response headers."""

    passed: bool
    missing_headers: list[str] = field(default_factory=list)
    weak_directives: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "missing_headers": list(self.missing_headers),
            "weak_directives": list(self.weak_directives),
        }


def build_csp_header(*, allow_cdn_charts: bool = True) -> str:
    """Construct a strict Content-Security-Policy header string."""
    script_src = "'self' https://cdn.jsdelivr.net" if allow_cdn_charts else "'self'"
    style_src = "'self' 'unsafe-inline' https://cdn.jsdelivr.net" if allow_cdn_charts else "'self'"
    directives = [
        "default-src 'self'",
        f"script-src {script_src}",
        f"style-src {style_src}",
        "img-src 'self' data:",
        "font-src 'self' https://cdn.jsdelivr.net",
        "object-src 'none'",
        "base-uri 'self'",
        "frame-ancestors 'self'",
        "form-action 'self'",
    ]
    return "; ".join(directives)


def build_security_headers(*, enable_hsts: bool = False) -> dict[str, str]:
    headers = {
        "Content-Security-Policy": build_csp_header(),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    }
    if enable_hsts:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return headers


def audit_response_headers(headers: dict[str, str]) -> SecurityHeaderAudit:
    lower_map = {k.lower(): v for k, v in headers.items()}
    required = (
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
    )
    missing = [h for h in required if h not in lower_map]
    weak: list[str] = []

    csp = lower_map.get("content-security-policy", "")
    if csp and "object-src 'none'" not in csp:
        weak.append("CSP should restrict object-src 'none'.")
    if "unsafe-eval" in csp:
        weak.append("CSP must not permit 'unsafe-eval'.")
    if lower_map.get("x-content-type-options", "").lower() != "nosniff" and (
        "x-content-type-options" in lower_map
    ):
        weak.append("X-Content-Type-Options must be 'nosniff'.")

    return SecurityHeaderAudit(
        passed=not missing and not weak,
        missing_headers=missing,
        weak_directives=weak,
    )
