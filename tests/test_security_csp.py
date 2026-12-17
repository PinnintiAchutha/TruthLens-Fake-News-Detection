"""Unit tests for Phase 75 CSP and HTTP security header builder & auditor."""

from __future__ import annotations

from truthlens.security.csp import audit_response_headers, build_security_headers


def test_security_headers_and_audit() -> None:
    hdrs = build_security_headers(enable_hsts=True)
    assert "Strict-Transport-Security" in hdrs
    audit_ok = audit_response_headers(hdrs)
    assert audit_ok.passed is True

    audit_bad = audit_response_headers(
        {"Content-Security-Policy": "default-src * 'unsafe-eval'"}
    )
    assert audit_bad.passed is False
    assert len(audit_bad.missing_headers) == 3
    assert len(audit_bad.weak_directives) == 2
    assert audit_bad.to_dict()["passed"] is False
