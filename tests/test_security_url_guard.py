"""Security tests for URL validation and SSRF protection."""

from __future__ import annotations

import socket

import pytest

from truthlens.monitoring.exceptions import SSRFBlockedError, ValidationError
from truthlens.security.url_guard import (
    assert_ssrf_safe,
    extract_registered_domain,
    validate_url_structure,
)


@pytest.mark.security
@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "ftp://example.com/article",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://user:pass@example.com/news",
        "https://example.com/bad path",
        "https://example.com:22/ssh",
        "https://justlocalhost",
    ],
)
def test_validate_url_structure_rejects_malformed_or_disallowed_urls(bad_url: str) -> None:
    with pytest.raises(ValidationError):
        validate_url_structure(bad_url)


@pytest.mark.security
@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost/admin",
        "http://127.0.0.1/internal",
        "http://10.0.0.5/secret",
        "http://192.168.1.10/router",
        "http://172.16.0.1/panel",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/loopback",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://service.internal/metrics",
    ],
)
def test_ssrf_guard_blocks_private_loopback_and_metadata_targets(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        assert_ssrf_safe(blocked_url, resolve_dns=False)


@pytest.mark.security
def test_ssrf_guard_blocks_dns_resolving_to_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFBlockedError):
        assert_ssrf_safe("https://rebind.attacker.example/article", resolve_dns=True)


@pytest.mark.security
def test_ssrf_guard_allows_public_ip_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    result = assert_ssrf_safe("https://www.reuters.com/world/story#frag", resolve_dns=True)
    assert result.domain == "reuters.com"
    assert "#" not in result.normalized_url
    assert result.is_shortener is False


def test_extract_registered_domain_and_shortener_detection() -> None:
    assert extract_registered_domain("WWW.BBC.COM.") == "bbc.com"
    short = validate_url_structure("https://bit.ly/3xyz")
    assert short.is_shortener is True
    suspicious = validate_url_structure("https://breaking-news.xyz/alert")
    assert suspicious.has_suspicious_tld is True
