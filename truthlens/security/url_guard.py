"""URL validation and SSRF protection guard for TruthLens URL extraction."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

from truthlens.monitoring.exceptions import SSRFBlockedError, ValidationError

ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}
SUSPICIOUS_URL_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip"}
URL_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
}


@dataclass(frozen=True, slots=True)
class ValidatedURL:
    """Normalized URL metadata produced after structural and SSRF checks."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    domain: str
    port: int | None
    path: str
    is_shortener: bool
    has_ip_literal: bool
    has_suspicious_tld: bool


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if the IP belongs to any non-public or special-purpose range."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_forbidden_ip(ip_obj.ipv4_mapped)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def extract_registered_domain(hostname: str) -> str:
    """Extract normalized domain (stripping leading www.) without external dependencies."""
    clean = hostname.strip().lower().rstrip(".")
    if clean.startswith("www."):
        clean = clean[4:]
    return clean


def validate_url_structure(raw_url: str) -> ValidatedURL:
    """Validate URL syntax, scheme, absence of embedded credentials, and host format."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValidationError("URL cannot be empty.")

    candidate = raw_url.strip()
    if len(candidate) > 2048:
        raise ValidationError("URL exceeds maximum allowed length of 2048 characters.")
    if any(ch.isspace() for ch in candidate):
        raise ValidationError("URL must not contain whitespace.")

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValidationError(
            f"Unsupported URL scheme '{scheme or 'none'}'. Only http and https are allowed."
        )

    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise ValidationError("URLs containing embedded credentials are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValidationError("URL must include a valid hostname.")

    has_ip_literal = False
    try:
        ipaddress.ip_address(hostname)
        has_ip_literal = True
    except ValueError as exc:
        if "." not in hostname and hostname not in BLOCKED_HOSTNAMES:
            raise ValidationError("Hostname must be a valid fully qualified domain name.") from exc

    domain = extract_registered_domain(hostname)
    has_suspicious_tld = any(domain.endswith(tld) for tld in SUSPICIOUS_URL_TLDS)
    is_shortener = domain in URL_SHORTENER_DOMAINS

    port: int | None = None
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValidationError("URL contains an invalid port number.") from exc

    if port is not None and port not in {80, 443, 8080, 8443}:
        raise ValidationError(f"Port {port} is not allowed for URL extraction.")

    normalized_url = parsed._replace(scheme=scheme, fragment="").geturl()
    return ValidatedURL(
        original_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        domain=domain,
        port=port,
        path=parsed.path or "/",
        is_shortener=is_shortener,
        has_ip_literal=has_ip_literal,
        has_suspicious_tld=has_suspicious_tld,
    )


def assert_ssrf_safe(
    raw_url: str,
    *,
    allow_private_network: bool = False,
    resolve_dns: bool = True,
) -> ValidatedURL:
    """Validate URL structure and verify target host does not resolve to private/internal IPs."""
    validated = validate_url_structure(raw_url)
    if allow_private_network:
        return validated

    if (
        validated.hostname in BLOCKED_HOSTNAMES
        or validated.hostname.endswith(".local")
        or validated.hostname.endswith(".internal")
    ):
        raise SSRFBlockedError(f"Target host '{validated.hostname}' is blocked by SSRF policy.")

    if validated.has_ip_literal:
        ip_obj = ipaddress.ip_address(validated.hostname)
        if _is_forbidden_ip(ip_obj):
            raise SSRFBlockedError(
                f"Target IP '{validated.hostname}' is in a restricted network range."
            )
        return validated

    if resolve_dns:
        try:
            addr_infos = socket.getaddrinfo(
                validated.hostname,
                validated.port or (443 if validated.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise ValidationError(f"Unable to resolve hostname '{validated.hostname}'.") from exc

        for info in addr_infos:
            ip_str = info[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if _is_forbidden_ip(ip_obj):
                raise SSRFBlockedError(
                    f"Resolved IP '{ip_str}' for '{validated.hostname}' is blocked by SSRF policy."
                )

    return validated
