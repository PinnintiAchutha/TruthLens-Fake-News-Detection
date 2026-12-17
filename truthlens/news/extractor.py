"""SSRF-safe news URL fetcher and BeautifulSoup4 HTML metadata extractor."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup
from dateutil import parser as date_parser

from truthlens.monitoring.exceptions import ExtractionError
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import ValidatedURL, assert_ssrf_safe

DEFAULT_USER_AGENT = "TruthLensBot/1.0 (+Rule-Based News Verification; non-AI)"


@dataclass(slots=True)
class ExtractedArticle:
    """Structured content & metadata extracted from a news HTML page."""

    title: str
    content: str
    source_url: str
    canonical_url: str | None
    domain: str
    author: str | None
    published_at: datetime | None
    metadata: dict[str, Any] = field(default_factory=dict)
    validated_url: ValidatedURL | None = None


def _parse_datetime_safe(raw_value: str | None) -> datetime | None:
    if not raw_value or not raw_value.strip():
        return None
    try:
        return date_parser.parse(raw_value.strip(), fuzzy=False)
    except (ValueError, TypeError, OverflowError):
        return None


def parse_html_article(
    html_text: str,
    *,
    source_url: str,
    domain: str,
    validated_url: ValidatedURL | None = None,
) -> ExtractedArticle:
    """Parse raw HTML into normalized article fields using BeautifulSoup4."""
    soup = BeautifulSoup(html_text, "lxml")

    og_title = soup.find("meta", attrs={"property": "og:title"})
    h1_tag = soup.find("h1")
    title_tag = soup.find("title")
    raw_title = (
        (og_title.get("content") if og_title else None)
        or (h1_tag.get_text(" ", strip=True) if h1_tag else None)
        or (title_tag.get_text(" ", strip=True) if title_tag else "")
    )
    title = sanitize_plain_text(str(raw_title), max_length=400)

    canonical_tag = soup.find("link", attrs={"rel": "canonical"})
    canonical_url = None
    if canonical_tag and canonical_tag.get("href"):
        canonical_url = str(canonical_tag["href"]).strip()[:2048]

    author_meta = (
        soup.find("meta", attrs={"name": "author"})
        or soup.find("meta", attrs={"property": "article:author"})
        or soup.find(attrs={"class": lambda c: c and "byline" in str(c).lower()})
    )
    raw_author = None
    if author_meta:
        raw_author = author_meta.get("content") or author_meta.get_text(" ", strip=True)
    author = sanitize_plain_text(str(raw_author), max_length=160) if raw_author else None

    date_meta = (
        soup.find("meta", attrs={"property": "article:published_time"})
        or soup.find("meta", attrs={"name": "publish_date"})
        or soup.find("meta", attrs={"name": "date"})
        or soup.find("time")
    )
    raw_date = None
    if date_meta:
        raw_date = (
            date_meta.get("content")
            or date_meta.get("datetime")
            or date_meta.get_text(" ", strip=True)
        )
    published_at = _parse_datetime_safe(str(raw_date) if raw_date else None)

    og_site = soup.find("meta", attrs={"property": "og:site_name"})
    meta_desc = soup.find("meta", attrs={"name": "description"})

    for noisy in soup.find_all(["script", "style", "noscript", "nav", "footer", "aside"]):
        noisy.decompose()

    container = soup.find("article") or soup.find("main") or soup.body or soup
    paragraphs = [p.get_text(" ", strip=True) for p in container.find_all("p")]
    body_text = " ".join(p for p in paragraphs if p)
    if not body_text:
        body_text = container.get_text(" ", strip=True)
    content = sanitize_plain_text(body_text)

    metadata: dict[str, Any] = {
        "og_site_name": sanitize_plain_text(
            str(og_site.get("content")) if og_site and og_site.get("content") else "",
            max_length=120,
        ),
        "meta_description": sanitize_plain_text(
            str(meta_desc.get("content")) if meta_desc and meta_desc.get("content") else "",
            max_length=500,
        ),
        "has_og_title": bool(og_title and og_title.get("content")),
        "has_canonical": bool(canonical_url),
        "raw_published_str": str(raw_date)[:80] if raw_date else "",
    }

    if not title and not content:
        raise ExtractionError("Could not extract readable headline or article text from HTML.")

    return ExtractedArticle(
        title=title or f"Article from {domain}",
        content=content,
        source_url=source_url,
        canonical_url=canonical_url,
        domain=domain,
        author=author or None,
        published_at=published_at,
        metadata=metadata,
        validated_url=validated_url,
    )


class URLExtractor:
    """Fetches public news URLs with hop-by-hop SSRF validation and size limits."""

    def __init__(
        self,
        *,
        timeout_seconds: int = 10,
        max_bytes: int = 2 * 1024 * 1024,
        max_redirects: int = 3,
        allow_private_network: bool = False,
        session: requests.Session | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.allow_private_network = allow_private_network
        self._http = session or requests.Session()

    def fetch_and_extract(self, raw_url: str, *, resolve_dns: bool = True) -> ExtractedArticle:
        current_url = raw_url
        validated: ValidatedURL | None = None

        for hop in range(self.max_redirects + 1):
            validated = assert_ssrf_safe(
                current_url,
                allow_private_network=self.allow_private_network,
                resolve_dns=resolve_dns,
            )
            try:
                response = self._http.get(
                    validated.normalized_url,
                    headers={
                        "User-Agent": DEFAULT_USER_AGENT,
                        "Accept": "text/html,application/xhtml+xml",
                    },
                    timeout=self.timeout_seconds,
                    allow_redirects=False,
                    stream=True,
                )
            except requests.RequestException as exc:
                raise ExtractionError(f"Failed to fetch URL: {exc}") from exc

            if 300 <= response.status_code < 400 and response.headers.get("Location"):
                if hop >= self.max_redirects:
                    raise ExtractionError("Too many HTTP redirects encountered while fetching URL.")
                current_url = urljoin(validated.normalized_url, response.headers["Location"])
                continue

            if response.status_code >= 400:
                raise ExtractionError(
                    f"Target URL returned HTTP {response.status_code}."
                )

            content_type = (response.headers.get("Content-Type") or "").lower()
            if content_type and ("html" not in content_type and "text/plain" not in content_type):
                raise ExtractionError(f"Unsupported content type '{content_type}'. Expected HTML.")

            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > self.max_bytes:
                    raise ExtractionError(
                        f"Response body exceeded maximum allowed size ({self.max_bytes} bytes)."
                    )
                chunks.append(chunk)

            raw_bytes = b"".join(chunks)
            encoding = response.encoding or "utf-8"
            html_text = raw_bytes.decode(encoding, errors="replace")
            return parse_html_article(
                html_text,
                source_url=validated.normalized_url,
                domain=validated.domain,
                validated_url=validated,
            )

        raise ExtractionError("Exceeded maximum redirect hops.")
