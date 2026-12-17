"""Tests for source registries, keyword management, URL extractor, and news service."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base
from truthlens.database.models import User
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import (
    ConflictError,
    ExtractionError,
    SSRFBlockedError,
    ValidationError,
)
from truthlens.news.extractor import URLExtractor, parse_html_article
from truthlens.news.service import NewsService
from truthlens.sources.service import SourceRegistryService


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s, create_demo_users=True)
        yield s
    engine.dispose()


def test_source_registry_subdomain_matching_and_keywords(session: Session) -> None:
    svc = SourceRegistryService(session=session)
    trusted = svc.find_trusted_match("news.bbc.com")
    assert trusted is not None
    assert trusted.domain == "bbc.com"

    blocked = svc.find_blocked_match("sub.clickbait-alerts.example")
    assert blocked is not None
    assert blocked.severity == "critical"

    with pytest.raises(ConflictError):
        svc.add_trusted_domain(domain="reuters.com", organization_name="Reuters")

    with pytest.raises(ValidationError, match="regular expression"):
        svc.add_keyword(phrase="[unclosed", is_regex=True)

    kw = svc.add_keyword(phrase=r"\b100%\s+guaranteed\b", is_regex=True, weight=15.0)
    assert kw.is_regex is True
    svc.toggle_keyword(kw.id)
    assert kw.is_active is False

    cat = svc.add_category(name="Investigative")
    assert cat.slug == "investigative"


def test_parse_html_article_strips_scripts_and_extracts_metadata() -> None:
    sample_html = """
    <html>
      <head>
        <title>Fallback Title</title>
        <meta property="og:title" content="City Council Approves Transit Budget" />
        <meta name="author" content="Alex Mercer" />
        <meta property="article:published_time" content="2026-11-15T10:30:00Z" />
        <link rel="canonical" href="https://www.reuters.com/world/transit-budget" />
      </head>
      <body>
        <nav>Navigation Links</nav>
        <article>
          <p>The municipal council voted 9-2 on Thursday to fund light rail expansion.</p>
          <script>alert("xss")</script>
          <p>Officials released full audited projections for the next five fiscal years.</p>
        </article>
      </body>
    </html>
    """
    extracted = parse_html_article(
        sample_html,
        source_url="https://www.reuters.com/world/transit-budget",
        domain="reuters.com",
    )
    assert extracted.title == "City Council Approves Transit Budget"
    assert extracted.author == "Alex Mercer"
    assert extracted.published_at is not None
    assert extracted.canonical_url == "https://www.reuters.com/world/transit-budget"
    assert "alert" not in extracted.content
    assert "Navigation Links" not in extracted.content
    assert "light rail expansion" in extracted.content


class _FakeResponse:
    def __init__(
        self,
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> None:
        self.status_code = status_code
        self.headers = headers or {"Content-Type": "text/html; charset=utf-8"}
        self._body = body
        self.encoding = "utf-8"

    def iter_content(self, chunk_size: int = 16384):
        for idx in range(0, len(self._body), chunk_size):
            yield self._body[idx : idx + chunk_size]


class _FakeHttpSession:
    def __init__(self, responses: list[_FakeResponse]) -> None:
        self._responses = responses
        self.calls: list[str] = []

    def get(self, url: str, **kwargs):
        self.calls.append(url)
        return self._responses.pop(0)


@pytest.mark.security
def test_url_extractor_blocks_redirect_to_internal_ip() -> None:
    fake_http = _FakeHttpSession(
        [
            _FakeResponse(
                status_code=302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        ]
    )
    extractor = URLExtractor(session=fake_http)
    with pytest.raises(SSRFBlockedError):
        extractor.fetch_and_extract("https://public-news.example/redirect", resolve_dns=False)


def test_url_extractor_enforces_size_limit_and_submits_article(session: Session) -> None:
    oversized = b"<p>" + (b"x" * 2048) + b"</p>"
    extractor = URLExtractor(
        max_bytes=512,
        session=_FakeHttpSession([_FakeResponse(body=oversized)]),
    )
    with pytest.raises(ExtractionError, match="maximum allowed size"):
        extractor.fetch_and_extract("https://news.example/big", resolve_dns=False)

    valid_html = (
        b"<html><head><title>Local Grid Upgrade</title></head>"
        b"<body><article><p>Engineers completed the regional substation upgrade on "
        b"schedule with redundant transformers.</p></article></body></html>"
    )
    ok_extractor = URLExtractor(
        session=_FakeHttpSession([_FakeResponse(body=valid_html)]),
    )
    news_svc = NewsService(session=session, extractor=ok_extractor)
    analyst = session.query(User).filter_by(username="analyst").one()

    article = news_svc.submit_url_article(
        url="https://news.example/grid",
        actor=analyst,
        resolve_dns=False,
    )
    assert article.submission_type == "url"
    assert article.source_domain == "news.example"
    assert article.word_count >= 10

    news_svc.moderate_article(article_id=article.id, status="approved", notes="Verified source")
    assert article.moderation_status == "approved"

    fb = news_svc.submit_feedback(
        article_id=article.id,
        rating=5,
        comment="Clear reporting with technical details.",
        actor=analyst,
    )
    news_svc.resolve_feedback(feedback_id=fb.id, status="reviewed", actor=analyst)
    assert fb.status == "reviewed"
