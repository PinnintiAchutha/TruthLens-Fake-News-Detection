"""Tests for Phase 14 Unicode normalizer and dependency-aware verification pipelines."""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from truthlens.database.extensions import Base
from truthlens.database.models import SuspiciousKeyword
from truthlens.database.seed import seed_defaults
from truthlens.monitoring.exceptions import ValidationError
from truthlens.news.service import NewsService
from truthlens.sources.service import SourceRegistryService
from truthlens.verification.normalizer import (
    normalize_unicode_text,
    strip_diacritics,
    tokenize_unicode_words,
)
from truthlens.verification.pipeline import (
    build_pipeline_from_config,
    get_preset_pipeline,
)
from truthlens.verification.rules import VerificationContext


@pytest.fixture()
def session() -> Session:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        seed_defaults(s)
        yield s
    engine.dispose()


def test_unicode_normalization_catches_homoglyphs_and_zero_width() -> None:
    # Mix Cyrillic 'о' and 'а' + zero-width spaces inside English phrase
    obfuscated = "sh\u043ecking\u200b\u200b\u200b truth d\u043ect\u043ers h\u0430te this"
    res = normalize_unicode_text(obfuscated)
    assert res.zero_width_removed == 3
    assert res.homoglyph_replacements >= 4
    assert res.is_mixed_script_word_present is True
    assert "shocking truth doctors hate this" == res.folded_text

    assert strip_diacritics("Café résumé naïve") == "Cafe resume naive"
    tokens = tokenize_unicode_words("Noticias rápidas: economía local")
    assert tokens == ["noticias", "rapidas", "economia", "local"]


def test_pipeline_priority_and_dependency_resolution(session: Session) -> None:
    news = NewsService(session=session)
    sources = SourceRegistryService(session=session)

    # Blocked domain should skip DOMAIN_WHITELIST stage
    art = news.submit_text_article(
        title="Blocked Domain Pipeline Check",
        content=(
            "Article body with enough words to evaluate all stages cleanly in the pipeline "
            "including keyword and metadata checks without truncation."
        ),
        source_url="http://clickbait-alerts.example/post",
    )
    ctx = VerificationContext(
        article=art,
        trusted_domain=sources.find_trusted_match(art.source_domain),
        blocked_domain=sources.find_blocked_match(art.source_domain),
        news_source=None,
        active_keywords=list(session.query(SuspiciousKeyword).all()),
        prior_articles=[],
        rule_configs={},
    )

    pipeline = get_preset_pipeline("default")
    report = pipeline.run(ctx)
    by_code = {s.rule_code: s for s in report.stages}
    assert by_code["DOMAIN_BLACKLIST"].status == "executed"
    assert by_code["DOMAIN_WHITELIST"].status == "skipped_dependency"
    assert "already triggered" in (by_code["DOMAIN_WHITELIST"].skipped_reason or "")


def test_pipeline_rejects_cycles_and_unknown_dependencies() -> None:
    with pytest.raises(ValidationError, match="Circular dependency"):
        build_pipeline_from_config(
            "bad",
            [
                {"rule_code": "DOMAIN_BLACKLIST", "depends_on": ["DOMAIN_WHITELIST"]},
                {"rule_code": "DOMAIN_WHITELIST", "depends_on": ["DOMAIN_BLACKLIST"]},
            ],
        )

    with pytest.raises(ValidationError, match="unknown stage"):
        build_pipeline_from_config(
            "missing",
            [{"rule_code": "DOMAIN_BLACKLIST", "depends_on": ["NON_EXISTENT"]}],
        )
