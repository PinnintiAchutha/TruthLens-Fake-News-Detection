"""Unit tests for Phase 60 media ownership registry and independence evaluator."""

from __future__ import annotations

from truthlens.sources.ownership_registry import (
    MediaOwnershipRegistry,
    PublisherOwnershipRecord,
)


def test_ownership_registry_independence_and_shared_clusters() -> None:
    reg = MediaOwnershipRegistry()
    reg.register(
        PublisherOwnershipRecord(
            domain="reuters-wire.example",
            publisher_name="Reuters Mirror",
            parent_group="Thomson Reuters Corporation",
            funding_model="subscriber_commercial",
            country="UK",
        )
    )

    rep = reg.evaluate_source_independence(
        ["www.reuters.com", "reuters-wire.example", "apnews.com", "mystery-blog.example"]
    )
    assert "Thomson Reuters Corporation" in rep.shared_ownership_clusters
    assert "mystery-blog.example" in rep.opaque_domains
    assert rep.independence_score < 80.0
    assert rep.to_dict()["domains_checked"][0] == "reuters.com"
