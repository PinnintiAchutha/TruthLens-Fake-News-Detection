"""Unit tests for Phase 74 scoped SHA-256 service API key manager."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from truthlens.security.api_keys import ServiceAPIKeyManager


def test_service_api_key_lifecycle_and_scopes() -> None:
    mgr = ServiceAPIKeyManager()
    now = datetime(2026, 6, 15, tzinfo=UTC)
    issued = mgr.issue(
        name="ci-batch-ingest",
        scopes=("verify:news",),
        ttl_days=30,
        now=now,
    )
    assert issued.plaintext_token.startswith("tl_live_")
    assert mgr.verify(issued.plaintext_token, required_scope="verify:news", now=now) is not None
    assert mgr.verify(issued.plaintext_token, required_scope="manage:system", now=now) is None
    assert (
        mgr.verify(
            issued.plaintext_token,
            required_scope="verify:news",
            now=now + timedelta(days=31),
        )
        is None
    )
    assert mgr.revoke(issued.key_id) is True
    assert mgr.verify(issued.plaintext_token, now=now) is None
    assert issued.to_metadata()["name"] == "ci-batch-ingest"
