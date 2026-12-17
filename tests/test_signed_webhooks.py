"""Unit tests for Phase 85 SSRF-safe signed webhook dispatcher."""

from __future__ import annotations

import pytest

from truthlens.monitoring.exceptions import SSRFBlockedError
from truthlens.notifications.webhooks import SignedWebhookDispatcher


def test_signed_webhook_prepare_and_verify() -> None:
    disp = SignedWebhookDispatcher()
    delivery = disp.prepare_delivery(
        target_url="https://hooks.newsroom.org/truthlens",
        event_type="article.high_suspicion",
        payload={"article_id": 15, "score": 82.0},
        secret="super-secret-hmac-key",
        timestamp=1780000000,
    )
    sig = delivery.headers["X-TruthLens-Signature"]
    assert disp.verify_signature(
        secret="super-secret-hmac-key",
        signature_header=sig,
        body_bytes=delivery.body_bytes,
        now_ts=1780000010,
    )
    assert not disp.verify_signature(
        secret="wrong-key",
        signature_header=sig,
        body_bytes=delivery.body_bytes,
        now_ts=1780000010,
    )
    assert not disp.verify_signature(
        secret="super-secret-hmac-key",
        signature_header=sig,
        body_bytes=delivery.body_bytes,
        now_ts=1780001000,
    )

    with pytest.raises(SSRFBlockedError):
        disp.prepare_delivery(
            target_url="http://169.254.169.254/latest/meta-data",
            event_type="x",
            payload={},
            secret="k",
        )
