"""SSRF-safe signed webhook payload builder and HMAC-SHA256 verifier."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any

from truthlens.monitoring.exceptions import ValidationError
from truthlens.security.url_guard import assert_ssrf_safe


@dataclass(frozen=True, slots=True)
class PreparedWebhookDelivery:
    """Validated target URL, serialized JSON body, and HMAC signature headers."""

    target_url: str
    event_type: str
    headers: dict[str, str]
    body_bytes: bytes


class SignedWebhookDispatcher:
    """Builds and verifies SSRF-safe HMAC-SHA256 signed webhook deliveries."""

    def sign_payload(self, *, secret: str, timestamp: int, body_bytes: bytes) -> str:
        if not secret:
            raise ValidationError("Webhook signing secret cannot be empty.")
        signed_msg = f"{timestamp}.".encode("ascii") + body_bytes
        digest = hmac.new(secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()
        return f"t={timestamp},v1={digest}"

    def prepare_delivery(
        self,
        *,
        target_url: str,
        event_type: str,
        payload: dict[str, Any],
        secret: str,
        timestamp: int | None = None,
    ) -> PreparedWebhookDelivery:
        validated = assert_ssrf_safe(target_url, resolve_dns=False)
        ts = int(timestamp if timestamp is not None else time.time())
        envelope = {"event": event_type, "timestamp": ts, "data": payload}
        body_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = self.sign_payload(secret=secret, timestamp=ts, body_bytes=body_bytes)
        return PreparedWebhookDelivery(
            target_url=validated.normalized_url,
            event_type=event_type,
            headers={
                "Content-Type": "application/json",
                "X-TruthLens-Event": event_type,
                "X-TruthLens-Signature": sig,
            },
            body_bytes=body_bytes,
        )

    def verify_signature(
        self,
        *,
        secret: str,
        signature_header: str,
        body_bytes: bytes,
        max_skew_seconds: int = 300,
        now_ts: int | None = None,
    ) -> bool:
        parts = dict(
            item.split("=", 1) for item in (signature_header or "").split(",") if "=" in item
        )
        if "t" not in parts or "v1" not in parts:
            return False
        try:
            ts = int(parts["t"])
        except ValueError:
            return False
        current = int(now_ts if now_ts is not None else time.time())
        if abs(current - ts) > max_skew_seconds:
            return False
        expected = self.sign_payload(secret=secret, timestamp=ts, body_bytes=body_bytes)
        return hmac.compare_digest(expected, signature_header.strip())
