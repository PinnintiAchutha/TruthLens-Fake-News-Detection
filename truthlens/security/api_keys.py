"""Scoped SHA-256 service API token generator, verifier, and rotation helper."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

TOKEN_PREFIX = "tl_live_"


@dataclass(frozen=True, slots=True)
class IssuedAPIKey:
    """In-memory token record pairing plaintext secret (shown once) with SHA-256 hash."""

    key_id: str
    name: str
    prefix: str
    plaintext_token: str
    token_hash: str
    scopes: tuple[str, ...]
    created_at: datetime
    expires_at: datetime | None

    def to_metadata(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "name": self.name,
            "prefix": self.prefix,
            "scopes": list(self.scopes),
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


def hash_api_token(plaintext: str) -> str:
    return hashlib.sha256((plaintext or "").encode("utf-8")).hexdigest()


class ServiceAPIKeyManager:
    """Issues, verifies, scopes, and revokes service-to-service API tokens."""

    def __init__(self) -> None:
        self._keys_by_hash: dict[str, IssuedAPIKey] = {}
        self._revoked_ids: set[str] = set()

    def issue(
        self,
        *,
        name: str,
        scopes: tuple[str, ...] = ("verify:news", "view:history"),
        ttl_days: int | None = 90,
        now: datetime | None = None,
    ) -> IssuedAPIKey:
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        key_id = secrets.token_hex(8)
        secret_part = secrets.token_urlsafe(24)
        plaintext = f"{TOKEN_PREFIX}{key_id}_{secret_part}"
        digest = hash_api_token(plaintext)
        expires = ts + timedelta(days=ttl_days) if ttl_days is not None else None

        rec = IssuedAPIKey(
            key_id=key_id,
            name=name.strip() or "service-token",
            prefix=plaintext[:16],
            plaintext_token=plaintext,
            token_hash=digest,
            scopes=tuple(sorted(set(scopes))),
            created_at=ts,
            expires_at=expires,
        )
        self._keys_by_hash[digest] = rec
        return rec

    def verify(
        self,
        plaintext_token: str,
        *,
        required_scope: str | None = None,
        now: datetime | None = None,
    ) -> IssuedAPIKey | None:
        digest = hash_api_token(plaintext_token)
        rec = self._keys_by_hash.get(digest)
        if rec is None or rec.key_id in self._revoked_ids:
            return None
        if not hmac.compare_digest(rec.token_hash, digest):
            return None
        ts = (now or datetime.now(UTC)).astimezone(UTC)
        if rec.expires_at is not None and ts >= rec.expires_at:
            return None
        if required_scope and required_scope not in rec.scopes:
            return None
        return rec

    def revoke(self, key_id: str) -> bool:
        found = any(rec.key_id == key_id for rec in self._keys_by_hash.values())
        if found:
            self._revoked_ids.add(key_id)
        return found
