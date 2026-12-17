"""Password hashing and cryptographic token helpers using Werkzeug and secrets."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from werkzeug.security import check_password_hash, generate_password_hash

PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using PBKDF2-SHA256 with high iteration count."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    return generate_password_hash(plain_password, method=PASSWORD_HASH_METHOD, salt_length=16)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Werkzeug hash."""
    if not plain_password or not password_hash:
        return False
    return check_password_hash(password_hash, plain_password)


def generate_secure_token(num_bytes: int = 32) -> str:
    """Generate a URL-safe cryptographically random token."""
    return secrets.token_urlsafe(num_bytes)


def sha256_hexdigest(value: str) -> str:
    """Return lowercase SHA-256 hex digest for normalized content fingerprinting."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings in constant time to mitigate timing side-channels."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
