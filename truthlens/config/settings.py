"""Environment-aware application configuration for TruthLens."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent.parent
load_dotenv(BASE_DIR / ".env")


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: str | None, default: int) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


class BaseConfig:
    """Shared base configuration across all TruthLens environments."""

    APP_NAME = "TruthLens"
    APP_TAGLINE = "Enterprise Rule-Based Fake News Detection & Verification Platform"
    SECRET_KEY = os.getenv("SECRET_KEY", "truthlens-dev-secret-change-in-production")

    # Database (SQLite dev default; PostgreSQL via DATABASE_URL in prod)
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{(BASE_DIR / 'truthlens_dev.db').as_posix()}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ECHO = _as_bool(os.getenv("SQLALCHEMY_ECHO"), False)

    # Security & Sessions
    WTF_CSRF_ENABLED = _as_bool(os.getenv("WTF_CSRF_ENABLED"), True)
    WTF_CSRF_TIME_LIMIT = 3600
    SESSION_COOKIE_HTTPONLY = _as_bool(os.getenv("SESSION_COOKIE_HTTPONLY"), True)
    SESSION_COOKIE_SAMESITE = os.getenv("SESSION_COOKIE_SAMESITE", "Lax")
    SESSION_COOKIE_SECURE = _as_bool(os.getenv("SESSION_COOKIE_SECURE"), False)
    REMEMBER_COOKIE_HTTPONLY = True
    PERMANENT_SESSION_LIFETIME = 3600 * 8

    # Rate Limiting
    RATE_LIMIT_DEFAULT_PER_MINUTE = _as_int(os.getenv("RATE_LIMIT_DEFAULT_PER_MINUTE"), 120)
    RATE_LIMIT_AUTH_PER_MINUTE = _as_int(os.getenv("RATE_LIMIT_AUTH_PER_MINUTE"), 20)

    # URL Extraction & SSRF Protection
    URL_FETCH_TIMEOUT_SECONDS = _as_int(os.getenv("URL_FETCH_TIMEOUT_SECONDS"), 10)
    URL_FETCH_MAX_BYTES = _as_int(os.getenv("URL_FETCH_MAX_BYTES"), 2 * 1024 * 1024)
    URL_FETCH_MAX_REDIRECTS = _as_int(os.getenv("URL_FETCH_MAX_REDIRECTS"), 3)
    ALLOW_PRIVATE_NETWORK_FETCH = _as_bool(os.getenv("ALLOW_PRIVATE_NETWORK_FETCH"), False)

    # Uploads & Storage
    MAX_CONTENT_LENGTH = 8 * 1024 * 1024
    ALLOWED_UPLOAD_EXTENSIONS = {".csv", ".json", ".txt"}
    BACKUP_DIR = Path(os.getenv("BACKUP_DIR", str(BASE_DIR / "backups")))
    REPORT_EXPORT_DIR = Path(os.getenv("REPORT_EXPORT_DIR", str(BASE_DIR / "reports_output")))
    LOG_DIR = Path(os.getenv("LOG_DIR", str(BASE_DIR / "logs")))

    # Verification thresholds
    ASSESSMENT_LOW_MAX = 29.99
    ASSESSMENT_MEDIUM_MAX = 59.99
    MIN_WORDS_FOR_FULL_ASSESSMENT = 25


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG = True
    TESTING = False


class TestingConfig(BaseConfig):
    """Automated pytest configuration."""

    TESTING = True
    DEBUG = False
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    RATE_LIMIT_DEFAULT_PER_MINUTE = 10000
    RATE_LIMIT_AUTH_PER_MINUTE = 10000


class ProductionConfig(BaseConfig):
    """Production configuration requiring strong SECRET_KEY and secure cookies."""

    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True


CONFIG_MAP: dict[str, type[BaseConfig]] = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(env_name: str | None = None) -> type[BaseConfig]:
    """Return the configuration class matching env_name or FLASK_ENV."""
    resolved = (env_name or os.getenv("FLASK_ENV") or "development").strip().lower()
    return CONFIG_MAP.get(resolved, DevelopmentConfig)
