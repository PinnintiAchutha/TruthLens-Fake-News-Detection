"""Tests for environment configuration loading."""

from __future__ import annotations

from truthlens.config.settings import DevelopmentConfig, ProductionConfig, TestingConfig, get_config


def test_get_config_returns_expected_classes() -> None:
    assert get_config("development") is DevelopmentConfig
    assert get_config("testing") is TestingConfig
    assert get_config("production") is ProductionConfig
    assert get_config("unknown-env") is DevelopmentConfig


def test_testing_config_uses_in_memory_sqlite_and_disables_csrf() -> None:
    assert TestingConfig.TESTING is True
    assert TestingConfig.WTF_CSRF_ENABLED is False
    assert TestingConfig.SQLALCHEMY_DATABASE_URI == "sqlite:///:memory:"
