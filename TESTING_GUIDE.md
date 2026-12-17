# TruthLens Testing Guide

TruthLens uses **Pytest** and **pytest-cov** for automated verification.

## Test Suites
- `tests/test_config.py` – Configuration selection & testing overrides
- `tests/test_security_url_guard.py` – URL validation, SSRF IP/DNS blocking, shorteners
- `tests/test_security_sanitizer_hashing.py` – XSS stripping, upload filename safety, PBKDF2 hashing
- `tests/test_rate_limiter.py` – Sliding-window rate limit enforcement and reset
- `tests/test_database_models.py` – 22 tables, check constraints, repository pagination, seeding
- `tests/test_auth_users_admin.py` – Auth lockout, user RBAC, settings, JSON backup/restore tampering
- `tests/test_news_sources.py` – Domain/keyword registries, BeautifulSoup4 extraction, SSRF redirect guard
- `tests/test_verification_engine.py` – Jaccard similarity, 11-rule engine, duplicates, notifications
- `tests/test_reports_analytics_api.py` – ReportLab PDF, Pandas CSV, analytics, jobs, REST API
- `tests/test_web_ui.py` – End-to-end integration tests across all 16 Bootstrap UI pages
- `tests/test_loc_report.py` – Accurate LOC counter tests

## Running Tests
```bash
pytest -v
pytest --cov=truthlens --cov-report=term-missing
```
