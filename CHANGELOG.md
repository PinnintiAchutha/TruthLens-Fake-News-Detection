# Changelog

## [0.1.0] - 2026-12-17
### Added
- Modular enterprise Flask architecture across 16 packages.
- 22 normalized SQLAlchemy 2.0 tables with Alembic initial migration.
- Security layer: PBKDF2-SHA256 hashing, CSRF, XSS sanitization, SSRF-guarded URL extractor, rate limiter, RBAC.
- Deterministic 11-rule verification engine with 3-gram Jaccard similarity, duplicate tracking, and epistemic disclaimer.
- ReportLab PDF and Pandas CSV export services, plus Pandas/NumPy analytics and Chart.js dashboard.
- All 16 responsive Bootstrap 5 UI pages and `/api/v1` REST API endpoints.
- Dockerfile, docker-compose.yml (PostgreSQL 16), and GitHub Actions CI workflow.
