# TruthLens – Enterprise Rule-Based Fake News Detection & Verification Platform

**TruthLens** is an enterprise-grade, deterministic, rule-based fake news analysis and source verification platform built with Python 3.12+, Flask, SQLAlchemy, Bootstrap 5, and Chart.js.

> **Zero AI / Zero ML Guarantee:** TruthLens uses **no** Artificial Intelligence, **no** Machine Learning, **no** Deep Learning, **no** LLM integrations, and **no** external paid API keys. Every verification signal is computed deterministically from configurable rules, keyword dictionaries, domain reputation registries, URL structural analysis, traditional set/n-gram similarity (Jaccard), and metadata checks.
>
> **Important Epistemic Disclaimer:** Rule-based verification scores measure structural, linguistic, and source-registry risk indicators. A score **never** proves an article is factually true or false; it surfaces transparent evidence to support human review (`Low suspicion`, `Medium suspicion`, `High suspicion`, or `Insufficient evidence`).

---

## Key Capabilities

- **30 Enterprise Modules:** Auth & RBAC, Admin Management, Article Submission, SSRF-Safe URL Extraction, Rule-Based Verification Engine, Keyword & Domain Registries, Duplicate & Jaccard Similarity Detection, Headline-Content Consistency, History, PDF (ReportLab) & CSV Exports, Categories, User Feedback, Moderation Queue, Audit Logging, Notifications, Analytics Dashboard, System Configuration, Database Backup/Restore, Security Controls, Internal REST API, Performance Monitoring, Error Tracking, Background Jobs, and Automated Pytest Suite.
- **18 Normalized Database Tables:** Full SQLAlchemy 2.0 ORM models with foreign keys, indexes, constraints, and Alembic migrations supporting SQLite (dev) and PostgreSQL (prod).
- **16 Enterprise UI Pages:** Responsive Bootstrap 5 + Chart.js dashboard with sidebar navigation, interactive charts, pagination, filtering, and role-aware controls.

---

## Architecture Overview

```text
truthlens/
├── config/          # Environment & runtime configuration
├── database/        # SQLAlchemy engine, session, base models, repositories, migrations
├── security/        # Password hashing, CSRF, XSS sanitization, SSRF URL guard, rate limiter, RBAC
├── auth/            # Flask-Login routes, forms, session management
├── users/           # User & role services, profile management
├── admin/           # Admin dashboard, settings, backup/restore, database health
├── sources/         # Trusted/blocked domain registry, source reliability, categories, keywords
├── news/            # Article submission, BeautifulSoup4 HTML extraction, duplicate tracking
├── verification/    # Deterministic rule engine, weighted scorer, Jaccard & consistency checks
├── reports/         # Verification reports, ReportLab PDF generator, CSV exporter
├── analytics/       # Pandas/NumPy aggregation & Chart.js JSON feeds
├── notifications/   # User & moderator alert center
├── monitoring/      # Structured logging, request timing, error tracking, audit trail
├── jobs/            # Local background job queue & scheduled maintenance tasks
├── api/             # Internal REST API endpoints (/api/v1/...)
└── web/             # Flask Blueprints, WTForms, Jinja2 templates, static CSS/JS
```

---

## Quick Start (Local Development)

1. **Create and activate a virtual environment (recommended):**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure environment:**
   ```bash
   cp .env.example .env
   ```

4. **Initialize database and seed default rules/roles:**
   ```bash
   python -m truthlens.cli init-db
   python -m truthlens.cli seed
   ```

5. **Run the application:**
   ```bash
   python run.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

6. **Run the automated test suite:**
   ```bash
   pytest --cov=truthlens
   ```

---

## Documentation Index

- [Architecture Guide](ARCHITECTURE.md)
- [Database Schema](DATABASE_SCHEMA.md)
- [API Documentation](API_DOCUMENTATION.md)
- [Security Architecture](SECURITY.md)
- [Development Guide](DEVELOPMENT_GUIDE.md)
- [Testing Guide](TESTING_GUIDE.md)
- [Deployment Guide](DEPLOYMENT_GUIDE.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
- [Development Progress](DEVELOPMENT_PROGRESS.md)
