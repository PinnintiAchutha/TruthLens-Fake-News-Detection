# TruthLens Architecture

## 1. Architectural Principles

TruthLens follows a layered, modular enterprise Flask architecture:

1. **Presentation & API Layer (`truthlens/web`, `truthlens/api`):**
   - Flask Blueprints split by domain (`auth`, `dashboard`, `news`, `verification`, `sources`, `reports`, `analytics`, `admin`, `api`).
   - WTForms + Flask-WTF CSRF protection on all HTML form submissions.
   - Jinja2 server-rendered Bootstrap 5 templates with Chart.js visualizations.
2. **Service Layer (`*/services.py`):**
   - Encapsulates business rules, transaction boundaries, audit logging, and notification dispatch.
   - Uses Dependency Injection (services accept repository instances or SQLAlchemy `Session` for clean unit testing).
3. **Repository & Data Layer (`truthlens/database`):**
   - Generic `BaseRepository[T]` and domain-specific repositories abstracting SQLAlchemy 2.0 queries.
   - Supports SQLite (local development/testing) and PostgreSQL (production via `DATABASE_URL`).
   - Schema evolution managed with Alembic migrations.
4. **Deterministic Verification Engine (`truthlens/verification`):**
   - Pure Python rule-based pipeline implementing a Strategy / Rule Registry pattern.
   - Zero AI/ML/LLM usage. Every rule returns a structured `RuleEvaluation` containing weight, raw score, triggered indicators, and human-readable explanation.
5. **Cross-Cutting Concerns (`security`, `monitoring`, `config`, `jobs`):**
   - SSRF protection, XSS HTML escaping/sanitization, rate limiting, RBAC decorators.
   - Structured JSON/key-value logging, request latency tracking, error log persistence.
   - Local thread-safe background job runner for batch exports, backups, and duplicate scans.

## 2. Verification Pipeline Flow

```text
Submitted Article / URL
        │
        ▼
[URL Validator & SSRF Guard] ──(blocked/invalid)──► Reject & Audit Log
        │ (safe public URL or raw text)
        ▼
[BeautifulSoup4 Extractor] ──► Normalized Article (title, body, author, domain, date, meta)
        │
        ▼
[Duplicate & Jaccard Check] ──► Compare normalized shingles against stored articles
        │
        ▼
[Rule Engine Execution]
  ├── Domain Whitelist / Blacklist Rule
  ├── Suspicious Keyword Rule
  ├── URL Structure & Obfuscation Rule
  ├── Headline-Content Consistency Rule
  ├── Excessive Punctuation & Caps Rule
  ├── Repeated Phrase / Boilerplate Rule
  ├── Publication Date & Metadata Completeness Rule
  └── Source Reliability Registry Rule
        │
        ▼
[Weighted Aggregator] ──► Score (0–100) + Assessment (Low/Medium/High suspicion / Insufficient evidence)
        │
        ▼
[Persistence & Reporting] ──► VerificationResult + History + AuditLog + PDF/CSV Export
```
