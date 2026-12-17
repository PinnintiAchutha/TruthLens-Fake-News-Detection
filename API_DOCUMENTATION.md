# TruthLens Internal REST API Documentation

Base prefix: `/api/v1`

Authentication uses Flask-Login session cookies (`POST /api/v1/auth/login`). All endpoints enforce role-based permissions and sliding-window rate limiting.

## Endpoints

### `GET /api/v1/health`
Public health check returning service status and verification mode (`rule-based-zero-ai`).

### `POST /api/v1/auth/login`
Body: `{"identifier": "analyst", "password": "..."}`
Sets session cookie and returns `id`, `username`, and `role`.

### `POST /api/v1/auth/logout`
Terminates the current session.

### `POST /api/v1/verify/text`
Permission: `verify:news`
Body: `{"title": "...", "content": "...", "source_url": "...", "author": "...", "category_id": null}`
Returns `201 Created` with `suspicion_score`, `assessment`, `disclaimer`, `explanation`, `indicators`, `rule_details`, and `source_reliability`.

### `POST /api/v1/verify/url`
Permission: `verify:news`
Body: `{"url": "https://...", "category_id": null}`
Validates URL against SSRF rules, extracts metadata via BeautifulSoup4, runs verification engine, and returns `201 Created`.

### `GET /api/v1/articles` & `GET /api/v1/articles/<id>`
Permission: `view:history`
Supports `?q=`, `?status=`, `?page=`, `?per_page=`.

### `GET /api/v1/analytics/summary`
Permission: `view:analytics`
Returns KPIs, `assessment_distribution`, `daily_trend`, `top_domains`, `top_triggered_rules`, and `category_breakdown`.

### `GET /api/v1/sources/trusted` & `GET /api/v1/sources/blocked`
Permission: `view:history`
Returns paginated domain registries.

### `GET /api/v1/notifications` & `POST /api/v1/notifications/read-all`
Permission: `view:history`
Lists current user notifications and marks all read.

### `GET /api/v1/monitoring/performance` & `GET /api/v1/monitoring/system`
Permission: `view:audit`
Returns latency statistics (`sample_count`, `avg_ms`, `p50_ms`, `p95_ms`, `max_ms`, `error_rate_pct`), error summary, TTL cache stats, and background job metrics.

### `GET /api/v1/analytics/advanced`
Permission: `view:analytics`
Returns windowed rolling trends (`?days=30`), suspicious keyword telemetry, source reliability tiers, and historical reverification stats.

### `GET /api/v1/sources/intelligence/<domain>` & `GET /api/v1/sources/history`
Permission: `view:history`
Returns consolidated domain reputation profile, event timeline, and source change history.

### `GET/POST /api/v1/admin/organizations`, `GET /api/v1/admin/policies`, `GET /api/v1/admin/rbac/matrix`, `GET /api/v1/admin/activity-report`
Permissions: `manage:users`, `manage:system`, `view:audit`
Enterprise administration endpoints for organizations, governance policies, dynamic RBAC matrix, and user activity/audit summaries.

### `GET /api/v1/jobs`
Permission: `manage:system`
Lists local background jobs and execution counts.

### `GET/POST /api/v1/verification/policies` & `GET /api/v1/verification/analytics`
Permissions: `manage:system`, `view:analytics`
Manages configurable rule weight/threshold profiles and exposes rule execution telemetry, latency percentiles, and co-occurrence reports.

### `GET/POST /api/v1/research/events`, `GET/POST /api/v1/research/articles/<id>/evidence`, `GET /api/v1/research/articles/<id>/lineage`
Permissions: `verify:news`, `view:history`
Manages news event dossiers, primary-source citations (SSRF-validated), and article revision/source lineage.

### `GET/PUT /api/v1/admin/organizations/<id>/policy` & `POST /api/v1/admin/audit-report`
Permissions: `manage:users`, `view:audit`
Configures per-organization governance policies and generates CSV/PDF/JSON compliance audit reports.

### `GET/POST /api/v1/reports/templates`, `POST /api/v1/reports/templates/<id>/run`, `POST /api/v1/reports/historical-comparison`, `GET/PUT /api/v1/dashboard/preferences`
Permissions: `verify:news`, `view:history`, `export:reports`
Saves and executes custom report templates, builds historical period-over-period comparisons, and persists user dashboard preferences.

### `POST /api/v1/jobs/run-maintenance` & `POST /api/v1/monitoring/cache-warm`
Permission: `manage:system`
Triggers deterministic scheduled report ticks, backup retention, request-metric pruning, SQLite pragma tuning/`ANALYZE`, and registry cache warming.

### `GET / POST /api/v1/factchecks` & `POST /api/v1/factchecks/match`
Permission: `view:history` (GET), `manage:sources` (POST register), `verify:news` (POST match)
Registers external fact-check citations with SSRF-safe URLs and deterministically matches incoming article claims.

### `GET /api/v1/verification/rule-packs` & `POST /api/v1/verification/rule-packs/evaluate`
Permission: `view:history` / `verify:news`
Lists domain-specific deterministic rule packs (`general_editorial`, `health_medical`, `finance_crypto`, `politics`, `breaking_disaster`) and evaluates articles against a selected pack.

### `GET /api/v1/sources/credibility-matrix`, `GET /api/v1/analytics/leaderboard`, `GET /api/v1/analytics/executive-digest`, `GET /api/v1/analytics/cohorts`
Permission: `view:analytics`
Returns composite publisher credibility & drift matrices, domain risk leaderboards, period-over-period executive KPI digests, and weekly cohort drift telemetry.

### `GET /api/v1/monitoring/metrics`, `GET /api/v1/admin/diagnostics`, `GET /api/v1/verification/rule-coverage`
Permission: `manage:system`
Exports OpenMetrics/Prometheus text metrics, runtime DB/schema/config readiness diagnostics, and rule trigger coverage audits.

### `GET /api/v1/articles/<id>/sarif`, `/jsonld`, `/brief.md`, `/dossier.html`
Permission: `export:reports`
Exports article verification results as SARIF v2.1.0, Schema.org `ClaimReview` JSON-LD, Markdown briefing, or standalone XSS-escaped HTML dossier.
