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
