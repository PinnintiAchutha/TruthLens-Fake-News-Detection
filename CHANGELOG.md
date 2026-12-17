# Changelog

## [0.4.0] - 2026-12-17
### Added (Phases 26–31)
- Configurable `VerificationPolicy` profiles and `VerificationAnalyticsService` (rule trigger telemetry, latency percentiles, run comparisons, co-occurrence reports).
- News research dossiers (`NewsEvent`, `NewsEventArticle`, `ArticleEvidence`), citation tracking, and source lineage verification (`NewsResearchService`).
- Enterprise organization governance policies (`OrganizationPolicy`), team access enforcement (`OrganizationGovernanceService`), and exportable `AdminAuditReportService` (CSV/PDF/JSON).
- Custom `ReportTemplate` builder, `HistoricalComparisonReportService` (CSV/PDF), and per-user `DashboardPreference` customization.
- Composite database indexes, SQLite runtime pragma tuning, blocked-domain TTL cache lookups, registry cache warming, and `LocalTaskScheduler` maintenance tick coordinator.
- Phase 31 SSRF evidence validation, cross-tenant team access isolation, non-admin RBAC boundary tests, and 30-article deterministic load benchmarks.

## [0.3.0] - 2026-12-17
### Added (Phases 20–25)
- Rule versioning & rollback (`RuleVersion`), cycle-safe `RuleDependency`, `RuleExecutionLog`, deterministic sandbox self-testing, and `/admin/rules` Web UI.
- `ArticleVersion` tracking & diffing, BFS `DuplicateCluster` grouping, deep number/negation headline consistency analysis, and chronological publication timeline analysis.
- `Team` & `TeamMember` management, `UserAnalyticsService`, admin activity monitoring, and `/admin/organizations` Web UI.
- `CustomReportBuilder` (CSV/PDF/JSON + Trend & Source Reliability PDFs) and `ScheduledReportService`.
- `DatabaseOptimizerService`, `BackupAutomationService` isolated recovery drills, `PlatformMonitorService`, bind-scoped `registry_cache`, and Phase 25 regression/security/performance tests.

## [0.2.0] - 2026-12-17
### Added (Phases 14–19)
- Language-independent Unicode normalizer (`truthlens/verification/normalizer.py`) and dependency-aware `VerificationPipeline` (`truthlens/verification/pipeline.py`).
- Multi-shingle historical corpus comparator, syndication cluster detector, and `ExplanationBuilder` (`truthlens/verification/historical.py`).
- Source intelligence service with `SourceChangeHistory` & `DomainReputationEvent` models and Alembic migration (`truthlens/sources/intelligence.py`).
- Enterprise `Organization`, `OrganizationMember`, `SystemPolicy` models, `PermissionMatrixService`, `PolicyService`, and `UserActivityReportService`.
- `AdvancedAnalyticsService` with rolling trends, keyword telemetry, source tier reliability, and exportable JSON/CSV dashboards.
- Security hardening (`HTTPException` status preservation for `CSRFError`, CSV formula injection escaping) and `TTLCache`, eager query loading, job retry/cancel/pruning, and backup integrity verification.

## [0.1.0] - 2026-12-17
### Added
- Modular enterprise Flask architecture across 16 packages.
- 22 normalized SQLAlchemy 2.0 tables with Alembic initial migration.
- Security layer: PBKDF2-SHA256 hashing, CSRF, XSS sanitization, SSRF-guarded URL extractor, rate limiter, RBAC.
- Deterministic 11-rule verification engine with 3-gram Jaccard similarity, duplicate tracking, and epistemic disclaimer.
- ReportLab PDF and Pandas CSV export services, plus Pandas/NumPy analytics and Chart.js dashboard.
- All 16 responsive Bootstrap 5 UI pages and `/api/v1` REST API endpoints.
- Dockerfile, docker-compose.yml (PostgreSQL 16), and GitHub Actions CI workflow.
