# Changelog

## [0.5.0] - 2026-12-17
### Added (Phases 32–107)
- Deterministic verification analyzers: international/multilingual date parser, multi-language stopword & script analyzer, citation/DOI/hedging extractor, `FactCheckReference` cross-reference registry & Alembic migration, archive snapshot & URL provenance analyzer, clickbait/hoax lexicon, domain lexical & typosquatting analyzer, composable domain rule packs, claim consistency analyzer, readability & stylistic burst analyzer, URL forensics, author credibility, propaganda technique detector, satire/opinion classifier, headline hooks, evidence quality scorer, policy diff simulator, multi-audience explanation formatter, extensible rule pack registry, pipeline presets, and rule coverage auditor.
- News intelligence & registries: 64-bit SimHash/LSH deduplication index & DB-backed `ArticleDeduplicationService`, SSRF-safe RSS 2.0/Atom XML parser, wire syndication analyzer, claim provenance graph, topic beat classifier, domain lifecycle heuristics, media ownership registry, automated source watchlist, bulk CSV/JSON domain importer, and `SourceCredibilityMatrixService`.
- Analytics, reporting & operations: weekly cohort drift analytics, rule calibration dispute telemetry, Z-score/IQR burst anomaly detector, executive KPI digest, domain risk leaderboard, SARIF v2.1.0 & JSON-LD ClaimReview exporters, standalone XSS-safe HTML dossier & Markdown digest generators, SHA-256 ZIP compliance bundles, streaming formula-safe CSV, report retention sweeper, SLA latency monitor, tenant onboarding checklist, moderation triage prioritizer, notification digest compiler, HMAC-SHA256 webhooks, 5-field cron parser, dead-letter queue, query plan profiler, anonymized QA fixture exporter, Prometheus/OpenMetrics exporter, and SLO error-budget reporter.
- API, Web UI, CLI & CI: `/factchecks` & `/admin/triage` Web UI pages, `/api/v1/factchecks`, `/api/v1/verification/rule-packs`, `/api/v1/sources/credibility-matrix`, `/api/v1/monitoring/metrics`, `/api/v1/analytics/*`, `/api/v1/admin/diagnostics`, `/api/v1/articles/<id>/{sarif,jsonld,brief.md,dossier.html}`, extended `truthlens/cli.py` subcommands, and PostgreSQL 16 CI migration/test matrix.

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
