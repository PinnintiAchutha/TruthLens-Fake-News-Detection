# TruthLens Database Schema

TruthLens uses SQLAlchemy 2.0 ORM with Alembic migrations supporting SQLite (development) and PostgreSQL (production).

## Entity Relationship Diagram

```mermaid
erDiagram
    roles ||--o{ users : "assigned"
    roles }o--o{ permissions : "role_permissions"
    users ||--o{ news_articles : "submits"
    users ||--o{ notifications : "receives"
    news_categories ||--o{ news_articles : "categorizes"
    news_articles ||--o{ verification_results : "evaluated_by"
    news_articles ||--o{ user_feedback : "receives"
    news_articles ||--o{ duplicate_records : "matches"
    verification_results ||--o{ verification_history : "logged_in"
    verification_results ||--o{ reports : "exported_as"
```

## Normalized Tables (22 Total)

1. `roles` – RBAC role definitions (`admin`, `moderator`, `analyst`, `viewer`)
2. `permissions` – Granular capability codes (`verify:news`, `manage:sources`, etc.)
3. `role_permissions` – Many-to-many join between roles and permissions
4. `users` – Authenticated accounts, PBKDF2-SHA256 hashes, lockout counters
5. `news_categories` – Topic taxonomy (`Politics`, `Health & Science`, etc.)
6. `news_sources` – Publisher reliability baseline (`reliability_score` constrained 0–100)
7. `trusted_domains` – Whitelisted domains and trust weights
8. `blocked_domains` – Blacklisted domains, severity, and penalty weights
9. `suspicious_keywords` – Plain-text and regex phrase dictionary with weights
10. `news_articles` – Submitted text/URL articles, SHA-256 hashes, moderation state
11. `verification_rules` – Configurable rule weights, max impacts, thresholds, toggles
12. `verification_results` – Deterministic score (constrained 0–100), assessment, JSON breakdown
13. `verification_history` – Immutable audit history of rule evaluations per article
14. `duplicate_records` – Unique article pairs with exact hash or 3-gram Jaccard similarity
15. `user_feedback` – Analyst/user feedback (rating constrained 1–5) and review state
16. `notifications` – In-app user/moderator alerts with read status
17. `audit_logs` – Security and administrative action trail
18. `reports` – Generated PDF (ReportLab) and CSV report metadata
19. `system_settings` – Typed runtime configuration values
20. `backups` – SHA-256 checksummed JSON snapshot backup registry
21. `error_logs` – Captured exceptions with resolution status
22. `request_metrics` – HTTP endpoint latency samples for performance monitoring
