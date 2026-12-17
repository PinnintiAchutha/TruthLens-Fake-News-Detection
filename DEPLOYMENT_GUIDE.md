# TruthLens Deployment Guide

## Docker Compose (Recommended Production-Style Stack)
1. Copy `.env.example` to `.env` and set a strong `SECRET_KEY`.
2. Update `docker-compose.yml` database credentials and `SESSION_COOKIE_SECURE=true` behind TLS.
3. Launch PostgreSQL + TruthLens:
   ```bash
   docker compose up -d --build
   ```
4. Seed baseline rules, roles, and registries inside the web container:
   ```bash
   docker compose exec web python -m truthlens.cli seed
   ```
5. Verify service health at `http://localhost:5000/api/v1/health`.

## PostgreSQL Connection String
Set `DATABASE_URL` in production:
```text
postgresql+psycopg2://<user>:<password>@<host>:5432/<dbname>
```
Run `alembic upgrade head` before starting workers.
