# TruthLens Development Guide

## Prerequisites
- Python 3.12+
- Git

## Setup
```bash
python -m venv .venv
.venv\Scripts\Activate.ps1   # Windows PowerShell
pip install -r requirements.txt
cp .env.example .env
```

## Database Migrations & Seeding
```bash
alembic upgrade head
python -m truthlens.cli seed --demo-users
```

Demo accounts created with `--demo-users` (local dev only):
- `admin` / `AdminPass!2026`
- `moderator` / `ModPass!2026`
- `analyst` / `AnalystPass!2026`

## Running Locally
```bash
python run.py
```

## Linting & LOC Report
```bash
ruff check .
python scripts/loc_report.py
```
