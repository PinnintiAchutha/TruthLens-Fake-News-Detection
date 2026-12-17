FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONOPTIMIZE=1 \
    TRUTHLENS_HOST=0.0.0.0 \
    TRUTHLENS_PORT=5000

WORKDIR /app

RUN useradd --create-home --shell /bin/bash truthlens

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p backups reports_output logs && chown -R truthlens:truthlens /app

USER truthlens
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/v1/health')" || exit 1

CMD ["sh", "-c", "alembic upgrade head && python -m truthlens.cli seed && python run.py"]
