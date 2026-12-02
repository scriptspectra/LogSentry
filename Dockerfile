FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LOGSENTRY_ENVIRONMENT=production \
    LOGSENTRY_DEV_REGISTRATION_ENABLED=false

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY alembic.ini ./alembic.ini
COPY alembic ./alembic

RUN python -m pip install --no-cache-dir .

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && exec uvicorn logsentry.backend.app:app --host 0.0.0.0 --port \"${PORT:-8000}\" --workers 1 --proxy-headers"]
