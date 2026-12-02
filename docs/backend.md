# Backend

The backend is an optional central API for multiple LogSentry collectors. It
adds workspace-scoped storage, user authentication, collector credentials,
event/alert APIs, incidents, analytics, audit records, and WebSocket updates.
The existing parser, detection engine, and Bash monitor remain separate and
continue to operate locally when no backend URL is configured.

## Architecture

- FastAPI routes and Pydantic schemas live in `src/logsentry/backend/`.
- SQLAlchemy 2.x models use PostgreSQL in deployments and SQLite in isolated
  tests or local development.
- Alembic owns schema creation and upgrades. The API does not auto-create
  production tables.
- Collector credentials are random opaque bearer values. Only their SHA-256
  hashes are stored; the plaintext credential is returned once at collector
  registration.
- User passwords are stored as PBKDF2-HMAC-SHA256 hashes. User API tokens are
  short-lived HMAC-signed bearer tokens.
- API queries enforce user membership in the requested workspace. Collector
  ingestion derives workspace ownership from the authenticated collector rather
  than trusting a workspace ID supplied by the collector.
- WebSocket messages are sent to authenticated members of the matching
  workspace after database commits.
- The monitor preserves local JSONL logs and uses a SQLite durable outbox for
  optional HTTP delivery. Records remain queued until the backend returns a
  complete ingestion receipt.

## Run locally with SQLite

Install the project and development dependencies in the existing virtual
environment:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --editable '.[dev]'
export LOGSENTRY_ENVIRONMENT=development
export LOGSENTRY_DATABASE_URL=sqlite:///./logsentry-dev.db
export LOGSENTRY_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export LOGSENTRY_DEV_REGISTRATION_ENABLED=true
alembic upgrade head
logsentry-api serve --host 127.0.0.1 --port 8000
```

The API is available at `http://127.0.0.1:8000`; interactive OpenAPI
documentation is at `/docs`. SQLite is suitable for development, not as the
recommended central production database.

Development registration is intentionally gated by both
`LOGSENTRY_ENVIRONMENT=development` and
`LOGSENTRY_DEV_REGISTRATION_ENABLED=true`. It creates a user and workspace.
Production configuration rejects development registration and requires a
PostgreSQL URL and at least 32 bytes of signing secret.

Browser clients are restricted by `LOGSENTRY_CORS_ORIGINS`, a comma-separated
list of exact origins such as `http://localhost:5173`. Development defaults
allow localhost ports 3000 and 5173. Production Compose deployments must set
the frontend's exact origin in `.env`; wildcard origins are rejected in
production. WebSocket connections with an `Origin` header are checked against
the same allow-list.

For PostgreSQL and Docker Compose startup, see [database.md](database.md).

## Production user provisioning

After migrations, create an initial user without putting a password in shell
history or process arguments:

```bash
logsentry-api create-user \
  --email admin@example.org \
  --workspace-name "Operations"
```

The command prompts for and confirms the password. It can also add a user to an
existing workspace with `--workspace-id UUID`.

## Health and operations

- `GET /health/live` checks that the API process responds.
- `GET /health/ready` checks connectivity to the configured database.
- The API does not expose a production unauthenticated registration or
  ingestion route.
- Secrets are read from environment variables and are not written to API
  responses. Use HTTPS/TLS between remote collectors and the backend.
- Back up the PostgreSQL database and the collector-side outbox files. The
  outbox protects pending collector batches across process restarts, but local
  disk loss before server confirmation can still lose those queued copies.

Exact endpoint examples and payloads are in [api.md](api.md). Monitor-side
configuration is described in [collector-integration.md](collector-integration.md).
