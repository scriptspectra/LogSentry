# Database and Docker Compose

The central service uses PostgreSQL, SQLAlchemy 2.x, and Alembic. Migrations,
not SQLAlchemy `create_all`, define deployment schema changes. The test suite
uses isolated SQLite databases and also verifies the initial migration against
an empty SQLite database.

## Tables

- `users`: unique email, password hash, and active state.
- `workspaces`: tenant identity.
- `workspace_memberships`: user-to-workspace membership and role.
- `collectors`: registered host, workspace ownership, hashed credential, and
  last heartbeat.
- `collector_heartbeats`: collector status history.
- `security_events`: normalized event fields and original JSON payload, with
  collector-scoped deduplication fingerprint.
- `security_alerts`: structured detection alert, collector-scoped external ID,
  workflow state, and original payload.
- `incidents` and `incident_alerts`: workspace investigation records and their
  alert associations.
- `audit_records`: administrative and alert workflow actions.

UUID primary keys, foreign keys, tenant-aware indexes, and uniqueness
constraints are used where appropriate. Event timestamps retain a flag for
whether the collector supplied timezone information. Aware times are stored as
UTC wall time; naive input stays naive and is never represented as UTC.

## PostgreSQL via Docker Compose

From the project root in Ubuntu/WSL:

```bash
cp .env.example .env
```

Edit `.env`: replace `POSTGRES_PASSWORD` with a URL-safe random password and
`LOGSENTRY_SECRET_KEY` with at least 32 random bytes. For example, generate
values locally with:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(36))'
python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Do not use the literal placeholders from `.env.example`. The `.env` file is
ignored by Git. Start and check the stack:

```bash
docker compose up --build -d
docker compose ps
curl --fail http://127.0.0.1:8000/health/ready
docker compose logs -f backend
```

Compose starts PostgreSQL with a persistent named volume, waits for its
healthcheck, and starts the backend. The backend container runs `alembic
upgrade head` before serving. Its API port is bound to localhost by default.
Set `LOGSENTRY_API_PORT` in `.env` to change the host port. Use a TLS-terminating
reverse proxy before exposing the service to other machines.

Stop the containers while retaining database data:

```bash
docker compose down
```

To delete the database volume, Docker Compose requires an explicit
`docker compose down --volumes`; this irreversibly removes persisted records.

## Manual migrations

With the project's virtual environment active and a configured
`LOGSENTRY_DATABASE_URL`:

```bash
alembic upgrade head
alembic current
```

For a local PostgreSQL URL, use the `postgresql+psycopg://` driver form. The
database role used by the migration process needs schema modification rights.
Production table creation is never implicit in API startup.

## Backup and retention

No automatic retention or backup job is included in this phase. Configure
PostgreSQL backups and retention according to the deployment's operational and
privacy requirements. Collector outboxes are independent local SQLite files;
protect and back up those files when queued delivery must survive host loss.
