# HTTP and WebSocket API

The FastAPI application serves OpenAPI at `/openapi.json` and Swagger UI at
`/docs`. Production deployments require authenticated access to all
workspace-scoped data and collector ingestion. Use HTTPS for remote traffic.

Browser access is controlled by the exact-origin
`LOGSENTRY_CORS_ORIGINS` environment setting (comma-separated). Development
defaults allow localhost ports 3000 and 5173. Configure the deployed frontend
origin explicitly in production; wildcard origins are not allowed there.
WebSocket requests with an `Origin` header use this same allow-list.

## Authentication

In a development environment only, create the initial user and workspace:

```bash
curl -sS http://127.0.0.1:8000/api/v1/auth/dev/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"analyst@example.test","password":"a-long-development-password","workspace_name":"Lab"}'
```

The response includes an access token, its expiry in seconds, and workspace
UUID. This endpoint returns 404 unless development registration is explicitly
enabled in development settings. The frontend's **Create account** action uses
this same development-only route. For production, provision users with
`logsentry-api create-user`.

Exchange credentials for a new short-lived token:

```bash
curl -sS http://127.0.0.1:8000/api/v1/auth/token \
  -H 'Content-Type: application/json' \
  -d '{"email":"analyst@example.org","password":"your-password"}'
```

Pass user tokens as `Authorization: Bearer <token>` for workspace API calls.
Collector credentials use the same header on collector-only endpoints.

## Main endpoints

| Method | Path | Authorization | Purpose |
|---|---|---|---|
| `GET` | `/health/live` | None | Process liveness |
| `GET` | `/health/ready` | None | Database readiness |
| `POST` | `/api/v1/auth/dev/register` | Development only | Create a first user/workspace |
| `POST` | `/api/v1/auth/token` | Credentials in body | Issue user token |
| `POST` | `/api/v1/workspaces/{workspace_id}/collectors` | Workspace user | Register collector; returns its credential once |
| `GET` | `/api/v1/workspaces/{workspace_id}/collectors` | Workspace user | List collectors |
| `GET` | `/api/v1/workspaces/{workspace_id}/collectors/{collector_id}` | Workspace user | Collector details |
| `POST` | `/api/v1/workspaces/{workspace_id}/collectors/{collector_id}/revoke` | Workspace user | Revoke collector credential |
| `POST` | `/api/v1/collectors/heartbeat` | Collector | Persist heartbeat |
| `POST` | `/api/v1/collectors/events/batch` | Collector | Idempotently ingest normalized events |
| `POST` | `/api/v1/collectors/alerts/batch` | Collector | Idempotently ingest alerts |
| `GET` | `/api/v1/workspaces/{workspace_id}/events` | Workspace user | Paginated event search |
| `GET` | `/api/v1/workspaces/{workspace_id}/events/{event_id}` | Workspace user | Event detail |
| `GET` | `/api/v1/workspaces/{workspace_id}/alerts` | Workspace user | Paginated alert search |
| `GET` | `/api/v1/workspaces/{workspace_id}/alerts/{alert_id}` | Workspace user | Alert detail |
| `POST` | `/api/v1/workspaces/{workspace_id}/alerts/{alert_id}/acknowledge` | Workspace user | Acknowledge alert |
| `POST` | `/api/v1/workspaces/{workspace_id}/alerts/{alert_id}/resolve` | Workspace user | Resolve alert |
| `GET` | `/api/v1/workspaces/{workspace_id}/incidents` | Workspace user | List incidents |
| `POST` | `/api/v1/workspaces/{workspace_id}/incidents` | Workspace user | Create incident and link alerts |
| `GET` | `/api/v1/workspaces/{workspace_id}/incidents/{incident_id}` | Workspace user | Incident detail |
| `GET` | `/api/v1/workspaces/{workspace_id}/overview` | Workspace user | Computed totals |
| `GET` | `/api/v1/workspaces/{workspace_id}/analytics` | Workspace user | Daily historical counts |
| WebSocket | `/api/v1/ws/workspaces/{workspace_id}` | Workspace user | Workspace-scoped updates |

Event listing supports `limit` (1–200), `offset`, `event_type`, `source_ip`,
`username`, `collector_id`, `occurred_after`, and `occurred_before`. Alert
listing supports `limit`, `offset`, `severity`, `status`, `source_ip`, and
`collector_id`. Time filters must not mix aware and naive timestamps; each
filter is applied only to records from the same timestamp-awareness domain.
Analytics requires timezone-aware date ranges and includes only events whose
source timestamp is timezone-aware. Naive source dates remain available in
event search, but cannot be placed reliably on a UTC time series.

## Collector payloads

The event body mirrors the existing normalized event model:

```json
{
  "events": [{
    "timestamp": "2026-11-29T10:00:00",
    "timestamp_timezone": null,
    "hostname": "linux-node",
    "service": "sshd",
    "process_id": 321,
    "event_type": "authentication_failure",
    "username": "alice",
    "source_ip": "203.0.113.8",
    "source_port": 51000,
    "authentication_method": "password",
    "invalid_user": false,
    "raw_line": "synthetic example only",
    "source_file": "/var/log/auth.log"
  }]
}
```

`source_ip`, `username`, process ID, and other optional values may be `null`
when unknown. `source_file` identifies the collector's input source; it is not
used to select the workspace. Batches must contain 1–500 records, subject to
the configured `LOGSENTRY_MAX_BATCH_SIZE`. A `202` receipt contains `received`,
`inserted`, and `duplicates`. Retries are deduplicated by collector and payload
fingerprint for events, or by collector and alert ID for alerts.

Alert payloads use the Phase 4 fields: `alert_id`, `rule_id`, `title`,
`description`, `severity`, `source_ip`, optional `username`, `first_seen`,
`last_seen`, `event_count`, and `supporting_event_refs`.

## Pagination, validation, and status

Paginated list responses have `items`, `total`, `limit`, and `offset`. Invalid
payloads/filters return `422`, missing or invalid credentials return `401`,
workspace access failures return `404`, conflicting workflow operations return
`409`, and oversized batches return `413`. The API returns no collector secret
from listing or detail endpoints.

## WebSockets

Connect to `ws://host/api/v1/ws/workspaces/{workspace_id}` (or `wss://` behind
TLS). The server accepts bearer authentication in an Authorization header or
the `logsentry.bearer.<token>` WebSocket subprotocol. Browser clients, which
cannot set an Authorization header, should offer both
`logsentry.bearer.<token>` and `logsentry` protocols. The server selects the
non-secret `logsentry` protocol so it does not echo the bearer token in the
handshake response. On connect, clients receive `connection.ready`; clients
can send `ping` and receive `pong`.
Persisted updates use `event.created`, `alert.created`, `alert.updated`, and
`collector.status` types. Connections are process-local; there is no
cross-worker message broker or guaranteed replay after disconnect in this
phase. Clients should reconnect and reload data using the REST APIs.
