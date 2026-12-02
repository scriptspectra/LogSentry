# Frontend integration

The Lovable-generated UI is a separate TanStack Start/Vite application in the
`scriptspectra/next.js-frontend` repository. It is not a Next.js project. The
frontend keeps its existing dashboard styling and calls this LogSentry API;
there is no server-side frontend proxy.

## Integration map

| Frontend view | Backend contract |
|---|---|
| Sign in | `POST /api/v1/auth/token`; `GET /api/v1/workspaces/{id}/overview` verifies access to the supplied workspace |
| Dashboard totals | `GET /overview`; failure-event counts use the paginated event endpoint's `total` |
| Dashboard history | `GET /analytics` with supported daily buckets and aware date range |
| Event search/detail | `GET /events` with type, username, IP and pagination filters; `GET /events/{id}` |
| Alerts | `GET /alerts`; `POST /alerts/{id}/acknowledge` and `POST /alerts/{id}/resolve` |
| Incidents | `GET /incidents` and `GET /incidents/{id}` |
| Collector health/setup | `GET /collectors`, `POST /collectors` (credential shown once), and `POST /collectors/{id}/revoke` |
| Live refresh | Authenticated `/api/v1/ws/workspaces/{id}`; refresh REST queries after persisted update messages and reconnect |

Routes are workspace-scoped by the backend and require a user bearer token.
The frontend stores the short-lived token in browser `sessionStorage`, not in a
URL or persistent local storage. A failed/expired token clears the session.
The current backend does not expose a workspace membership/list endpoint or a
user profile endpoint; users must enter a workspace UUID supplied by their
administrator. The frontend verifies membership by requesting that workspace's
overview before saving the session.

## Browser origins / CORS

Set `LOGSENTRY_CORS_ORIGINS` on the API to a comma-separated list of exact
browser origins. In development the backend allows localhost ports 3000 and
5173 by default. For Docker Compose, set the value in the LogSentry `.env`,
for example:

```dotenv
LOGSENTRY_CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
```

In production, use the deployed frontend's HTTPS origin; wildcard origins are
rejected. The same allow-list is enforced for browser WebSocket connections.
Do not put passwords, API tokens, signing keys, or collector credentials in
`VITE_*` variables: Vite exposes those values to browsers.

## Local development

1. Start the API and apply migrations using the
   [backend setup guide](backend.md). For local Vite development, ensure
   `LOGSENTRY_CORS_ORIGINS` includes `http://localhost:5173`.
2. In development only, create a user/workspace via
   `POST /api/v1/auth/dev/register` as described in [api.md](api.md). Save the
   returned workspace UUID; the endpoint is disabled in production.
3. In the frontend repository, copy `.env.example` to `.env.local` and set
   `VITE_LOGSENTRY_API_URL`. `VITE_LOGSENTRY_WORKSPACE_ID` is optional; the
   login form accepts a workspace UUID when signing in.
4. Install and start the frontend:

   ```bash
   npm install --legacy-peer-deps
   npm run dev
   ```

5. Open the Vite URL (normally `http://localhost:5173`). Choose **Create
   account** to register a development user and workspace directly in the UI;
   the frontend signs in with the returned token. Existing users choose **Sign
   in** and provide their workspace UUID.
6. Open **Collectors** to register the Linux machine and copy its one-time
   collector credential. Configure the Bash monitor with that credential and
   the backend URL as described in [collector-integration.md](collector-integration.md).

Account creation calls the backend's existing development-only registration
route. It remains disabled unless the API runs in development with
`LOGSENTRY_DEV_REGISTRATION_ENABLED=true`; production user provisioning uses
`logsentry-api create-user` or an administrator-managed workflow.

The same procedure works in Ubuntu WSL2. Run the API and Vite server in Ubuntu;
open the printed localhost address from the Windows browser. For a containerized
API, configure its CORS list to include the Vite origin before starting Compose.

## Data limits and reconnect behavior

- The backend only provides daily event and alert series. The dashboard does
  not invent hourly failed-login charts, top-source-IP lists, collector event
  counts, or user/workspace profile information.
- Failed-authentication counts are calculated from the backend's
  `authentication_failure` and `pam_authentication_failure` event filters.
- Historical analytics includes only events whose source timestamp is
  timezone-aware. The events page displays naive timestamps with an explicit
  “TZ unspecified” label.
- Incident listing/detail and alert acknowledge/resolve are supported;
  incident status transitions are not exposed by the current API.
- Collector setup in the UI displays its credential only in the registration
  response. If it is lost, revoke that collector and register a replacement.
- The WebSocket service is process-local and has no replay. The frontend
  reconnects with bounded exponential delay and invalidates workspace REST
  queries after reconnect, so events during an outage are recovered from
  persisted API data. This integration does not make ingestion delivery itself
  more reliable; collector durability is handled by the existing local outbox.
- Browser use requires the API CORS allow-list and a live backend. The frontend
  has no production demo-data fallback.
