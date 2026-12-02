# Deployment Guide

LogSentry is designed to be hosted publicly so anyone can create an isolated
workspace, approve their own Linux machines with explicit permission, and view
live authentication events, alerts, and incidents.

## Architecture

1. **Backend API + PostgreSQL (`logsentry` repo)** — FastAPI service with
   Alembic migrations, per-workspace isolation, WebSocket live updates, and
   two-way Linux collector pairing.
2. **Web Dashboard (`next.js-frontend` repo)** — TanStack Start / Vite UI
   deployed separately (Cloudflare Workers, Vercel, or Netlify).
3. **Linux Collector Agent (`logsentry connect`)** — Runs on each user's Linux
   machine, prompts for explicit local consent, pairs via short browser
   approval code, and pushes outbound HTTPS batches + heartbeats.

---

## Option A: Managed Cloud Hosting (Render + Cloudflare / Vercel)

### 1. Deploy the Backend on Render (1-Click Blueprint)

1. Push this repository (`logsentry`) to GitHub.
2. In Render, choose **New → Blueprint** and select this repository. Render
   reads [`render.yaml`](../render.yaml) to provision:
   - Managed PostgreSQL (`logsentry-db`)
   - Docker Web Service (`logsentry-api`) with automatic `alembic upgrade head`
     and `/health/ready` health checks
3. When prompted during Blueprint setup (or after deploying the frontend), set:
   - `LOGSENTRY_CORS_ORIGINS=https://your-frontend-domain.com` (exact origin, no trailing `/`)
   - `LOGSENTRY_FRONTEND_URL=https://your-frontend-domain.com`
4. Verify readiness:
   ```bash
   curl https://your-api-domain.onrender.com/health/ready
   ```

> **Note:** `LOGSENTRY_DATABASE_URL` accepts standard `postgres://` and
> `postgresql://` strings from Render/Railway/Neon/Supabase and automatically
> normalizes them to `postgresql+psycopg://`.

### 2. Deploy the Frontend (`next.js-frontend`)

Set the backend URL in your hosting provider's build environment:

```dotenv
VITE_LOGSENTRY_API_URL=https://your-api-domain.onrender.com
```

- **Cloudflare Workers (default Nitro target):**
  ```bash
  npm ci
  npm run build
  npx wrangler deploy
  ```
- **Vercel / Netlify:** Connect the `next.js-frontend` repo, set
  `VITE_LOGSENTRY_API_URL`, build command `npm run build`.

Then copy your live frontend URL into `LOGSENTRY_CORS_ORIGINS` and
`LOGSENTRY_FRONTEND_URL` on the backend service and redeploy.

---

## Option B: Single Linux VPS (Docker Compose + Automatic HTTPS)

1. Point DNS `A` record `api.yourdomain.com` to your VPS IP.
2. Clone `logsentry` on the VPS and configure `.env` from `.env.example`:
   ```bash
   cp .env.example .env
   ```
   Fill in strong random values for `POSTGRES_PASSWORD` and
   `LOGSENTRY_SECRET_KEY` (at least 32 bytes), and set:
   ```dotenv
   LOGSENTRY_PUBLIC_REGISTRATION_ENABLED=true
   LOGSENTRY_CORS_ORIGINS=https://app.yourdomain.com
   LOGSENTRY_FRONTEND_URL=https://app.yourdomain.com
   LOGSENTRY_API_DOMAIN=api.yourdomain.com
   ```
3. Launch PostgreSQL, the API, and Caddy (automatic Let's Encrypt TLS + `wss://`):
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml up --build -d
   ```
4. Verify HTTPS readiness:
   ```bash
   curl https://api.yourdomain.com/health/ready
   ```

---

## Connecting a User's Linux OS (Two-Way Permission Flow)

Once hosted, any user can connect their Linux machine safely without opening
inbound firewall ports:

1. **Create an account** in the web dashboard (`https://app.yourdomain.com/login`
   → **Create account**). Each user gets their own isolated workspace.
2. **On the Linux machine**, install LogSentry and run the permission-gated
   connector:
   ```bash
   python3.12 -m venv .venv && source .venv/bin/activate
   pip install .
   logsentry connect --server https://api.yourdomain.com
   ```
3. **Grant local OS permission:** The CLI discloses which log file will be read
   (`/var/log/auth.log`), what data leaves the machine, and how to stop/revoke.
   The user must explicitly type `YES`.
4. **Approve in the browser:** The CLI prints a pairing code (e.g. `ABCD-2345`)
   and a direct approval link (`https://app.yourdomain.com/collectors?pair=ABCD-2345`).
   Opening that link displays the machine hostname, monitored log file,
   requested scopes, and local consent timestamp with **Approve & Grant
   Permission** / **Deny** controls.
5. **Start monitoring:** After approval, the CLI saves the one-time collector
   token to `~/.local/state/logsentry/collector.env` (`chmod 600`) and records
   `consent.json`. Start monitoring with:
   ```bash
   scripts/start.sh
   ```
   Or install it as a hardened, least-privilege background `systemd` service
   (`SupplementaryGroups=adm`, non-root):
   ```bash
   sudo scripts/install-systemd.sh
   ```
6. **Revoke anytime:** Stopping locally (`scripts/stop.sh` or
   `sudo systemctl disable --now logsentry-collector`) or clicking **Revoke**
   in the dashboard immediately cuts off the machine and writes an audit record.

---

## Operational Notes

- **Single worker for WebSockets:** Keep `--workers 1` in `Dockerfile` unless
  you replace the process-local WebSocket hub with a shared pub/sub broker.
- **Disabling public signups:** To switch back to invite-only / admin-managed
  accounts, set `LOGSENTRY_PUBLIC_REGISTRATION_ENABLED=false` and create users
  with `logsentry-api create-user --email ... --workspace-name ...`.
