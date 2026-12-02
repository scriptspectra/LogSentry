# Live authentication log monitoring

## Architecture

Monitoring is implemented in Bash, not as a Python polling loop:

1. `scripts/monitor.sh` starts GNU `tail -n 0 -F` on the configured log.
   `-F` follows the file name across rename/create rotation and retries while
   the file is temporarily missing.
2. The appended byte stream is passed to the persistent
   `logsentry ingest --stdin` process.
3. Python's existing ingestion adapter calls the same OpenSSH/PAM parser used
   for file ingestion. Supported events are written as one JSON object per line;
   malformed lines and stream summaries go to the operational log.
4. `tee` appends normalized events to the event log while forwarding the same
   stream to `logsentry detect --stdin`. Structured alert JSON Lines are
   appended separately to the alert log, with thresholds loaded from
   `LOGSENTRY_CONFIG`.
5. Unsupported records are counted and summarized when monitoring stops. They
   are not mistaken for authentication events or individually logged, avoiding
   noise from unrelated syslog records.

The Bash scripts handle process lifecycle, signal cleanup, status checks, and
log rotation. No parsing rules are duplicated in Bash.

## Installation and configuration

Activate the project's Python environment and install LogSentry if it is not
already installed:

```bash
source .venv/bin/activate
python -m pip install --editable .
```

The scripts use environment variables for their configuration:

| Variable | Default | Purpose |
| --- | --- | --- |
| `LOGSENTRY_AUTH_LOG` | `/var/log/auth.log` | Authentication log to follow |
| `LOGSENTRY_BIN` | Project `.venv/bin/logsentry`, otherwise `logsentry` on `PATH` | Python CLI executable |
| `LOGSENTRY_STATE_DIR` | `$XDG_STATE_HOME/logsentry`, or `$HOME/.local/state/logsentry` | PID, lock, and default log directory |
| `LOGSENTRY_PID_FILE` | `$LOGSENTRY_STATE_DIR/monitor.pid` | Monitor PID |
| `LOGSENTRY_LOCK_FILE` | `$LOGSENTRY_STATE_DIR/monitor.lock` | Singleton monitor lock |
| `LOGSENTRY_MONITOR_LOG` | `$LOGSENTRY_STATE_DIR/monitor.log` | Operational and parse issue messages |
| `LOGSENTRY_EVENT_LOG` | `$LOGSENTRY_STATE_DIR/events.jsonl` | Normalized JSON Lines events |
| `LOGSENTRY_ALERT_LOG` | `$LOGSENTRY_STATE_DIR/alerts.jsonl` | Structured detection alerts |
| `LOGSENTRY_CONFIG` | Project `config/logsentry.example.toml` | Detection thresholds used by the live pipeline |
| `LOGSENTRY_SYNTHETIC_LOG` | `$HOME/logsentry-demo/auth.log` | Safe output file for the optional synthetic log generator |
| `LOGSENTRY_SYNTHETIC_INTERVAL_SECONDS` | `2` | Seconds between generated synthetic records |
| `LOGSENTRY_HEARTBEAT_INTERVAL_SECONDS` | `60` | Collector heartbeat frequency when backend delivery is enabled |

Export overrides in the shell so the same values are available to `start.sh`,
`healthcheck.sh`, and `stop.sh`. The state and event logs are created with
user-only permissions by default.

`scripts/install.sh` checks Bash, GNU `tail`, `flock`, and the `logsentry` CLI,
creates the state/log paths, and marks lifecycle scripts executable. It does not
install system packages, change system log permissions, or require root.

## Start, check, and stop

```bash
export LOGSENTRY_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/logsentry"
export LOGSENTRY_EVENT_LOG="$LOGSENTRY_STATE_DIR/events.jsonl"
export LOGSENTRY_ALERT_LOG="$LOGSENTRY_STATE_DIR/alerts.jsonl"
export LOGSENTRY_AUTH_LOG=/var/log/auth.log
scripts/install.sh
scripts/start.sh
scripts/healthcheck.sh
```

`start.sh` launches one detached monitor and reports startup errors in
`$LOGSENTRY_MONITOR_LOG`. Repeating it while the monitor is healthy is
idempotent. `stop.sh` sends `SIGTERM`; the monitor stops `tail` and the Python
reader, waits for stream processing to finish, and removes its PID file.
`healthcheck.sh` returns status 0 when the recorded monitor process is alive and
status 1 otherwise.

In another terminal, set the same state paths and follow events or alerts:

```bash
export LOGSENTRY_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/logsentry"
tail -f "$LOGSENTRY_STATE_DIR/alerts.jsonl"
```

Stop monitoring from the first terminal with `scripts/stop.sh`.

For a synthetic, non-privileged continuous demo, point the monitor at the
generator's home-directory log file and start monitoring:

```bash
export LOGSENTRY_AUTH_LOG="$HOME/logsentry-demo/auth.log"
export LOGSENTRY_SYNTHETIC_LOG="$LOGSENTRY_AUTH_LOG"
export LOGSENTRY_STATE_DIR="$HOME/logsentry-demo/state"
export LOGSENTRY_EVENT_LOG="$LOGSENTRY_STATE_DIR/events.jsonl"
export LOGSENTRY_ALERT_LOG="$LOGSENTRY_STATE_DIR/alerts.jsonl"
mkdir -p "$(dirname "$LOGSENTRY_AUTH_LOG")"
touch "$LOGSENTRY_AUTH_LOG"
scripts/start.sh
scripts/generate-synthetic-auth.sh
```

The generator continuously writes five failed attempts followed by a
successful public-key login, then repeats with another synthetic user and
documentation-only source IP. It writes only inside `$HOME`, never contacts
those IP addresses, and stops cleanly with `Ctrl+C`. In another terminal,
follow the normalized events and alerts:

```bash
tail -f "$HOME/logsentry-demo/state/events.jsonl" \
        "$HOME/logsentry-demo/state/alerts.jsonl"
```

Stop the monitor with the same state directory:

```bash
export LOGSENTRY_STATE_DIR="$HOME/logsentry-demo/state"
scripts/stop.sh
```

These records are synthetic. They appear in the local JSONL files; they reach
the web dashboard only when a collector is registered and backend delivery is
configured as described in [collector-integration.md](collector-integration.md).

## Ubuntu on WSL

Run the commands from the LogSentry project directory inside Ubuntu WSL, with
the project's virtual environment active. The monitor is a user process and
does not depend on systemd. WSL must remain running for monitoring to continue.
Ubuntu may use journald or may not have `rsyslog` enabled; if
`/var/log/auth.log` is absent, configure a readable authentication log source
and set `LOGSENTRY_AUTH_LOG` to that file. If permissions deny access, grant
read access using your system's normal log-reader policy rather than running
LogSentry as root.

## Troubleshooting and limitations

- **Monitor will not start:** run `scripts/install.sh`, check that the virtual
  environment is active, and read `$LOGSENTRY_MONITOR_LOG`.
- **Missing log file:** GNU `tail -F` retries; create/enable the configured log
  source and the running monitor will follow it.
- **Permission denied:** LogSentry must be able to read the selected log. The
  scripts do not change permissions or elevate privileges.
- **No events:** `tail -F` begins at the end of the file, so existing records
  are not replayed. Ensure the generator and monitor use the same
  `LOGSENTRY_AUTH_LOG`/`LOGSENTRY_SYNTHETIC_LOG` path and inspect the event and
  monitor logs.
- **Rotation:** rename/create rotation is covered by integration tests. There is
  no durable file-offset checkpoint; a rotation race or copy-truncate policy
  can lose or repeat records.
- **Restart behavior:** restarting intentionally starts at the current end of
  the file to avoid replaying old records. Exactly-once delivery is not
  guaranteed.
- Detection rules and their limits are described in [detection.md](detection.md).
  Journald ingestion and service-manager integration are not implemented.
