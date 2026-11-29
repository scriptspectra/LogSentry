# Authentication detection

LogSentry's detection engine consumes normalized `NormalizedEvent` records. It
is separate from parsing and can be reused with events read from a file, JSON
Lines stream, or the Bash live-monitor pipeline. Detection does not inspect raw
log text or treat every `sshd` message as an authentication attempt.

## Rules

All rules require a parsed source IP. Windows are trailing windows and include
events exactly on the lower boundary. A threshold is reached when the count is
equal to or greater than its configured value.

| Rule ID | Behavior | Default | Severity |
| --- | --- | --- | --- |
| `auth.brute_force` | Counts parsed authentication and PAM failures from one IP, regardless of username. | 5 failures in 300 seconds | high |
| `auth.password_spray` | Counts those failures when at least the configured number of distinct, known usernames is present. | 10 failures across 5 usernames in 600 seconds | critical |
| `auth.repeated_failures` | Counts failures for one known username from one IP. | 3 failures in 600 seconds | medium |
| `auth.success_after_failures` | Correlates a successful login with enough preceding failures from the same IP. If both events have usernames, they must match; if either username is missing, correlation falls back to IP only. | 5 failures in the preceding 900 seconds | critical |
| `auth.invalid_user_enumeration` | Counts distinct usernames from parsed `INVALID_USER` events from one IP. | 5 usernames in 600 seconds | medium |

Rules only use fields represented by the parser. In particular, LogSentry does
not infer usernames or addresses. Missing usernames exclude events from
username-specific counting, but IP-only brute-force detection remains
available. Connection-close and disconnect events are not authentication
failures.

## Alert output and suppression

Each alert is a JSON object with a generated `alert_id`, stable `rule_id`, title,
description, severity, source IP, optional username, first/last-seen timestamps,
event count, and bounded supporting event references. JSON Lines output is
written to standard output by `logsentry detect --stdin`; the Bash monitor
appends it to `$LOGSENTRY_ALERT_LOG`, separately from normalized events.

An ongoing rule/source/username finding is suppressed for
`alert_cooldown_seconds` (900 seconds by default). At cooldown expiry, a later
event may produce an updated alert. Set the cooldown to `0` to disable alert
suppression. Repeated identical normalized records are ignored while their
state is retained.

Alert state is in memory and scoped to one detection process. Restarting the
monitor resets rolling windows and cooldowns, but the event and alert log files
remain appended. Alerts are not persisted for later correlation across
restarts.

## Timestamp handling

Timezone-aware event timestamps are converted to UTC before comparison and
serialization. Traditional syslog timestamps parsed from authentication logs
are naive local wall-clock values; LogSentry keeps them naive and never labels
them UTC. Naive and aware event streams are kept in separate comparison
domains. To use UTC correlation across sources, provide events with reliable,
timezone-aware timestamps. See [ingestion.md](ingestion.md) for the parser's
year inference behavior for traditional syslog records.

Out-of-order events are inserted by timestamp into the retained per-source
history. Rules are evaluated at the event time, and late failures are also
checked against the current stream watermark and already-seen later successes.
Very old events outside retained state are ignored rather than inserted into a
window that has already expired.

## Configuration

Detection options go in `[detection]` in the TOML configuration. Unknown
settings, non-integers, non-positive thresholds/windows/caps, and an
`max_state_age_seconds` shorter than any rule window are rejected.

| Setting | Default | Meaning |
| --- | ---: | --- |
| `brute_force_threshold` | 5 | Failed authentications needed for brute-force alert |
| `brute_force_window_seconds` | 300 | Brute-force trailing window |
| `password_spray_min_failures` | 10 | Failures needed for a spray alert |
| `password_spray_min_usernames` | 5 | Distinct known usernames needed for a spray alert |
| `password_spray_window_seconds` | 600 | Password-spray trailing window |
| `repeated_failure_threshold` | 3 | Failures for one username needed for an alert |
| `repeated_failure_window_seconds` | 600 | Repeated-failure trailing window |
| `success_after_failures_threshold` | 5 | Preceding failures needed for success correlation |
| `success_after_failures_window_seconds` | 900 | Correlation lookback |
| `invalid_user_enumeration_min_usernames` | 5 | Distinct invalid usernames needed for an alert |
| `invalid_user_enumeration_window_seconds` | 600 | Enumeration trailing window |
| `alert_cooldown_seconds` | 900 | Suppression interval for the same rule/source/username; zero disables |
| `max_state_age_seconds` | 3600 | Maximum retained history age; must cover every rule window |
| `max_tracked_sources` | 1024 | Maximum retained source IP/time-domain states |
| `max_events_per_source` | 1000 | Maximum events retained per source |
| `max_suppression_keys_per_source` | 256 | Maximum cooldown keys retained per source |
| `max_event_references` | 20 | Maximum supporting references included in one alert |

The source and event caps bound memory use. If a cap is reached, old source
state or oldest events are evicted, which can reduce detection coverage during
high-volume or high-cardinality activity. Choose limits with expected log
volume and available memory in mind.

## False positives and limitations

Shared NAT gateways, scanners, misconfigured clients, and legitimate users
mistyping credentials can trigger these heuristics. The defaults are starting
points, not a severity assessment of an incident. Review supporting events and
adjust thresholds for the environment.

Detection depends on the currently supported traditional OpenSSH/PAM parser
messages. It does not ingest journald, correlate across hosts, persist state,
or implement geo/IP reputation, allowlists, or incident workflows. Event and
alert JSONL files may contain usernames and source addresses; protect them with
appropriate filesystem permissions.

## Run and test

Process a saved normalized-event stream:

```bash
logsentry --config config/logsentry.example.toml detect --stdin \
  < "$LOGSENTRY_EVENT_LOG"
```

The live monitor runs the same detector automatically. Its event and alert
files can be followed independently:

```bash
tail -f "$LOGSENTRY_EVENT_LOG"
tail -f "$LOGSENTRY_ALERT_LOG"
```

For a non-privileged synthetic smoke test in Ubuntu/WSL:

```bash
tmp_dir=$(mktemp -d)
export LOGSENTRY_AUTH_LOG="$tmp_dir/auth.log"
export LOGSENTRY_STATE_DIR="$tmp_dir/state"
export LOGSENTRY_PID_FILE="$LOGSENTRY_STATE_DIR/monitor.pid"
export LOGSENTRY_LOCK_FILE="$LOGSENTRY_STATE_DIR/monitor.lock"
export LOGSENTRY_MONITOR_LOG="$LOGSENTRY_STATE_DIR/monitor.log"
export LOGSENTRY_EVENT_LOG="$LOGSENTRY_STATE_DIR/events.jsonl"
export LOGSENTRY_ALERT_LOG="$LOGSENTRY_STATE_DIR/alerts.jsonl"
touch "$LOGSENTRY_AUTH_LOG"
scripts/start.sh
for attempt in 1 2 3 4 5; do
  printf '%s testhost sshd[4321]: Failed password for demo from 192.0.2.10 port %s ssh2\n' \
    "$(date '+%b %d %H:%M:%S')" "$((51000 + attempt))" >> "$LOGSENTRY_AUTH_LOG"
done
tail -f "$LOGSENTRY_ALERT_LOG"
```

Stop with `scripts/stop.sh` from another terminal or after viewing the alert.
This sample uses a temporary synthetic log and does not read or modify a real
authentication log. The complete lifecycle and WSL setup are documented in
[monitoring.md](monitoring.md).
