#!/usr/bin/env bash

set -Eeuo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
umask 077

require_gnu_tail
require_command flock
require_logsentry
validate_backend_settings

ensure_monitor_directories
touch -- "$LOGSENTRY_MONITOR_LOG" "$LOGSENTRY_EVENT_LOG" "$LOGSENTRY_ALERT_LOG"
exec 9> "$LOGSENTRY_LOCK_FILE"
if ! flock -n 9; then
    monitor_log INFO "monitor already holds the lock"
    exit 0
fi

TAIL_PID=
PIPELINE_PID=

cleanup() {
    local exit_status=$?
    trap - EXIT INT TERM

    if [[ -n $TAIL_PID ]] && kill -0 "$TAIL_PID" 2>/dev/null; then
        kill -TERM "$TAIL_PID" 2>/dev/null || true
    fi
    if [[ -n $PIPELINE_PID ]] && kill -0 "$PIPELINE_PID" 2>/dev/null; then
        for _ in {1..70}; do
            kill -0 "$PIPELINE_PID" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$PIPELINE_PID" 2>/dev/null; then
            monitor_log ERROR "event pipeline did not stop after tail EOF" || true
            kill -TERM "$PIPELINE_PID" 2>/dev/null || true
        fi
    fi
    if [[ -n $TAIL_PID ]]; then
        wait "$TAIL_PID" 2>/dev/null || true
    fi
    if [[ -n $PIPELINE_PID ]]; then
        wait "$PIPELINE_PID" 2>/dev/null || true
    fi
    exec 3<&- 2>/dev/null || true

    if [[ -r $LOGSENTRY_PID_FILE ]] && [[ $(< "$LOGSENTRY_PID_FILE") == "$$" ]]; then
        rm -f -- "$LOGSENTRY_PID_FILE"
    fi
    if (( exit_status != 0 )); then
        monitor_log ERROR "event pipeline exited with status $exit_status" || true
    fi
    monitor_log INFO "monitor stopped" || true
    exit "$exit_status"
}

trap cleanup EXIT
trap 'exit 0' INT TERM

exec 3< <(
    tail -n 0 -F --sleep-interval=0.2 -- "$LOGSENTRY_AUTH_LOG" \
        2>> "$LOGSENTRY_MONITOR_LOG"
)
TAIL_PID=$!

process_args=(
    --config "$LOGSENTRY_CONFIG"
    process --stdin
    --event-log "$LOGSENTRY_EVENT_LOG"
    --alert-log "$LOGSENTRY_ALERT_LOG"
    --outbox-db "$LOGSENTRY_OUTBOX_DB"
)
if [[ -n $LOGSENTRY_BACKEND_URL ]]; then
    process_args+=(--backend-url "$LOGSENTRY_BACKEND_URL")
fi

(
    set -o pipefail
    "$LOGSENTRY_BIN" ingest --stdin --source "$LOGSENTRY_AUTH_LOG" <&3 \
        2>> "$LOGSENTRY_MONITOR_LOG" |
        "$LOGSENTRY_BIN" "${process_args[@]}" 2>> "$LOGSENTRY_MONITOR_LOG"
) &
PIPELINE_PID=$!

sleep 0.2
pid_tmp="$LOGSENTRY_PID_FILE.tmp.$$"
printf '%s\n' "$$" > "$pid_tmp"
mv -f -- "$pid_tmp" "$LOGSENTRY_PID_FILE"
monitor_log INFO "monitor started for $LOGSENTRY_AUTH_LOG"

wait "$PIPELINE_PID"
