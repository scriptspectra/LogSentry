#!/usr/bin/env bash

set -Eeuo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
umask 077

require_gnu_tail
require_command flock
require_logsentry

ensure_monitor_directories
touch -- "$LOGSENTRY_MONITOR_LOG" "$LOGSENTRY_EVENT_LOG"
exec 9> "$LOGSENTRY_LOCK_FILE"
if ! flock -n 9; then
    monitor_log INFO "monitor already holds the lock"
    exit 0
fi

TAIL_PID=
PARSER_PID=

cleanup() {
    local exit_status=$?
    trap - EXIT INT TERM

    if [[ -n $TAIL_PID ]] && kill -0 "$TAIL_PID" 2>/dev/null; then
        kill -TERM "$TAIL_PID" 2>/dev/null || true
    fi
    if [[ -n $PARSER_PID ]] && kill -0 "$PARSER_PID" 2>/dev/null; then
        for _ in {1..20}; do
            kill -0 "$PARSER_PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -TERM "$PARSER_PID" 2>/dev/null || true
    fi
    if [[ -n $TAIL_PID ]]; then
        wait "$TAIL_PID" 2>/dev/null || true
    fi
    if [[ -n $PARSER_PID ]]; then
        wait "$PARSER_PID" 2>/dev/null || true
    fi
    exec 3<&- 2>/dev/null || true

    if [[ -r $LOGSENTRY_PID_FILE ]] && [[ $(< "$LOGSENTRY_PID_FILE") == "$$" ]]; then
        rm -f -- "$LOGSENTRY_PID_FILE"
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

"$LOGSENTRY_BIN" ingest --stdin --source "$LOGSENTRY_AUTH_LOG" \
    <&3 >> "$LOGSENTRY_EVENT_LOG" 2>> "$LOGSENTRY_MONITOR_LOG" &
PARSER_PID=$!

sleep 0.2
pid_tmp="$LOGSENTRY_PID_FILE.tmp.$$"
printf '%s\n' "$$" > "$pid_tmp"
mv -f -- "$pid_tmp" "$LOGSENTRY_PID_FILE"
monitor_log INFO "monitor started for $LOGSENTRY_AUTH_LOG"

wait "$PARSER_PID"
