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

if monitor_is_running; then
    printf 'LogSentry monitor is already running (pid %s).\n' "$(read_monitor_pid)"
    exit 0
fi
rm -f -- "$LOGSENTRY_PID_FILE"

nohup "$LOGSENTRY_SCRIPT_DIR/monitor.sh" \
    >> "$LOGSENTRY_MONITOR_LOG" 2>&1 < /dev/null &
launch_pid=$!

for _ in {1..50}; do
    if monitor_is_running; then
        printf 'LogSentry monitor started (pid %s).\n' "$(read_monitor_pid)"
        exit 0
    fi
    if ! kill -0 "$launch_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if monitor_is_running; then
    printf 'LogSentry monitor is already running (pid %s).\n' "$(read_monitor_pid)"
    exit 0
fi
if kill -0 "$launch_pid" 2>/dev/null; then
    kill -TERM "$launch_pid" 2>/dev/null || true
fi
printf 'LogSentry monitor failed to start. See %s\n' "$LOGSENTRY_MONITOR_LOG" >&2
exit 1
