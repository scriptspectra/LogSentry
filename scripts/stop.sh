#!/usr/bin/env bash

set -Eeuo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

if ! monitor_is_running; then
    rm -f -- "$LOGSENTRY_PID_FILE"
    printf 'LogSentry monitor is not running.\n'
    exit 0
fi

monitor_pid=$(read_monitor_pid)
if ! kill -TERM "$monitor_pid" 2>/dev/null; then
    printf 'Unable to signal LogSentry monitor (pid %s).\n' "$monitor_pid" >&2
    exit 1
fi

for _ in {1..100}; do
    if ! monitor_is_running; then
        rm -f -- "$LOGSENTRY_PID_FILE"
        printf 'LogSentry monitor stopped.\n'
        exit 0
    fi
    sleep 0.1
done

printf 'LogSentry monitor did not stop within 10 seconds (pid %s).\n' \
    "$monitor_pid" >&2
exit 1
