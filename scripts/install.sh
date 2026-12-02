#!/usr/bin/env bash

set -Eeuo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
umask 077

require_command bash
require_gnu_tail
require_command flock
require_command chmod
require_logsentry

"$LOGSENTRY_BIN" --version
ensure_monitor_directories
touch -- "$LOGSENTRY_MONITOR_LOG" "$LOGSENTRY_EVENT_LOG" "$LOGSENTRY_ALERT_LOG"
chmod +x \
    "$LOGSENTRY_SCRIPT_DIR/monitor.sh" \
    "$LOGSENTRY_SCRIPT_DIR/generate-synthetic-auth.sh" \
    "$LOGSENTRY_SCRIPT_DIR/start.sh" \
    "$LOGSENTRY_SCRIPT_DIR/stop.sh" \
    "$LOGSENTRY_SCRIPT_DIR/healthcheck.sh" \
    "$LOGSENTRY_SCRIPT_DIR/install.sh"

printf 'Monitoring prerequisites are ready. State directory: %s\n' \
    "$LOGSENTRY_STATE_DIR"
