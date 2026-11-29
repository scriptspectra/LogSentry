#!/usr/bin/env bash

set -Eeuo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

if monitor_is_running; then
    printf 'LogSentry monitor is healthy (pid %s).\n' "$(read_monitor_pid)"
    exit 0
fi

printf 'LogSentry monitor is not running.\n'
exit 1
