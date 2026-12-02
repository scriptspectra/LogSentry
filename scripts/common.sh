#!/usr/bin/env bash

LOGSENTRY_SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
LOGSENTRY_PROJECT_ROOT=$(cd -- "$LOGSENTRY_SCRIPT_DIR/.." && pwd)
LOGSENTRY_AUTH_LOG=${LOGSENTRY_AUTH_LOG:-/var/log/auth.log}
LOGSENTRY_CONFIG=${LOGSENTRY_CONFIG:-"$LOGSENTRY_PROJECT_ROOT/config/logsentry.example.toml"}
LOGSENTRY_BACKEND_URL=${LOGSENTRY_BACKEND_URL:-}

if [[ -z ${LOGSENTRY_BIN:-} ]]; then
    if [[ -x "$LOGSENTRY_PROJECT_ROOT/.venv/bin/logsentry" ]]; then
        LOGSENTRY_BIN="$LOGSENTRY_PROJECT_ROOT/.venv/bin/logsentry"
    else
        LOGSENTRY_BIN=logsentry
    fi
fi

if [[ -z ${LOGSENTRY_STATE_DIR:-} ]]; then
    if [[ -n ${XDG_STATE_HOME:-} ]]; then
        LOGSENTRY_STATE_DIR="$XDG_STATE_HOME/logsentry"
    else
        LOGSENTRY_STATE_DIR="${HOME:?HOME must be set}/.local/state/logsentry"
    fi
fi

LOGSENTRY_ENV_FILE=${LOGSENTRY_ENV_FILE:-"$LOGSENTRY_STATE_DIR/collector.env"}
if [[ -z ${LOGSENTRY_BACKEND_URL:-} && -z ${LOGSENTRY_COLLECTOR_TOKEN:-} && -r $LOGSENTRY_ENV_FILE ]]; then
    # shellcheck disable=SC1090
    source "$LOGSENTRY_ENV_FILE"
fi

LOGSENTRY_PID_FILE=${LOGSENTRY_PID_FILE:-"$LOGSENTRY_STATE_DIR/monitor.pid"}
LOGSENTRY_LOCK_FILE=${LOGSENTRY_LOCK_FILE:-"$LOGSENTRY_STATE_DIR/monitor.lock"}
LOGSENTRY_MONITOR_LOG=${LOGSENTRY_MONITOR_LOG:-"$LOGSENTRY_STATE_DIR/monitor.log"}
LOGSENTRY_EVENT_LOG=${LOGSENTRY_EVENT_LOG:-"$LOGSENTRY_STATE_DIR/events.jsonl"}
LOGSENTRY_ALERT_LOG=${LOGSENTRY_ALERT_LOG:-"$LOGSENTRY_STATE_DIR/alerts.jsonl"}
LOGSENTRY_OUTBOX_DB=${LOGSENTRY_OUTBOX_DB:-"$LOGSENTRY_STATE_DIR/backend-outbox.sqlite3"}

require_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        printf 'logsentry monitor: required command not found: %s\n' "$1" >&2
        return 1
    fi
}

require_logsentry() {
    if [[ $LOGSENTRY_BIN == */* ]]; then
        if [[ ! -x $LOGSENTRY_BIN ]]; then
            printf 'logsentry monitor: executable not found: %s\n' "$LOGSENTRY_BIN" >&2
            return 1
        fi
    elif ! command -v "$LOGSENTRY_BIN" >/dev/null 2>&1; then
        printf 'logsentry monitor: command not found: %s\n' "$LOGSENTRY_BIN" >&2
        return 1
    fi
}

validate_backend_settings() {
    if [[ -z $LOGSENTRY_BACKEND_URL ]]; then
        return 0
    fi
    if [[ -z ${LOGSENTRY_COLLECTOR_TOKEN:-} ]]; then
        printf 'logsentry monitor: LOGSENTRY_COLLECTOR_TOKEN is required with backend delivery\n' >&2
        return 1
    fi
    case "$LOGSENTRY_BACKEND_URL" in
        https://*|http://*) ;;
        *)
            printf 'logsentry monitor: backend URL must use http:// or https://\n' >&2
            return 1
            ;;
    esac
}

require_gnu_tail() {
    local version
    require_command tail
    version=$(tail --version 2>/dev/null) || return 1
    if [[ $version != *"GNU coreutils"* ]]; then
        printf 'logsentry monitor: GNU tail is required\n' >&2
        return 1
    fi
}

read_monitor_pid() {
    local pid
    [[ -r $LOGSENTRY_PID_FILE ]] || return 1
    IFS= read -r pid < "$LOGSENTRY_PID_FILE" || return 1
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    printf '%s\n' "$pid"
}

monitor_is_running() {
    local pid command_line
    pid=$(read_monitor_pid) || return 1
    kill -0 "$pid" 2>/dev/null || return 1

    if [[ -r /proc/$pid/cmdline ]]; then
        command_line=$(tr '\0' ' ' < "/proc/$pid/cmdline") || return 1
    else
        command_line=$(ps -p "$pid" -o args= 2>/dev/null) || return 1
    fi
    [[ $command_line == *"$LOGSENTRY_SCRIPT_DIR/monitor.sh"* ]]
}

monitor_log() {
    local level=$1
    shift
    printf '%s [%s] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$level" "$*" \
        >> "$LOGSENTRY_MONITOR_LOG"
}

ensure_monitor_directories() {
    mkdir -p -- \
        "$LOGSENTRY_STATE_DIR" \
        "$(dirname -- "$LOGSENTRY_PID_FILE")" \
        "$(dirname -- "$LOGSENTRY_LOCK_FILE")" \
        "$(dirname -- "$LOGSENTRY_MONITOR_LOG")" \
        "$(dirname -- "$LOGSENTRY_EVENT_LOG")" \
        "$(dirname -- "$LOGSENTRY_ALERT_LOG")" \
        "$(dirname -- "$LOGSENTRY_OUTBOX_DB")"
}
