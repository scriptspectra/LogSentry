#!/usr/bin/env bash

set -Eeuo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

require_logsentry

if [[ $# -lt 1 ]]; then
    printf 'Usage: %s <https://api.yourdomain.com> [extra logsentry connect flags...]\n' "$0" >&2
    exit 2
fi

server_url=$1
shift

"$LOGSENTRY_BIN" connect --server "$server_url" --state-dir "$LOGSENTRY_STATE_DIR" "$@"

if [[ -t 0 ]]; then
    printf '\nStart background monitoring now? [Y/n]: '
    IFS= read -r start_now || start_now=n
    case "${start_now:-Y}" in
        Y|y|yes|YES)
            "$LOGSENTRY_SCRIPT_DIR/install.sh"
            "$LOGSENTRY_SCRIPT_DIR/start.sh"
            ;;
        *)
            printf 'You can start monitoring later with: %s/start.sh\n' "$LOGSENTRY_SCRIPT_DIR"
            ;;
    esac
fi
