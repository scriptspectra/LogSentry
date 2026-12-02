#!/usr/bin/env bash

set -Eeuo pipefail
umask 077

HOME_DIR=${HOME:?HOME must be set}
OUTPUT_FILE=${LOGSENTRY_SYNTHETIC_LOG:-"$HOME_DIR/logsentry-demo/auth.log"}
INTERVAL=${LOGSENTRY_SYNTHETIC_INTERVAL_SECONDS:-2}

if ! [[ $INTERVAL =~ ^[1-9][0-9]*$ ]]; then
    printf 'synthetic auth generator: interval must be a positive whole number of seconds\n' >&2
    exit 2
fi

if ! command -v realpath >/dev/null 2>&1; then
    printf 'synthetic auth generator: required command not found: realpath\n' >&2
    exit 1
fi

resolved_home=$(realpath -m -- "$HOME_DIR")
resolved_output=$(realpath -m -- "$OUTPUT_FILE")
case "$resolved_output" in
    "$resolved_home"/*) ;;
    *)
        printf 'synthetic auth generator: output must be inside HOME: %s\n' "$OUTPUT_FILE" >&2
        exit 2
        ;;
esac

mkdir -p -- "$(dirname -- "$resolved_output")"
touch -- "$resolved_output"

users=(demo analyst service)
# Documentation-only TEST-NET addresses; this generator does not contact them.
source_ips=(192.0.2.10 192.0.2.11 192.0.2.12)
failures_per_burst=5
count=0

stop_generator() {
    printf '\nSynthetic auth generation stopped. Output: %s\n' "$resolved_output" >&2
    exit 0
}
trap stop_generator INT TERM

printf 'Generating synthetic auth records every %s second(s) in %s\n' \
    "$INTERVAL" "$resolved_output" >&2
printf 'Stop with Ctrl+C. These records are synthetic and do not contact any host.\n' >&2

while true; do
    burst_size=$((failures_per_burst + 1))
    burst=$((count / burst_size))
    position=$((count % burst_size))
    user=${users[$((burst % ${#users[@]}))]}
    source_ip=${source_ips[$((burst % ${#source_ips[@]}))]}
    process_id=$((5000 + count % 50000))
    source_port=$((50000 + count % 15000))
    timestamp=$(date '+%b %d %H:%M:%S')

    if ((position < failures_per_burst)); then
        printf '%s logsentry-demo sshd[%s]: Failed password for %s from %s port %s ssh2\n' \
            "$timestamp" "$process_id" "$user" "$source_ip" "$source_port" \
            >> "$resolved_output"
    else
        printf '%s logsentry-demo sshd[%s]: Accepted publickey for %s from %s port %s ssh2\n' \
            "$timestamp" "$process_id" "$user" "$source_ip" "$source_port" \
            >> "$resolved_output"
    fi

    count=$((count + 1))
    sleep "$INTERVAL"
done
