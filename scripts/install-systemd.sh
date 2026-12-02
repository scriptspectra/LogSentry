#!/usr/bin/env bash

set -Eeuo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    printf 'Run this installer with sudo so it can create the least-privilege systemd service.\n' >&2
    exit 1
fi

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)
CALLING_USER=${SUDO_USER:-root}
CALLING_HOME=$(getent passwd "$CALLING_USER" | cut -d: -f6)
SOURCE_ENV=${LOGSENTRY_ENV_FILE:-"$CALLING_HOME/.local/state/logsentry/collector.env"}

if [[ ! -r $SOURCE_ENV ]]; then
    printf 'No paired credentials found at %s.\n' "$SOURCE_ENV" >&2
    printf 'Run "logsentry connect --server https://api.yourdomain.com" first.\n' >&2
    exit 1
fi

if ! id -u logsentry >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin --groups adm logsentry
fi

install -d -m 0750 -o root -g logsentry /etc/logsentry
install -m 0640 -o root -g logsentry "$SOURCE_ENV" /etc/logsentry/collector.env
install -d -m 0700 -o logsentry -g logsentry /var/lib/logsentry

sed "s|/opt/logsentry|$PROJECT_ROOT|g" \
    "$PROJECT_ROOT/deploy/logsentry-collector.service" \
    > /etc/systemd/system/logsentry-collector.service

systemctl daemon-reload
systemctl enable --now logsentry-collector.service
systemctl status --no-pager logsentry-collector.service || true
