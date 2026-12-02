"""Interactive Linux consent and two-way browser pairing workflow for LogSentry."""

from __future__ import annotations

import json
import os
import shlex
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, TextIO

from logsentry import __version__

DEFAULT_SCOPES = ("read_auth_log", "stream_events", "send_alerts")


def default_state_dir() -> Path:
    """Resolve the writable state directory matching scripts/common.sh."""
    explicit = os.getenv("LOGSENTRY_STATE_DIR")
    if explicit:
        return Path(explicit).expanduser()
    xdg = os.getenv("XDG_STATE_HOME")
    if xdg:
        return Path(xdg).expanduser() / "logsentry"
    return Path.home() / ".local" / "state" / "logsentry"


def _normalize_server_url(url: str) -> str:
    """Validate and strip trailing slashes from the backend URL."""
    cleaned = url.strip().rstrip("/")
    if not cleaned.startswith(("https://", "http://")):
        raise ValueError("Server URL must start with https:// or http://")
    return cleaned


def _http_json(
    method: str,
    url: str,
    payload: dict[str, object],
    *,
    timeout: float = 15.0,
) -> tuple[int, dict[str, object]]:
    """Send a JSON HTTP request using Python stdlib urllib."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method=method,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"logsentry-cli/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"detail": raw or f"HTTP {exc.code}"}
        return exc.code, parsed


def _write_private_file(path: Path, content: str) -> None:
    """Write a sensitive file with 0600 permissions inside a 0700 directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    finally:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def run_connect(
    *,
    server_url: str,
    collector_name: str | None = None,
    log_path: Path = Path("/var/log/auth.log"),
    state_dir: Path | None = None,
    timeout_seconds: int = 600,
    yes_i_consent: bool = False,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    http_post: Callable[[str, dict[str, object]], tuple[int, dict[str, object]]]
    | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> int:
    """Request local permission, pair with the web app, and save credentials."""
    in_stream = stdin or sys.stdin
    out = stdout or sys.stdout
    err = stderr or sys.stderr

    try:
        base_url = _normalize_server_url(server_url)
    except ValueError as exc:
        print(f"logsentry connect: {exc}", file=err)
        return 2

    hostname = socket.gethostname() or "linux-host"
    name = (collector_name or hostname).strip() or hostname
    resolved_state_dir = state_dir or default_state_dir()
    log_readable = log_path.exists() and os.access(log_path, os.R_OK)

    print("\n=== LogSentry Monitoring Permission Request ===", file=out)
    print(f"  Server:          {base_url}", file=out)
    print(f"  Collector name:  {name}", file=out)
    print(f"  Hostname:        {hostname}", file=out)
    print(f"  Log file:        {log_path}", file=out)
    print(
        "  Data sent:       Parsed SSH/PAM authentication events, usernames,",
        file=out,
    )
    print(
        "                   source IPs, timestamps, and security alerts.",
        file=out,
    )
    print(
        "  Control:         Stop anytime with scripts/stop.sh or Revoke in UI.",
        file=out,
    )
    if not log_readable:
        print(
            f"\n  Note: Current user cannot read {log_path} yet.",
            file=out,
        )
        print(
            "        Before starting the monitor, grant read-only log access:",
            file=out,
        )
        print(
            '        sudo usermod -aG adm "$USER" (or scripts/install-systemd.sh).',
            file=out,
        )

    if not yes_i_consent:
        print(
            '\nType "YES" to grant LogSentry permission to monitor this host: ',
            end="",
            file=out,
            flush=True,
        )
        answer = in_stream.readline().strip()
        if answer != "YES":
            print(
                "Permission not granted. No data was sent and monitoring is disabled.",
                file=out,
            )
            return 1

    consent_at = datetime.now(timezone.utc)
    poster = http_post or (lambda url, data: _http_json("POST", url, data))

    try:
        status_code, start_data = poster(
            f"{base_url}/api/v1/collectors/pair/start",
            {
                "name": name,
                "hostname": hostname,
                "log_path": str(log_path),
                "scopes": list(DEFAULT_SCOPES),
                "local_consent_granted": True,
                "local_consent_at": consent_at.isoformat(),
                "agent_version": __version__,
                "metadata": {"platform": "linux"},
            },
        )
    except OSError as exc:
        print(f"logsentry connect: unable to reach {base_url}: {exc}", file=err)
        return 2

    if status_code != 201:
        detail = start_data.get("detail", f"HTTP {status_code}")
        print(f"logsentry connect: pairing request failed: {detail}", file=err)
        return 2

    user_code = str(start_data["user_code"])
    device_code = str(start_data["device_code"])
    verification_url = start_data.get("verification_url")
    poll_interval = int(start_data.get("poll_interval_seconds", 3))

    print(
        "\nLocal permission recorded. Now approve this machine in the web app:",
        file=out,
    )
    print(f"  Pairing code:    {user_code}", file=out)
    if verification_url:
        print(f"  Approval link:   {verification_url}", file=out)
    else:
        print(
            "  Open the LogSentry web dashboard -> Collectors -> Approve Linux machine",
            file=out,
        )
    print(
        "\nWaiting for browser approval (press Ctrl+C to cancel)...",
        file=out,
        flush=True,
    )

    deadline = time.monotonic() + max(timeout_seconds, 1)
    while time.monotonic() < deadline:
        try:
            poll_status, poll_data = poster(
                f"{base_url}/api/v1/collectors/pair/poll",
                {"device_code": device_code},
            )
        except OSError as exc:
            print(f"logsentry connect: connection interrupted: {exc}", file=err)
            return 2

        if poll_status != 200:
            detail = poll_data.get("detail", f"HTTP {poll_status}")
            print(f"logsentry connect: polling failed: {detail}", file=err)
            return 2

        state = str(poll_data.get("status", ""))
        if state == "approved":
            credential = poll_data.get("credential")
            collector = poll_data.get("collector")
            workspace_id = poll_data.get("workspace_id")
            if not isinstance(credential, str) or not credential:
                print(
                    "logsentry connect: approval response missing collector credential",
                    file=err,
                )
                return 2

            env_path = resolved_state_dir / "collector.env"
            consent_path = resolved_state_dir / "consent.json"
            env_content = "\n".join(
                [
                    "# Generated by logsentry connect (chmod 600)",
                    f"LOGSENTRY_BACKEND_URL={shlex.quote(base_url)}",
                    f"LOGSENTRY_COLLECTOR_TOKEN={shlex.quote(credential)}",
                    f"LOGSENTRY_AUTH_LOG={shlex.quote(str(log_path))}",
                    f"LOGSENTRY_STATE_DIR={shlex.quote(str(resolved_state_dir))}",
                    "",
                ]
            )
            _write_private_file(env_path, env_content)
            _write_private_file(
                consent_path,
                json.dumps(
                    {
                        "consented": True,
                        "local_consent_at": consent_at.isoformat(),
                        "approved_at": datetime.now(timezone.utc).isoformat(),
                        "server_url": base_url,
                        "log_path": str(log_path),
                        "scopes": list(DEFAULT_SCOPES),
                        "workspace_id": workspace_id,
                        "collector": collector,
                    },
                    indent=2,
                )
                + "\n",
            )
            print("\nMonitoring approved and credentials saved securely!", file=out)
            print(f"  Credentials:     {env_path} (chmod 600)", file=out)
            print(f"  Consent record:  {consent_path}", file=out)
            print("\nStart monitoring now with:", file=out)
            print("  scripts/start.sh", file=out)
            print(
                "Or install as a background Linux service with:",
                file=out,
            )
            print("  sudo scripts/install-systemd.sh", file=out)
            return 0

        if state == "denied":
            print(
                "\nPermission was denied in the web dashboard. Monitoring stopped.",
                file=out,
            )
            return 1

        if state in {"expired", "claimed"}:
            print(
                f"\nPairing session ended ({state}). Run 'logsentry connect' to retry.",
                file=out,
            )
            return 1

        sleep_fn(poll_interval)

    print(
        "\nTimed out waiting for browser approval. Run 'logsentry connect' to retry.",
        file=out,
    )
    return 1
