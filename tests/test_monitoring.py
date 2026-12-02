"""Integration tests for the Bash live-monitor lifecycle."""

import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parents[1]
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
LOGSENTRY_BIN = Path(sys.executable).with_name("logsentry")


def test_all_bash_scripts_pass_syntax_check() -> None:
    """Keep every operational and shared Bash script syntactically valid."""
    for script in sorted(SCRIPTS_DIR.glob("*.sh")):
        subprocess.run(["bash", "-n", str(script)], check=True, timeout=5)


def test_monitor_ingests_new_entries_and_stops_cleanly(tmp_path: Path) -> None:
    """Start the monitor, read a new entry, and stop it through SIGTERM."""
    auth_log = tmp_path / "auth.log"
    auth_log.touch()
    env = _monitor_environment(tmp_path, auth_log)
    _start_monitor(env)

    try:
        health = _run_script("healthcheck.sh", env)
        assert health.returncode == 0
        duplicate_start = _run_script("start.sh", env)
        assert duplicate_start.returncode == 0
        assert "already running" in duplicate_start.stdout

        _append_entry(auth_log, "live-user", "192.0.2.10")
        events = _wait_for_events(Path(env["LOGSENTRY_EVENT_LOG"]), 1)
        assert events[0]["username"] == "live-user"
        assert events[0]["source_ip"] == "192.0.2.10"
    finally:
        stopped = _run_script("stop.sh", env)

    assert stopped.returncode == 0
    assert "stopped" in stopped.stdout
    assert _run_script("healthcheck.sh", env).returncode == 1
    assert not Path(env["LOGSENTRY_PID_FILE"]).exists()


def test_monitor_survives_log_rotation(tmp_path: Path) -> None:
    """Follow a renamed log and process entries from the replacement file."""
    auth_log = tmp_path / "auth.log"
    auth_log.touch()
    env = _monitor_environment(tmp_path, auth_log)
    _start_monitor(env)

    try:
        _append_entry(auth_log, "before-rotation", "192.0.2.11")
        first = _wait_for_events(Path(env["LOGSENTRY_EVENT_LOG"]), 1)
        assert first[0]["username"] == "before-rotation"

        auth_log.rename(tmp_path / "auth.log.1")
        auth_log.touch()
        _append_entry(auth_log, "after-rotation", "192.0.2.12")
        events = _wait_for_events(Path(env["LOGSENTRY_EVENT_LOG"]), 2)
        assert [event["username"] for event in events[:2]] == [
            "before-rotation",
            "after-rotation",
        ]
    finally:
        _run_script("stop.sh", env)


def test_monitor_waits_for_a_missing_log_file(tmp_path: Path) -> None:
    """Keep running when the configured log is absent, then ingest after creation."""
    auth_log = tmp_path / "not-created-yet.log"
    env = _monitor_environment(tmp_path, auth_log)
    _start_monitor(env)

    try:
        assert _run_script("healthcheck.sh", env).returncode == 0
        time.sleep(0.3)
        auth_log.touch()
        _append_entry(auth_log, "appeared-later", "192.0.2.13")
        events = _wait_for_events(Path(env["LOGSENTRY_EVENT_LOG"]), 1)
        assert events[0]["username"] == "appeared-later"
    finally:
        _run_script("stop.sh", env)


def test_monitor_preserves_events_and_writes_detection_alerts(
    tmp_path: Path,
) -> None:
    """Keep the normalized event stream while alerting on appended failures."""
    auth_log = tmp_path / "auth.log"
    auth_log.touch()
    env = _monitor_environment(tmp_path, auth_log)
    config_path = tmp_path / "logsentry.toml"
    config_path.write_text(
        "[detection]\nbrute_force_threshold = 2\nrepeated_failure_threshold = 20\n",
        encoding="utf-8",
    )
    env["LOGSENTRY_CONFIG"] = str(config_path)
    _start_monitor(env)

    try:
        _append_entry(auth_log, "first-user", "192.0.2.14")
        _append_entry(auth_log, "second-user", "192.0.2.14")
        events = _wait_for_events(Path(env["LOGSENTRY_EVENT_LOG"]), 2)
        alerts = _wait_for_events(Path(env["LOGSENTRY_ALERT_LOG"]), 1)

        assert [item["username"] for item in events[:2]] == [
            "first-user",
            "second-user",
        ]
        assert alerts[0]["rule_id"] == "auth.brute_force"
        assert alerts[0]["source_ip"] == "192.0.2.14"
    finally:
        stopped = _run_script("stop.sh", env)

    assert stopped.returncode == 0
    assert not Path(env["LOGSENTRY_PID_FILE"]).exists()


def test_synthetic_generator_feeds_monitor_and_stops_cleanly(
    tmp_path: Path,
) -> None:
    """Continuously generated synthetic lines use the live parser/detector path."""
    auth_log = tmp_path / "logsentry-demo" / "auth.log"
    auth_log.parent.mkdir()
    auth_log.touch()
    env = _monitor_environment(tmp_path, auth_log)
    config_path = Path(env["LOGSENTRY_CONFIG"])
    config_path.write_text(
        "[detection]\nbrute_force_threshold = 2\nrepeated_failure_threshold = 20\n",
        encoding="utf-8",
    )
    env["HOME"] = str(tmp_path)
    env["LOGSENTRY_SYNTHETIC_LOG"] = str(auth_log)
    env["LOGSENTRY_SYNTHETIC_INTERVAL_SECONDS"] = "1"
    _start_monitor(env)
    generator = subprocess.Popen(
        [str(SCRIPTS_DIR / "generate-synthetic-auth.sh")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    try:
        events = _wait_for_events(Path(env["LOGSENTRY_EVENT_LOG"]), 2, timeout=8)
        alerts = _wait_for_events(Path(env["LOGSENTRY_ALERT_LOG"]), 1, timeout=8)
        assert events[0]["event_type"] == "authentication_failure"
        assert alerts[0]["rule_id"] == "auth.brute_force"
        assert alerts[0]["source_ip"] == "192.0.2.10"
    finally:
        generator.send_signal(signal.SIGTERM)
        generator.wait(timeout=5)
        _run_script("stop.sh", env)

    assert generator.returncode == 0


def test_synthetic_generator_refuses_output_outside_home(tmp_path: Path) -> None:
    """Prevent accidentally appending synthetic data to a system log."""
    home = tmp_path / "home"
    home.mkdir()
    outside_file = tmp_path / "auth.log"
    env = {
        **os.environ,
        "HOME": str(home),
        "LOGSENTRY_SYNTHETIC_LOG": str(outside_file),
    }

    result = subprocess.run(
        [str(SCRIPTS_DIR / "generate-synthetic-auth.sh")],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=5,
    )

    assert result.returncode == 2
    assert "output must be inside HOME" in result.stderr
    assert not outside_file.exists()


def _monitor_environment(tmp_path: Path, auth_log: Path) -> dict[str, str]:
    """Build isolated paths and executable settings for a monitor process."""
    state_dir = tmp_path / "state"
    config_path = tmp_path / "logsentry.toml"
    config_path.write_text("[detection]\n", encoding="utf-8")
    return {
        **os.environ,
        "LOGSENTRY_AUTH_LOG": str(auth_log),
        "LOGSENTRY_CONFIG": str(config_path),
        "LOGSENTRY_STATE_DIR": str(state_dir),
        "LOGSENTRY_PID_FILE": str(state_dir / "monitor.pid"),
        "LOGSENTRY_MONITOR_LOG": str(state_dir / "monitor.log"),
        "LOGSENTRY_EVENT_LOG": str(state_dir / "events.jsonl"),
        "LOGSENTRY_ALERT_LOG": str(state_dir / "alerts.jsonl"),
        "LOGSENTRY_LOCK_FILE": str(state_dir / "monitor.lock"),
        "LOGSENTRY_BIN": str(LOGSENTRY_BIN),
    }


def _start_monitor(env: dict[str, str]) -> None:
    """Start the monitor and assert the launcher reports successful startup."""
    result = _run_script("start.sh", env)
    assert result.returncode == 0, result.stderr + result.stdout


def _run_script(
    name: str, env: dict[str, str], *, timeout: float = 15
) -> subprocess.CompletedProcess[str]:
    """Run one lifecycle command with its test-only environment."""
    return subprocess.run(
        [str(SCRIPTS_DIR / name)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
    )


def _append_entry(path: Path, username: str, source_ip: str) -> None:
    """Append one generated syslog record with the current local timestamp."""
    timestamp = datetime.now().astimezone().strftime("%b %d %H:%M:%S")
    with path.open("a", encoding="utf-8") as log_file:
        log_file.write(
            f"{timestamp} testhost sshd[4321]: Failed password for {username} "
            f"from {source_ip} port 51000 ssh2\n"
        )


def _wait_for_events(
    path: Path, count: int, timeout: float = 8
) -> list[dict[str, object]]:
    """Wait for flushed JSON Lines output without assuming tail's poll interval."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            events = []
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            if len(events) >= count:
                return events
        time.sleep(0.05)

    pytest.fail(f"Timed out waiting for {count} events in {path}")
