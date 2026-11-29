"""Tests for authentication log ingestion CLI behavior."""

import json
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from logsentry import cli

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "synthetic_auth.log"


def test_version_option(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Preserve the package version command."""
    monkeypatch.setattr("sys.argv", ["logsentry", "--version"])
    with pytest.raises(SystemExit) as exc_info:
        cli.main()

    assert exc_info.value.code == 0
    assert "logsentry 0.1.0" in capsys.readouterr().out


def test_ingest_command_prints_summary_and_sample(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Print counts and parsed event samples without failing on bad lines."""
    monkeypatch.setattr(
        "sys.argv", ["logsentry", "ingest", str(FIXTURE_PATH), "--year", "2026"]
    )

    assert cli.main() == 0

    output = capsys.readouterr().out
    assert "Lines processed: 6" in output
    assert "Supported events: 4" in output
    assert "Unsupported lines: 1" in output
    assert "Malformed lines: 1" in output
    assert "authentication_failure" in output
    assert "line 6 [malformed]" in output


def test_ingest_operational_failure_returns_nonzero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Return a nonzero status and explain an unreadable input path."""
    missing_path = tmp_path / "missing.log"
    monkeypatch.setattr("sys.argv", ["logsentry", "ingest", str(missing_path)])

    assert cli.main() == 2
    assert "Unable to read log file" in capsys.readouterr().err


def test_config_option_remains_available(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Continue accepting Phase 1 configuration without an ingest command."""
    config_path = tmp_path / "logsentry.toml"
    config_path.write_text('[logging]\nlevel = "DEBUG"\n', encoding="utf-8")
    configured_levels: list[str] = []
    monkeypatch.setattr(cli, "configure_logging", configured_levels.append)
    monkeypatch.setattr("sys.argv", ["logsentry", "--config", str(config_path)])

    assert cli.main() == 0
    assert configured_levels == ["DEBUG"]


def test_stdin_ingestion_emits_normalized_json_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Expose the same parser to the monitor's persistent stdin interface."""
    raw_line = (
        b"Nov 29 09:12:31 ubuntu sshd[1234]: "
        b"Failed password for user from 192.0.2.1 port 50000 ssh2\n"
    )
    monkeypatch.setattr(
        "sys.argv", ["logsentry", "ingest", "--stdin", "--source", "tail"]
    )
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=BytesIO(raw_line)))

    assert cli.main() == 0

    captured = capsys.readouterr()
    event = json.loads(captured.out)
    assert event["event_type"] == "authentication_failure"
    assert event["source_ip"] == "192.0.2.1"
    assert event["source_file"] == "tail"
    assert event["timestamp_timezone"] is None
