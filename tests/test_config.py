"""Tests for TOML configuration loading and validation."""

from pathlib import Path

import pytest

from logsentry.config import Config, ConfigError, load_config


def test_load_config_with_values(tmp_path: Path) -> None:
    """Load known settings and preserve configured log paths."""
    config_file = tmp_path / "logsentry.toml"
    config_file.write_text(
        '[logging]\nlevel = "debug"\n'
        '\n[analysis]\nlog_files = ["var/log/auth.log", "custom.log"]\n',
        encoding="utf-8",
    )

    assert load_config(config_file) == Config(
        logging_level="DEBUG",
        log_files=(Path("var/log/auth.log"), Path("custom.log")),
    )


def test_load_config_defaults(tmp_path: Path) -> None:
    """Use safe defaults when optional settings are omitted."""
    config_file = tmp_path / "logsentry.toml"
    config_file.write_text("", encoding="utf-8")

    assert load_config(config_file) == Config()


@pytest.mark.parametrize(
    "contents",
    [
        '[logging]\nlevle = "INFO"\n',
        '[logging]\nlevel = "VERBOSE"\n',
        '[analysis]\nlog_files = "/var/log/auth.log"\n',
        '[analysis]\nlog_files = [""]\n',
        'unexpected = true\n',
        'logging = "INFO"\n',
        '[logging\nlevel = "INFO"\n',
    ],
)
def test_load_config_rejects_invalid_settings(
    tmp_path: Path, contents: str
) -> None:
    """Reject unknown keys, invalid values, bad table shapes, and malformed TOML."""
    config_file = tmp_path / "logsentry.toml"
    config_file.write_text(contents, encoding="utf-8")

    with pytest.raises(ConfigError):
        load_config(config_file)


def test_load_config_reports_missing_file(tmp_path: Path) -> None:
    """Report file access failures as configuration errors."""
    with pytest.raises(ConfigError, match="Unable to read configuration file"):
        load_config(tmp_path / "missing.toml")
