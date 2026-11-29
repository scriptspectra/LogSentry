"""TOML configuration loading and validation."""

import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

from logsentry.detection import DetectionSettings
from logsentry.logging_config import VALID_LOG_LEVELS


class ConfigError(ValueError):
    """Raised when a configuration file cannot be loaded or is invalid."""


@dataclass(frozen=True)
class Config:
    """Validated LogSentry configuration."""

    logging_level: str = "INFO"
    log_files: tuple[Path, ...] = ()
    detection: DetectionSettings = field(default_factory=DetectionSettings)


def load_config(path: str | Path) -> Config:
    """Load and strictly validate a TOML configuration file."""
    config_path = Path(path)
    try:
        with config_path.open("rb") as config_file:
            data = tomllib.load(config_file)
    except OSError as exc:
        message = f"Unable to read configuration file {config_path}: {exc}"
        raise ConfigError(message) from exc
    except tomllib.TOMLDecodeError as exc:
        message = f"Invalid TOML in configuration file {config_path}: {exc}"
        raise ConfigError(message) from exc

    _check_keys(data, {"logging", "analysis", "detection"}, "root")
    logging_settings = _section(data, "logging")
    analysis_settings = _section(data, "analysis")
    detection_settings = _section(data, "detection")
    _check_keys(logging_settings, {"level"}, "logging")
    _check_keys(analysis_settings, {"log_files"}, "analysis")
    _check_keys(
        detection_settings,
        {setting.name for setting in fields(DetectionSettings)},
        "detection",
    )

    level = logging_settings.get("level", "INFO")
    if not isinstance(level, str) or level.upper() not in VALID_LOG_LEVELS:
        allowed = ", ".join(sorted(VALID_LOG_LEVELS))
        raise ConfigError(f"logging.level must be one of: {allowed}")

    log_files_value = analysis_settings.get("log_files", [])
    if not isinstance(log_files_value, list):
        raise ConfigError("analysis.log_files must be a list of non-empty paths")

    log_files: list[Path] = []
    for index, value in enumerate(log_files_value):
        if not isinstance(value, str) or not value.strip() or "\x00" in value:
            raise ConfigError(
                f"analysis.log_files[{index}] must be a non-empty path string"
            )
        log_files.append(Path(value))

    return Config(
        logging_level=level.upper(),
        log_files=tuple(log_files),
        detection=_load_detection_settings(detection_settings),
    )


def _section(data: dict[str, Any], name: str) -> dict[str, Any]:
    """Return a named configuration section, rejecting non-table values."""
    section = data.get(name, {})
    if not isinstance(section, dict):
        raise ConfigError(f"{name} must be a TOML table")
    return section


def _check_keys(data: dict[str, Any], allowed: set[str], section: str) -> None:
    """Reject unknown keys to catch misspelled configuration settings."""
    unknown = data.keys() - allowed
    if unknown:
        names = ", ".join(sorted(unknown))
        raise ConfigError(f"Unknown key(s) in {section}: {names}")


def _load_detection_settings(data: dict[str, Any]) -> DetectionSettings:
    """Validate TOML scalar types and construct detection thresholds."""
    for key, value in data.items():
        if type(value) is not int:
            raise ConfigError(f"detection.{key} must be an integer")
    try:
        return DetectionSettings(**data)
    except ValueError as exc:
        raise ConfigError(f"Invalid detection configuration: {exc}") from exc
