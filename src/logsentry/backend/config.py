"""Environment-backed settings for the central API."""

import os
import secrets
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class BackendSettings:
    """Validated runtime settings, separate from local CLI TOML settings."""

    database_url: str
    secret_key: str
    environment: str = "development"
    dev_registration_enabled: bool = True
    access_token_ttl_minutes: int = 60
    collector_online_seconds: int = 180
    max_batch_size: int = 500
    outbox_batch_size: int = 100
    outbox_max_pending: int = 100_000
    delivery_timeout_seconds: float = 5.0
    delivery_retry_max_seconds: int = 300

    def __post_init__(self) -> None:
        """Reject unsafe or incoherent deployment settings."""
        if self.environment not in {"development", "test", "production"}:
            raise ValueError("environment must be development, test, or production")
        if not self.database_url:
            raise ValueError("LOGSENTRY_DATABASE_URL is required")
        if self.environment == "production":
            if not self.database_url.startswith(("postgresql://", "postgresql+")):
                raise ValueError("production requires a PostgreSQL database URL")
            if len(self.secret_key.encode()) < 32:
                raise ValueError(
                    "production LOGSENTRY_SECRET_KEY must contain at least 32 bytes"
                )
            if self.dev_registration_enabled:
                raise ValueError(
                    "development registration must be disabled in production"
                )
        for name in (
            "access_token_ttl_minutes",
            "collector_online_seconds",
            "max_batch_size",
            "outbox_batch_size",
            "outbox_max_pending",
            "delivery_retry_max_seconds",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.delivery_timeout_seconds <= 0:
            raise ValueError("delivery_timeout_seconds must be positive")

    @classmethod
    def from_env(cls) -> "BackendSettings":
        """Build settings from environment variables without logging secrets."""
        environment = os.getenv("LOGSENTRY_ENVIRONMENT", "development").lower()
        database_url = os.getenv("LOGSENTRY_DATABASE_URL")
        if database_url is None and environment in {"development", "test"}:
            database_url = "sqlite:///./logsentry-dev.db"
        secret_key = os.getenv("LOGSENTRY_SECRET_KEY")
        if secret_key is None and environment in {"development", "test"}:
            secret_key = secrets.token_urlsafe(48)
        default_dev_registration = environment == "development"
        return cls(
            database_url=database_url or "",
            secret_key=secret_key or "",
            environment=environment,
            dev_registration_enabled=_read_bool(
                "LOGSENTRY_DEV_REGISTRATION_ENABLED", default_dev_registration
            ),
            access_token_ttl_minutes=_read_int(
                "LOGSENTRY_ACCESS_TOKEN_TTL_MINUTES", 60
            ),
            collector_online_seconds=_read_int(
                "LOGSENTRY_COLLECTOR_ONLINE_SECONDS", 180
            ),
            max_batch_size=_read_int("LOGSENTRY_MAX_BATCH_SIZE", 500),
            outbox_batch_size=_read_int("LOGSENTRY_OUTBOX_BATCH_SIZE", 100),
            outbox_max_pending=_read_int("LOGSENTRY_OUTBOX_MAX_PENDING", 100_000),
            delivery_timeout_seconds=float(
                os.getenv("LOGSENTRY_DELIVERY_TIMEOUT_SECONDS", "5")
            ),
            delivery_retry_max_seconds=_read_int(
                "LOGSENTRY_DELIVERY_RETRY_MAX_SECONDS", 300
            ),
        )


def _read_bool(name: str, default: bool) -> bool:
    """Parse common environment boolean spellings explicitly."""
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean")


def _read_int(name: str, default: int) -> int:
    """Parse an integer setting and provide a useful configuration error."""
    try:
        return int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
