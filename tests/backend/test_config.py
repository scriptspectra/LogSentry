"""Backend deployment configuration safeguards."""

import pytest

from logsentry.backend.config import BackendSettings


def test_production_settings_reject_wildcard_cors_origin() -> None:
    with pytest.raises(ValueError, match="must not contain a wildcard"):
        BackendSettings(
            database_url="postgresql+psycopg://user:password@localhost/logsentry",
            secret_key="production-signing-secret-with-at-least-32-bytes",
            environment="production",
            dev_registration_enabled=False,
            cors_origins=("*",),
        )
