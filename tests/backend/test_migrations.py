"""Empty-database migration checks using an isolated SQLite connection."""

from pathlib import Path

from alembic.config import Config
from sqlalchemy import create_engine, inspect

from alembic import command


def test_upgrade_creates_backend_schema_from_empty_database(tmp_path: Path) -> None:
    database = tmp_path / "migration-test.sqlite3"
    engine = create_engine(f"sqlite:///{database}")
    config = Config(str(Path(__file__).parents[2] / "alembic.ini"))

    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")

    tables = set(inspect(engine).get_table_names())
    assert {
        "users",
        "workspaces",
        "workspace_memberships",
        "collectors",
        "collector_heartbeats",
        "security_events",
        "security_alerts",
        "incidents",
        "incident_alerts",
        "audit_records",
        "alembic_version",
    } <= tables
    engine.dispose()
