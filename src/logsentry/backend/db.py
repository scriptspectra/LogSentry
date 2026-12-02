"""SQLAlchemy engine and session construction."""

from collections.abc import Iterator

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from logsentry.backend.config import BackendSettings


def normalize_database_url(url: str) -> str:
    """Ensure PostgreSQL URLs use the installed psycopg v3 SQLAlchemy driver."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def make_engine(settings: BackendSettings) -> Engine:
    """Create a pre-ping SQLAlchemy engine for PostgreSQL or test SQLite."""
    normalized_url = normalize_database_url(settings.database_url)
    connect_args = (
        {"check_same_thread": False} if normalized_url.startswith("sqlite") else {}
    )
    engine = create_engine(
        normalized_url,
        pool_pre_ping=True,
        connect_args=connect_args,
    )
    if normalized_url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def enable_foreign_keys(dbapi_connection, connection_record) -> None:
            del connection_record
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a session factory with explicit transaction ownership."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def session_dependency(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Yield and always close one request-scoped database session."""
    session = factory()
    try:
        yield session
    finally:
        session.close()
