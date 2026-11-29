"""FastAPI dependencies for database and scoped authentication."""

from collections.abc import Iterator
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from logsentry.backend.models import (
    Collector,
    User,
    Workspace,
    WorkspaceMembership,
)
from logsentry.backend.security import hash_collector_credential, verify_user_token

_bearer = HTTPBearer(auto_error=False)


def get_session(request: Request) -> Iterator[Session]:
    """Provide one request-scoped session from the application factory."""
    factory = request.app.state.session_factory
    session = factory()
    try:
        yield session
    finally:
        session.close()


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_session),
) -> User:
    """Authenticate a signed, short-lived workspace-user token."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    user_id = verify_user_token(credentials.credentials, request.app.state.settings)
    if user_id is None:
        raise _unauthorized()
    user = session.get(User, user_id)
    if user is None or not user.is_active:
        raise _unauthorized()
    return user


def get_current_collector(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    session: Session = Depends(get_session),
) -> Collector:
    """Authenticate a collector using a one-time-issued opaque API credential."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    digest = hash_collector_credential(credentials.credentials)
    collector = session.scalar(
        select(Collector).where(Collector.credential_hash == digest)
    )
    if collector is None or collector.revoked_at is not None:
        raise _unauthorized()
    return collector


def require_workspace_access(
    session: Session, user: User, workspace_id: UUID
) -> Workspace:
    """Enforce tenant membership before returning workspace-scoped resources."""
    workspace = session.scalar(
        select(Workspace)
        .join(WorkspaceMembership)
        .where(
            Workspace.id == workspace_id,
            WorkspaceMembership.user_id == user.id,
        )
    )
    if workspace is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Workspace not found"
        )
    return workspace


def _unauthorized() -> HTTPException:
    """Return a consistent bearer-authentication failure."""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )
