"""Workspace user registration and token routes."""

import re
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from logsentry.backend.dependencies import get_current_user, get_session
from logsentry.backend.models import AuditRecord, User, Workspace, WorkspaceMembership
from logsentry.backend.schemas import (
    DevelopmentRegistrationResponse,
    LoginRequest,
    TokenResponse,
    UserRead,
    UserRegistrationRequest,
    WorkspaceRead,
)
from logsentry.backend.security import hash_password, issue_user_token, verify_password

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


def _create_user_and_workspace(
    payload: UserRegistrationRequest,
    request: Request,
    session: Session,
    *,
    audit_action: str,
) -> DevelopmentRegistrationResponse:
    """Create a user, an owned workspace, and an initial bearer token."""
    settings = request.app.state.settings
    slug_prefix = re.sub(r"[^a-z0-9]+", "-", payload.workspace_name.lower()).strip("-")
    slug = f"{slug_prefix[:150] or 'workspace'}-{secrets.token_hex(4)}"
    user = User(email=payload.email, password_hash=hash_password(payload.password))
    workspace = Workspace(name=payload.workspace_name, slug=slug)
    session.add_all([user, workspace])
    try:
        session.flush()
        session.add(
            WorkspaceMembership(
                user_id=user.id, workspace_id=workspace.id, role="owner"
            )
        )
        session.add(
            AuditRecord(
                workspace_id=workspace.id,
                actor_user_id=user.id,
                action=audit_action,
                resource_type="workspace",
                resource_id=str(workspace.id),
                details={"email": user.email},
            )
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=409, detail="A user with this email already exists"
        ) from exc

    return DevelopmentRegistrationResponse(
        user=UserRead.model_validate(user),
        workspace=WorkspaceRead.model_validate(workspace),
        access_token=issue_user_token(user.id, settings),
        expires_in=settings.access_token_ttl_minutes * 60,
    )


@router.post(
    "/dev/register",
    response_model=DevelopmentRegistrationResponse,
    status_code=status.HTTP_201_CREATED,
)
def development_register(
    payload: UserRegistrationRequest,
    request: Request,
    session: Session = Depends(get_session),
) -> DevelopmentRegistrationResponse:
    """Create an initial workspace only when development registration is enabled."""
    settings = request.app.state.settings
    if not settings.dev_registration_enabled:
        raise HTTPException(status_code=404, detail="Not found")
    return _create_user_and_workspace(
        payload,
        request,
        session,
        audit_action="workspace.development_registered",
    )


@router.post(
    "/register",
    response_model=DevelopmentRegistrationResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_account(
    payload: UserRegistrationRequest,
    request: Request,
    session: Session = Depends(get_session),
) -> DevelopmentRegistrationResponse:
    """Create a user and workspace when self-service registration is enabled."""
    settings = request.app.state.settings
    if not (settings.public_registration_enabled or settings.dev_registration_enabled):
        raise HTTPException(status_code=404, detail="Not found")
    return _create_user_and_workspace(
        payload,
        request,
        session,
        audit_action="workspace.registered",
    )


@router.get("/workspaces", response_model=list[WorkspaceRead])
def list_user_workspaces(
    session: Session = Depends(get_session),
    user: User = Depends(get_current_user),
) -> list[WorkspaceRead]:
    """Return workspaces the authenticated user belongs to."""
    rows = session.scalars(
        select(Workspace)
        .join(WorkspaceMembership, WorkspaceMembership.workspace_id == Workspace.id)
        .where(WorkspaceMembership.user_id == user.id)
        .order_by(Workspace.created_at.asc())
    ).all()
    return [WorkspaceRead.model_validate(row) for row in rows]


@router.post("/token", response_model=TokenResponse)
def create_token(
    payload: LoginRequest,
    request: Request,
    session: Session = Depends(get_session),
) -> TokenResponse:
    """Exchange workspace credentials for a short-lived signed bearer token."""
    user = session.scalar(select(User).where(User.email == payload.email.lower()))
    if (
        user is None
        or not user.is_active
        or not verify_password(payload.password, user.password_hash)
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    settings = request.app.state.settings
    return TokenResponse(
        access_token=issue_user_token(user.id, settings),
        expires_in=settings.access_token_ttl_minutes * 60,
    )
