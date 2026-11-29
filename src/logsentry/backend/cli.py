"""Backend administration and ASGI server command."""

import argparse
import re
import secrets
import sys
from getpass import getpass
from uuid import UUID

import uvicorn
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from logsentry.backend.config import BackendSettings
from logsentry.backend.db import make_engine, make_session_factory
from logsentry.backend.models import AuditRecord, User, Workspace, WorkspaceMembership
from logsentry.backend.security import hash_password


def build_parser() -> argparse.ArgumentParser:
    """Create backend administration commands."""
    parser = argparse.ArgumentParser(prog="logsentry-api")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the FastAPI ASGI server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    create_user = commands.add_parser(
        "create-user", help="provision a workspace user interactively"
    )
    create_user.add_argument("--email", required=True)
    workspace = create_user.add_mutually_exclusive_group(required=True)
    workspace.add_argument("--workspace-name")
    workspace.add_argument("--workspace-id", type=UUID)
    return parser


def main() -> int:
    """Run the ASGI server or securely prompt for a provisioned user password."""
    args = build_parser().parse_args()
    try:
        settings = BackendSettings.from_env()
        if args.command == "serve":
            uvicorn.run(
                "logsentry.backend.app:app",
                host=args.host,
                port=args.port,
                reload=settings.environment == "development",
            )
            return 0
        return _create_user(
            settings, args.email, args.workspace_name, args.workspace_id
        )
    except (ValueError, OSError) as exc:
        print(f"logsentry-api: {exc}", file=sys.stderr)
        return 2


def _create_user(
    settings: BackendSettings,
    email: str,
    workspace_name: str | None,
    workspace_id: UUID | None,
) -> int:
    """Create a user and membership after the configured Alembic migration."""
    normalized_email = email.strip().lower()
    if normalized_email.count("@") != 1:
        raise ValueError("email must contain one @")
    password = getpass("Password (minimum 12 characters): ")
    confirmation = getpass("Confirm password: ")
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    if password != confirmation:
        raise ValueError("passwords do not match")

    engine = make_engine(settings)
    session = make_session_factory(engine)()
    try:
        if session.scalar(select(User).where(User.email == normalized_email)):
            raise ValueError("user email already exists")
        if workspace_id is not None:
            workspace = session.get(Workspace, workspace_id)
            if workspace is None:
                raise ValueError("workspace ID does not exist")
        else:
            name = workspace_name.strip()
            slug_prefix = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
            workspace = Workspace(
                name=name,
                slug=f"{slug_prefix[:150] or 'workspace'}-{secrets.token_hex(4)}",
            )
            session.add(workspace)
            session.flush()

        user = User(email=normalized_email, password_hash=hash_password(password))
        session.add(user)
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
                action="user.provisioned",
                resource_type="user",
                resource_id=str(user.id),
                details={"email": normalized_email},
            )
        )
        session.commit()
        print(f"Created user {normalized_email} in workspace {workspace.id}")
        return 0
    except IntegrityError as exc:
        session.rollback()
        raise ValueError("user or workspace uniqueness constraint failed") from exc
    finally:
        session.close()
        engine.dispose()
