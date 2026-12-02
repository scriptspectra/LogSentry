"""add collector pairing requests

Revision ID: 9b2f4c1a7e3d
Revises: 30e985aa7b87
Create Date: 2026-12-02 05:30:00.000000

"""

from typing import Sequence, Union

import sqlalchemy as sa
from sqlalchemy import Text
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "9b2f4c1a7e3d"
down_revision: Union[str, Sequence[str], None] = "30e985aa7b87"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create collector_pairing_requests table for two-way consent pairing."""
    op.create_table(
        "collector_pairing_requests",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_code", sa.String(length=16), nullable=False),
        sa.Column("device_code_hash", sa.String(length=64), nullable=False),
        sa.Column("collector_name", sa.String(length=160), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("log_path", sa.Text(), nullable=False),
        sa.Column(
            "scopes_json",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column("local_consent_granted", sa.Boolean(), nullable=False),
        sa.Column("local_consent_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("agent_version", sa.String(length=64), nullable=True),
        sa.Column(
            "metadata_json",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("workspace_id", sa.Uuid(), nullable=True),
        sa.Column("collector_id", sa.Uuid(), nullable=True),
        sa.Column("decided_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("denial_reason", sa.String(length=255), nullable=True),
        sa.Column("sealed_credential", sa.Text(), nullable=True),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["collector_id"], ["collectors.id"], ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(["decided_by_user_id"], ["users.id"]),
        sa.ForeignKeyConstraint(
            ["workspace_id"], ["workspaces.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_collector_pairing_requests_user_code"),
        "collector_pairing_requests",
        ["user_code"],
        unique=True,
    )
    op.create_index(
        op.f("ix_collector_pairing_requests_device_code_hash"),
        "collector_pairing_requests",
        ["device_code_hash"],
        unique=True,
    )
    op.create_index(
        "ix_collector_pairing_status_expires",
        "collector_pairing_requests",
        ["status", "expires_at"],
        unique=False,
    )


def downgrade() -> None:
    """Drop collector_pairing_requests table."""
    op.drop_index(
        "ix_collector_pairing_status_expires",
        table_name="collector_pairing_requests",
    )
    op.drop_index(
        op.f("ix_collector_pairing_requests_device_code_hash"),
        table_name="collector_pairing_requests",
    )
    op.drop_index(
        op.f("ix_collector_pairing_requests_user_code"),
        table_name="collector_pairing_requests",
    )
    op.drop_table("collector_pairing_requests")
