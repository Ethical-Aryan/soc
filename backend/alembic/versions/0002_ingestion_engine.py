"""Add ingestion engine counters, standard event fields, and ingestion_errors table.

Revision ID: 0002_ingestion_engine
Revises: 0001_initial_schema
Create Date: 2026-12-17 01:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_ingestion_engine"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_COMPAT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "log_files",
        sa.Column("log_category", sa.String(length=32), nullable=False, server_default="auto"),
    )
    op.add_column(
        "log_files",
        sa.Column("total_records", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "log_files",
        sa.Column("valid_records", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "log_files",
        sa.Column("invalid_records", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "log_files",
        sa.Column("duplicate_records", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "log_files",
        sa.Column("csv_injection_warnings", sa.Integer(), nullable=False, server_default="0"),
    )

    op.add_column(
        "security_events",
        sa.Column("event_id", sa.String(length=40), nullable=True),
    )
    op.add_column(
        "security_events",
        sa.Column(
            "event_type", sa.String(length=48), nullable=False, server_default="linux_system"
        ),
    )
    op.add_column(
        "security_events",
        sa.Column("status", sa.String(length=16), nullable=False, server_default="unknown"),
    )
    op.add_column(
        "security_events",
        sa.Column("source_file", sa.String(length=255), nullable=False, server_default="unknown"),
    )
    op.add_column(
        "security_events",
        sa.Column("missing_fields", JSONB_COMPAT, nullable=False, server_default="[]"),
    )
    op.execute(
        "UPDATE security_events SET event_id = 'VG-EVT-' || UPPER(SUBSTR(REPLACE(CAST(id AS TEXT), '-', ''), 1, 16)) WHERE event_id IS NULL"
    )
    with op.batch_alter_table("security_events") as batch_op:
        batch_op.alter_column("event_id", existing_type=sa.String(length=40), nullable=False)
    op.create_index("ix_security_events_event_id", "security_events", ["event_id"], unique=True)
    op.create_index("ix_security_events_event_type", "security_events", ["event_type"])
    op.create_index("ix_security_events_status", "security_events", ["status"])

    op.create_table(
        "ingestion_errors",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "log_file_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("log_files.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("record_number", sa.Integer(), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=False),
        sa.Column("raw_record", sa.Text(), nullable=False),
        sa.Column("missing_fields", JSONB_COMPAT, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_ingestion_errors_log_record", "ingestion_errors", ["log_file_id", "record_number"]
    )


def downgrade() -> None:
    op.drop_table("ingestion_errors")
    op.drop_index("ix_security_events_status", table_name="security_events")
    op.drop_index("ix_security_events_event_type", table_name="security_events")
    op.drop_index("ix_security_events_event_id", table_name="security_events")
    op.drop_column("security_events", "missing_fields")
    op.drop_column("security_events", "source_file")
    op.drop_column("security_events", "status")
    op.drop_column("security_events", "event_type")
    op.drop_column("security_events", "event_id")
    op.drop_column("log_files", "csv_injection_warnings")
    op.drop_column("log_files", "duplicate_records")
    op.drop_column("log_files", "invalid_records")
    op.drop_column("log_files", "valid_records")
    op.drop_column("log_files", "total_records")
    op.drop_column("log_files", "log_category")
