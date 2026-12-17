"""Add workspace isolation columns, ML anomaly fields, incident notes, and token revocation.

Revision ID: 0005_workspace_isolation_and_ml
Revises: 0004_attack_reconstruction
Create Date: 2026-12-17 04:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_workspace_isolation_and_ml"
down_revision: str | None = "0004_attack_reconstruction"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_WS_TABLES = (
    "users",
    "log_files",
    "security_events",
    "detections",
    "incidents",
    "investigation_reports",
    "evidence_records",
    "audit_logs",
)


def upgrade() -> None:
    for tbl in _WS_TABLES:
        op.add_column(
            tbl,
            sa.Column("workspace_id", sa.String(length=64), nullable=False, server_default="default"),
        )
        op.create_index(f"ix_{tbl}_workspace_id", tbl, ["workspace_id"])

    op.add_column(
        "detections",
        sa.Column(
            "detection_source",
            sa.String(length=32),
            nullable=False,
            server_default="deterministic",
        ),
    )
    op.create_index("ix_detections_detection_source", "detections", ["detection_source"])
    op.add_column(
        "detections",
        sa.Column("anomaly_score", sa.Numeric(precision=6, scale=4), nullable=True),
    )

    # Convert global unique indexes on sha256_hash / dedupe_key / reconstruction_fingerprint
    # into workspace-scoped unique constraints so separate workspaces never collide or leak.
    op.drop_index("ix_log_files_sha256_hash", table_name="log_files")
    op.create_index("ix_log_files_sha256_hash", "log_files", ["sha256_hash"], unique=False)
    with op.batch_alter_table("log_files") as batch_op:
        batch_op.create_unique_constraint("uq_log_files_ws_sha256", ["workspace_id", "sha256_hash"])

    op.drop_index("ix_detections_dedupe_key", table_name="detections")
    op.create_index("ix_detections_dedupe_key", "detections", ["dedupe_key"], unique=False)
    with op.batch_alter_table("detections") as batch_op:
        batch_op.create_unique_constraint("uq_detections_ws_dedupe", ["workspace_id", "dedupe_key"])

    op.drop_index("ix_incidents_reconstruction_fingerprint", table_name="incidents")
    op.create_index(
        "ix_incidents_reconstruction_fingerprint",
        "incidents",
        ["reconstruction_fingerprint"],
        unique=False,
    )
    with op.batch_alter_table("incidents") as batch_op:
        batch_op.create_unique_constraint(
            "uq_incidents_ws_fingerprint", ["workspace_id", "reconstruction_fingerprint"]
        )

    op.create_table(
        "incident_notes",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "incident_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("workspace_id", sa.String(length=64), nullable=False, server_default="default"),
        sa.Column(
            "author_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("author_name", sa.String(length=128), nullable=False),
        sa.Column("author_role", sa.String(length=32), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incident_notes_incident_id", "incident_notes", ["incident_id"])
    op.create_index("ix_incident_notes_workspace_id", "incident_notes", ["workspace_id"])

    op.create_table(
        "revoked_tokens",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("jti", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_revoked_tokens_jti", "revoked_tokens", ["jti"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_revoked_tokens_jti", table_name="revoked_tokens")
    op.drop_table("revoked_tokens")
    op.drop_index("ix_incident_notes_workspace_id", table_name="incident_notes")
    op.drop_index("ix_incident_notes_incident_id", table_name="incident_notes")
    op.drop_table("incident_notes")

    with op.batch_alter_table("incidents") as batch_op:
        batch_op.drop_constraint("uq_incidents_ws_fingerprint", type_="unique")
    op.drop_index("ix_incidents_reconstruction_fingerprint", table_name="incidents")
    op.create_index(
        "ix_incidents_reconstruction_fingerprint",
        "incidents",
        ["reconstruction_fingerprint"],
        unique=True,
    )

    with op.batch_alter_table("detections") as batch_op:
        batch_op.drop_constraint("uq_detections_ws_dedupe", type_="unique")
    op.drop_index("ix_detections_dedupe_key", table_name="detections")
    op.create_index("ix_detections_dedupe_key", "detections", ["dedupe_key"], unique=True)

    with op.batch_alter_table("log_files") as batch_op:
        batch_op.drop_constraint("uq_log_files_ws_sha256", type_="unique")
    op.drop_index("ix_log_files_sha256_hash", table_name="log_files")
    op.create_index("ix_log_files_sha256_hash", "log_files", ["sha256_hash"], unique=True)

    op.drop_column("detections", "anomaly_score")
    op.drop_index("ix_detections_detection_source", table_name="detections")
    op.drop_column("detections", "detection_source")

    for tbl in reversed(_WS_TABLES):
        op.drop_index(f"ix_{tbl}_workspace_id", table_name=tbl)
        op.drop_column(tbl, "workspace_id")
