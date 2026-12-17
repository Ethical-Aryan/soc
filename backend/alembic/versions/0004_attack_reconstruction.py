"""Add reconstruction fields on incidents/incident_events and event_correlations table.

Revision ID: 0004_attack_reconstruction
Revises: 0003_detection_engine
Create Date: 2026-12-17 03:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_attack_reconstruction"
down_revision: str | None = "0003_detection_engine"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_COMPAT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.add_column(
        "incidents",
        sa.Column("affected_resources", JSONB_COMPAT, nullable=False, server_default="[]"),
    )
    op.add_column(
        "incidents",
        sa.Column("observed_stages", JSONB_COMPAT, nullable=False, server_default="[]"),
    )
    op.add_column(
        "incidents",
        sa.Column("mitre_mappings", JSONB_COMPAT, nullable=False, server_default="[]"),
    )
    op.add_column(
        "incidents",
        sa.Column("missing_evidence", JSONB_COMPAT, nullable=False, server_default="[]"),
    )
    op.add_column(
        "incidents",
        sa.Column("uncertain_links_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "incidents",
        sa.Column("epistemic_summary", JSONB_COMPAT, nullable=False, server_default="{}"),
    )
    op.add_column(
        "incidents",
        sa.Column("reconstruction_fingerprint", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_incidents_reconstruction_fingerprint",
        "incidents",
        ["reconstruction_fingerprint"],
        unique=True,
    )

    op.add_column(
        "incident_events",
        sa.Column(
            "classification",
            sa.String(length=32),
            nullable=False,
            server_default="confirmed_observation",
        ),
    )
    op.add_column(
        "incident_events",
        sa.Column("attack_stage", sa.String(length=48), nullable=True),
    )
    op.add_column(
        "incident_events",
        sa.Column("detection_rule_code", sa.String(length=48), nullable=True),
    )
    op.add_column(
        "incident_events",
        sa.Column("mitre_technique", sa.String(length=32), nullable=True),
    )
    op.add_column(
        "incident_events",
        sa.Column("evidence_reference", sa.String(length=255), nullable=False, server_default=""),
    )
    op.add_column(
        "incident_events",
        sa.Column("resource", sa.String(length=512), nullable=True),
    )
    op.add_column(
        "incident_events",
        sa.Column("notes", sa.Text(), nullable=True),
    )

    op.create_table(
        "event_correlations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "incident_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "source_event_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("security_events.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_event_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("security_events.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("correlation_type", sa.String(length=32), nullable=False),
        sa.Column("shared_key", sa.String(length=255), nullable=False),
        sa.Column("confidence", sa.Numeric(precision=4, scale=3), nullable=False),
        sa.Column("time_delta_seconds", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_uncertain", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "incident_id",
            "source_event_id",
            "target_event_id",
            "correlation_type",
            name="uq_event_correlation_edge",
        ),
    )
    op.create_index("ix_event_correlations_incident_id", "event_correlations", ["incident_id"])


def downgrade() -> None:
    op.drop_table("event_correlations")
    for col in (
        "notes",
        "resource",
        "evidence_reference",
        "mitre_technique",
        "detection_rule_code",
        "attack_stage",
        "classification",
    ):
        op.drop_column("incident_events", col)
    op.drop_index("ix_incidents_reconstruction_fingerprint", table_name="incidents")
    for col in (
        "reconstruction_fingerprint",
        "epistemic_summary",
        "uncertain_links_count",
        "missing_evidence",
        "mitre_mappings",
        "observed_stages",
        "affected_resources",
    ):
        op.drop_column("incidents", col)
