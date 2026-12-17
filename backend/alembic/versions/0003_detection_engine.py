"""Add detections, detection_events, and detection_decisions tables.

Revision ID: 0003_detection_engine
Revises: 0002_ingestion_engine
Create Date: 2026-12-17 02:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_detection_engine"
down_revision: str | None = "0002_ingestion_engine"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB_COMPAT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "detections",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("detection_id", sa.String(length=40), nullable=False),
        sa.Column(
            "rule_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("detection_rules.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("rule_code", sa.String(length=48), nullable=False),
        sa.Column("rule_name", sa.String(length=160), nullable=False),
        sa.Column("mitre_tactic", sa.String(length=64), nullable=False),
        sa.Column("mitre_technique", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("recommended_steps", JSONB_COMPAT, nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Numeric(precision=4, scale=3), nullable=False),
        sa.Column("risk_score", sa.Numeric(precision=5, scale=2), nullable=False),
        sa.Column("risk_breakdown", JSONB_COMPAT, nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("is_weak_indicator", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("correlation_usernames", JSONB_COMPAT, nullable=False),
        sa.Column("correlation_source_ips", JSONB_COMPAT, nullable=False),
        sa.Column("correlation_hostnames", JSONB_COMPAT, nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("evidence_event_ids", JSONB_COMPAT, nullable=False),
        sa.Column("dedupe_key", sa.String(length=64), nullable=False),
        sa.Column("analyst_note", sa.Text(), nullable=True),
        sa.Column(
            "triaged_by_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("triaged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_detections_detection_id", "detections", ["detection_id"], unique=True)
    op.create_index("ix_detections_rule_code", "detections", ["rule_code"])
    op.create_index("ix_detections_detected_at", "detections", ["detected_at"])
    op.create_index("ix_detections_severity", "detections", ["severity"])
    op.create_index("ix_detections_status", "detections", ["status"])
    op.create_index("ix_detections_dedupe_key", "detections", ["dedupe_key"], unique=True)
    op.create_index("ix_detections_status_severity", "detections", ["status", "severity"])
    op.create_index("ix_detections_risk_detected", "detections", ["risk_score", "detected_at"])

    op.create_table(
        "detection_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "detection_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("detections.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "security_event_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("security_events.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("role", sa.String(length=24), nullable=False),
        sa.UniqueConstraint("detection_id", "security_event_id", name="uq_detection_event"),
    )
    op.create_index("ix_detection_events_detection_id", "detection_events", ["detection_id"])
    op.create_index(
        "ix_detection_events_security_event_id", "detection_events", ["security_event_id"]
    )

    op.create_table(
        "detection_decisions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "detection_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("detections.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "analyst_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("previous_status", sa.String(length=32), nullable=False),
        sa.Column("new_status", sa.String(length=32), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_detection_decisions_detection_id", "detection_decisions", ["detection_id"]
    )


def downgrade() -> None:
    op.drop_table("detection_decisions")
    op.drop_table("detection_events")
    op.drop_table("detections")
