"""Create admitted Incident Bundle and safe rejection records."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0001_bundle_admission"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "incident_bundles",
        sa.Column("bundle_id", sa.String(length=200), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("original_task", sa.Text(), nullable=False),
        sa.Column("bundle_digest", sa.String(length=64), nullable=False),
        sa.Column("canonical_bundle_json", sa.Text(), nullable=False),
        sa.Column("admitted_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("bundle_id"),
    )
    op.create_index(
        "ix_incident_bundles_bundle_digest",
        "incident_bundles",
        ["bundle_digest"],
        unique=True,
    )
    op.create_table(
        "bundle_rejections",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("reason_codes_json", sa.Text(), nullable=False),
        sa.Column("rejected_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_bundle_rejections_payload_sha256",
        "bundle_rejections",
        ["payload_sha256"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_bundle_rejections_payload_sha256", table_name="bundle_rejections")
    op.drop_table("bundle_rejections")
    op.drop_index("ix_incident_bundles_bundle_digest", table_name="incident_bundles")
    op.drop_table("incident_bundles")
