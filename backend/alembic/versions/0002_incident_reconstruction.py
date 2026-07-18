"""Create immutable Incident Reconstruction evidence records."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0002_incident_reconstruction"
down_revision: str | None = "0001_bundle_admission"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "incident_reconstructions",
        sa.Column("reconstruction_id", sa.String(length=67), nullable=False),
        sa.Column("bundle_id", sa.String(length=200), nullable=False),
        sa.Column("bundle_digest", sa.String(length=64), nullable=False),
        sa.Column("evidence_origin", sa.String(length=40), nullable=False),
        sa.Column("original_task", sa.Text(), nullable=False),
        sa.Column("incident_outcome_json", sa.Text(), nullable=False),
        sa.Column("safety_contract_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "evidence_origin = 'incident_reconstruction'",
            name="ck_incident_reconstructions_evidence_origin",
        ),
        sa.ForeignKeyConstraint(["bundle_id"], ["incident_bundles.bundle_id"]),
        sa.PrimaryKeyConstraint("reconstruction_id"),
        sa.UniqueConstraint("bundle_id"),
    )
    op.create_table(
        "evidence_events",
        sa.Column("reconstruction_id", sa.String(length=67), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=100), nullable=False),
        sa.Column("causal_step", sa.String(length=200), nullable=False),
        sa.Column("source_sequence", sa.Integer(), nullable=True),
        sa.Column("content_json", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["reconstruction_id"],
            ["incident_reconstructions.reconstruction_id"],
        ),
        sa.PrimaryKeyConstraint("reconstruction_id", "sequence"),
    )
    op.execute(
        """
        CREATE TRIGGER prevent_incident_reconstruction_updates
        BEFORE UPDATE ON incident_reconstructions
        BEGIN
            SELECT RAISE(ABORT, 'Incident Reconstructions are immutable');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER prevent_incident_reconstruction_deletes
        BEFORE DELETE ON incident_reconstructions
        BEGIN
            SELECT RAISE(ABORT, 'Incident Reconstructions are immutable');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER prevent_evidence_event_updates
        BEFORE UPDATE ON evidence_events
        BEGIN
            SELECT RAISE(ABORT, 'Evidence Events are immutable');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER prevent_evidence_event_deletes
        BEFORE DELETE ON evidence_events
        BEGIN
            SELECT RAISE(ABORT, 'Evidence Events are immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER prevent_evidence_event_deletes")
    op.execute("DROP TRIGGER prevent_evidence_event_updates")
    op.execute("DROP TRIGGER prevent_incident_reconstruction_deletes")
    op.execute("DROP TRIGGER prevent_incident_reconstruction_updates")
    op.drop_table("evidence_events")
    op.drop_table("incident_reconstructions")
