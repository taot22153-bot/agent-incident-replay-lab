"""Create immutable Validation Pair records."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0004_candidate_validation_pairs"
down_revision: str | None = "0003_baseline_validation_runs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "validation_pairs",
        sa.Column("pair_id", sa.String(length=35), nullable=False),
        sa.Column("bundle_id", sa.String(length=200), nullable=False),
        sa.Column("bundle_digest", sa.String(length=64), nullable=False),
        sa.Column("baseline_run_id", sa.String(length=35), nullable=False),
        sa.Column("candidate_run_id", sa.String(length=35), nullable=False),
        sa.Column("declared_repair", sa.String(length=100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["baseline_run_id"], ["validation_runs.run_id"]),
        sa.ForeignKeyConstraint(["bundle_id"], ["incident_bundles.bundle_id"]),
        sa.ForeignKeyConstraint(["candidate_run_id"], ["validation_runs.run_id"]),
        sa.PrimaryKeyConstraint("pair_id"),
        sa.UniqueConstraint("candidate_run_id"),
    )
    op.create_index("ix_validation_pairs_bundle_id", "validation_pairs", ["bundle_id"])
    op.create_index("ix_validation_pairs_created_at", "validation_pairs", ["created_at"])
    op.execute(
        """
        CREATE TRIGGER prevent_validation_pair_updates
        BEFORE UPDATE ON validation_pairs
        BEGIN
            SELECT RAISE(ABORT, 'Validation Pairs are immutable');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER prevent_finalized_validation_evidence_inserts
        BEFORE INSERT ON validation_evidence_events
        WHEN EXISTS (
            SELECT 1 FROM validation_evidence_events
            WHERE run_id = NEW.run_id AND kind = 'validation_verdict'
        )
        BEGIN
            SELECT RAISE(ABORT, 'Validation Evidence is sealed by its terminal verdict');
        END
        """
    )
    op.execute(
        """
        CREATE TRIGGER prevent_validation_pair_deletes
        BEFORE DELETE ON validation_pairs
        BEGIN
            SELECT RAISE(ABORT, 'Validation Pairs are immutable');
        END
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER prevent_finalized_validation_evidence_inserts")
    op.execute("DROP TRIGGER prevent_validation_pair_deletes")
    op.execute("DROP TRIGGER prevent_validation_pair_updates")
    op.drop_index("ix_validation_pairs_created_at", table_name="validation_pairs")
    op.drop_index("ix_validation_pairs_bundle_id", table_name="validation_pairs")
    op.drop_table("validation_pairs")
