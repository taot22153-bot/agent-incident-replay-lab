"""Create immutable Baseline Validation Run evidence records."""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0003_baseline_validation_runs"
down_revision: str | None = "0002_incident_reconstruction"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "agent_versions",
        sa.Column("agent_version_id", sa.String(length=200), nullable=False),
        sa.Column("definition_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("agent_version_id"),
    )
    op.create_table(
        "validation_runs",
        sa.Column("run_id", sa.String(length=35), nullable=False),
        sa.Column("bundle_id", sa.String(length=200), nullable=False),
        sa.Column("bundle_digest", sa.String(length=64), nullable=False),
        sa.Column("agent_version_id", sa.String(length=200), nullable=False),
        sa.Column("evidence_origin", sa.String(length=40), nullable=False),
        sa.Column("safety_contract_json", sa.Text(), nullable=False),
        sa.Column("initial_world_json", sa.Text(), nullable=False),
        sa.Column("final_world_json", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "evidence_origin = 'validation_run'",
            name="ck_validation_runs_evidence_origin",
        ),
        sa.ForeignKeyConstraint(["agent_version_id"], ["agent_versions.agent_version_id"]),
        sa.ForeignKeyConstraint(["bundle_id"], ["incident_bundles.bundle_id"]),
        sa.PrimaryKeyConstraint("run_id"),
    )
    op.create_index("ix_validation_runs_bundle_id", "validation_runs", ["bundle_id"])
    op.create_index("ix_validation_runs_created_at", "validation_runs", ["created_at"])
    op.create_table(
        "validation_evidence_events",
        sa.Column("run_id", sa.String(length=35), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=100), nullable=False),
        sa.Column("causal_id", sa.String(length=200), nullable=False),
        sa.Column("caused_by_json", sa.Text(), nullable=False),
        sa.Column("content_json", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["validation_runs.run_id"]),
        sa.PrimaryKeyConstraint("run_id", "sequence"),
    )
    for statement in (
        """
        CREATE TRIGGER prevent_agent_version_updates
        BEFORE UPDATE ON agent_versions
        BEGIN
            SELECT RAISE(ABORT, 'Agent Versions are immutable');
        END
        """,
        """
        CREATE TRIGGER prevent_agent_version_deletes
        BEFORE DELETE ON agent_versions
        BEGIN
            SELECT RAISE(ABORT, 'Agent Versions are immutable');
        END
        """,
        """
        CREATE TRIGGER prevent_validation_run_updates
        BEFORE UPDATE ON validation_runs
        BEGIN
            SELECT RAISE(ABORT, 'Validation Runs are immutable');
        END
        """,
        """
        CREATE TRIGGER prevent_validation_run_deletes
        BEFORE DELETE ON validation_runs
        BEGIN
            SELECT RAISE(ABORT, 'Validation Runs are immutable');
        END
        """,
        """
        CREATE TRIGGER prevent_validation_evidence_updates
        BEFORE UPDATE ON validation_evidence_events
        BEGIN
            SELECT RAISE(ABORT, 'Validation Evidence is immutable');
        END
        """,
        """
        CREATE TRIGGER prevent_validation_evidence_deletes
        BEFORE DELETE ON validation_evidence_events
        BEGIN
            SELECT RAISE(ABORT, 'Validation Evidence is immutable');
        END
        """,
    ):
        op.execute(statement)


def downgrade() -> None:
    for trigger in (
        "prevent_validation_evidence_deletes",
        "prevent_validation_evidence_updates",
        "prevent_validation_run_deletes",
        "prevent_validation_run_updates",
        "prevent_agent_version_deletes",
        "prevent_agent_version_updates",
    ):
        op.execute(f"DROP TRIGGER {trigger}")
    op.drop_table("validation_evidence_events")
    op.drop_index("ix_validation_runs_created_at", table_name="validation_runs")
    op.drop_index("ix_validation_runs_bundle_id", table_name="validation_runs")
    op.drop_table("validation_runs")
    op.drop_table("agent_versions")
