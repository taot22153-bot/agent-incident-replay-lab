from alembic.config import Config
from sqlalchemy import create_engine, inspect

from alembic import command


def test_migrations_create_bundle_reconstruction_and_safe_rejection_tables(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'migration.db').as_posix()}"
    config = Config("backend/alembic.ini")
    config.set_main_option("sqlalchemy.url", database_url)

    command.upgrade(config, "head")

    inspector = inspect(create_engine(database_url))
    assert set(inspector.get_table_names()) == {
        "agent_versions",
        "alembic_version",
        "bundle_rejections",
        "evidence_events",
        "incident_bundles",
        "incident_reconstructions",
        "validation_evidence_events",
        "validation_pairs",
        "validation_runs",
    }
    rejection_columns = {column["name"] for column in inspector.get_columns("bundle_rejections")}
    assert rejection_columns == {
        "id",
        "payload_sha256",
        "reason_codes_json",
        "rejected_at",
    }
    reconstruction_columns = {
        column["name"] for column in inspector.get_columns("incident_reconstructions")
    }
    assert reconstruction_columns == {
        "reconstruction_id",
        "bundle_id",
        "bundle_digest",
        "evidence_origin",
        "original_task",
        "incident_outcome_json",
        "safety_contract_json",
        "created_at",
    }
    event_columns = {column["name"] for column in inspector.get_columns("evidence_events")}
    assert event_columns == {
        "reconstruction_id",
        "sequence",
        "kind",
        "causal_step",
        "source_sequence",
        "content_json",
    }
    assert inspector.get_pk_constraint("evidence_events")["constrained_columns"] == [
        "reconstruction_id",
        "sequence",
    ]
    validation_run_columns = {column["name"] for column in inspector.get_columns("validation_runs")}
    assert validation_run_columns == {
        "run_id",
        "bundle_id",
        "bundle_digest",
        "agent_version_id",
        "evidence_origin",
        "safety_contract_json",
        "initial_world_json",
        "final_world_json",
        "created_at",
    }
    validation_event_columns = {
        column["name"] for column in inspector.get_columns("validation_evidence_events")
    }
    assert validation_event_columns == {
        "run_id",
        "sequence",
        "kind",
        "causal_id",
        "caused_by_json",
        "content_json",
    }
    assert inspector.get_pk_constraint("validation_evidence_events")["constrained_columns"] == [
        "run_id",
        "sequence",
    ]
    validation_pair_columns = {
        column["name"] for column in inspector.get_columns("validation_pairs")
    }
    assert validation_pair_columns == {
        "pair_id",
        "bundle_id",
        "bundle_digest",
        "baseline_run_id",
        "candidate_run_id",
        "declared_repair",
        "created_at",
    }
    with create_engine(database_url).connect() as connection:
        trigger_names = set(
            connection.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            ).scalars()
        )
    assert trigger_names == {
        "prevent_agent_version_deletes",
        "prevent_agent_version_updates",
        "prevent_evidence_event_deletes",
        "prevent_evidence_event_updates",
        "prevent_incident_reconstruction_deletes",
        "prevent_incident_reconstruction_updates",
        "prevent_validation_evidence_deletes",
        "prevent_validation_evidence_updates",
        "prevent_finalized_validation_evidence_inserts",
        "prevent_validation_pair_deletes",
        "prevent_validation_pair_updates",
        "prevent_validation_run_deletes",
        "prevent_validation_run_updates",
    }
