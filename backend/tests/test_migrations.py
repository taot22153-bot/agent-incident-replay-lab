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
        "alembic_version",
        "bundle_rejections",
        "evidence_events",
        "incident_bundles",
        "incident_reconstructions",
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
    with create_engine(database_url).connect() as connection:
        trigger_names = set(
            connection.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            ).scalars()
        )
    assert trigger_names == {
        "prevent_evidence_event_deletes",
        "prevent_evidence_event_updates",
        "prevent_incident_reconstruction_deletes",
        "prevent_incident_reconstruction_updates",
    }
