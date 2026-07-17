from alembic.config import Config
from sqlalchemy import create_engine, inspect

from alembic import command


def test_migrations_create_bundle_and_safe_rejection_tables(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'migration.db').as_posix()}"
    config = Config("backend/alembic.ini")
    config.set_main_option("sqlalchemy.url", database_url)

    command.upgrade(config, "head")

    inspector = inspect(create_engine(database_url))
    assert set(inspector.get_table_names()) == {
        "alembic_version",
        "bundle_rejections",
        "incident_bundles",
    }
    rejection_columns = {column["name"] for column in inspector.get_columns("bundle_rejections")}
    assert rejection_columns == {
        "id",
        "payload_sha256",
        "reason_codes_json",
        "rejected_at",
    }
