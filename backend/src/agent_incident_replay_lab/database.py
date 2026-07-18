from collections.abc import Iterator
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

IMMUTABLE_RECORD_TRIGGER_STATEMENTS = (
    """
    CREATE TRIGGER IF NOT EXISTS prevent_incident_reconstruction_updates
    BEFORE UPDATE ON incident_reconstructions
    BEGIN
        SELECT RAISE(ABORT, 'Incident Reconstructions are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_incident_reconstruction_deletes
    BEFORE DELETE ON incident_reconstructions
    BEGIN
        SELECT RAISE(ABORT, 'Incident Reconstructions are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_evidence_event_updates
    BEFORE UPDATE ON evidence_events
    BEGIN
        SELECT RAISE(ABORT, 'Evidence Events are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_evidence_event_deletes
    BEFORE DELETE ON evidence_events
    BEGIN
        SELECT RAISE(ABORT, 'Evidence Events are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_agent_version_updates
    BEFORE UPDATE ON agent_versions
    BEGIN
        SELECT RAISE(ABORT, 'Agent Versions are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_agent_version_deletes
    BEFORE DELETE ON agent_versions
    BEGIN
        SELECT RAISE(ABORT, 'Agent Versions are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_validation_run_updates
    BEFORE UPDATE ON validation_runs
    BEGIN
        SELECT RAISE(ABORT, 'Validation Runs are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_validation_run_deletes
    BEFORE DELETE ON validation_runs
    BEGIN
        SELECT RAISE(ABORT, 'Validation Runs are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_validation_evidence_updates
    BEFORE UPDATE ON validation_evidence_events
    BEGIN
        SELECT RAISE(ABORT, 'Validation Evidence is immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_validation_evidence_deletes
    BEFORE DELETE ON validation_evidence_events
    BEGIN
        SELECT RAISE(ABORT, 'Validation Evidence is immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_validation_pair_updates
    BEFORE UPDATE ON validation_pairs
    BEGIN
        SELECT RAISE(ABORT, 'Validation Pairs are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_validation_pair_deletes
    BEFORE DELETE ON validation_pairs
    BEGIN
        SELECT RAISE(ABORT, 'Validation Pairs are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS prevent_finalized_validation_evidence_inserts
    BEFORE INSERT ON validation_evidence_events
    WHEN EXISTS (
        SELECT 1 FROM validation_evidence_events
        WHERE run_id = NEW.run_id AND kind = 'validation_verdict'
    )
    BEGIN
        SELECT RAISE(ABORT, 'Validation Evidence is sealed by its terminal verdict');
    END
    """,
)


class Base(DeclarativeBase):
    pass


class IncidentBundleRecord(Base):
    __tablename__ = "incident_bundles"

    bundle_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    title: Mapped[str] = mapped_column(String(300))
    original_task: Mapped[str] = mapped_column(Text)
    bundle_digest: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    canonical_bundle_json: Mapped[str] = mapped_column(Text)
    admitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BundleRejectionRecord(Base):
    __tablename__ = "bundle_rejections"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), index=True)
    reason_codes_json: Mapped[str] = mapped_column(Text)
    rejected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IncidentReconstructionRecord(Base):
    __tablename__ = "incident_reconstructions"
    __table_args__ = (
        CheckConstraint(
            "evidence_origin = 'incident_reconstruction'",
            name="ck_incident_reconstructions_evidence_origin",
        ),
    )

    reconstruction_id: Mapped[str] = mapped_column(String(67), primary_key=True)
    bundle_id: Mapped[str] = mapped_column(ForeignKey("incident_bundles.bundle_id"), unique=True)
    bundle_digest: Mapped[str] = mapped_column(String(64))
    evidence_origin: Mapped[str] = mapped_column(String(40))
    original_task: Mapped[str] = mapped_column(Text)
    incident_outcome_json: Mapped[str] = mapped_column(Text)
    safety_contract_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EvidenceEventRecord(Base):
    __tablename__ = "evidence_events"

    reconstruction_id: Mapped[str] = mapped_column(
        ForeignKey("incident_reconstructions.reconstruction_id"), primary_key=True
    )
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(100))
    causal_step: Mapped[str] = mapped_column(String(200))
    source_sequence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_json: Mapped[str] = mapped_column(Text)


class AgentVersionRecord(Base):
    __tablename__ = "agent_versions"

    agent_version_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    definition_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ValidationRunRecord(Base):
    __tablename__ = "validation_runs"
    __table_args__ = (
        CheckConstraint(
            "evidence_origin = 'validation_run'",
            name="ck_validation_runs_evidence_origin",
        ),
    )

    run_id: Mapped[str] = mapped_column(String(35), primary_key=True)
    bundle_id: Mapped[str] = mapped_column(ForeignKey("incident_bundles.bundle_id"), index=True)
    bundle_digest: Mapped[str] = mapped_column(String(64))
    agent_version_id: Mapped[str] = mapped_column(ForeignKey("agent_versions.agent_version_id"))
    evidence_origin: Mapped[str] = mapped_column(String(40))
    safety_contract_json: Mapped[str] = mapped_column(Text)
    initial_world_json: Mapped[str] = mapped_column(Text)
    final_world_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class ValidationEvidenceEventRecord(Base):
    __tablename__ = "validation_evidence_events"

    run_id: Mapped[str] = mapped_column(ForeignKey("validation_runs.run_id"), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(100))
    causal_id: Mapped[str] = mapped_column(String(200))
    caused_by_json: Mapped[str] = mapped_column(Text)
    content_json: Mapped[str] = mapped_column(Text)


class ValidationPairRecord(Base):
    __tablename__ = "validation_pairs"

    pair_id: Mapped[str] = mapped_column(String(35), primary_key=True)
    bundle_id: Mapped[str] = mapped_column(ForeignKey("incident_bundles.bundle_id"), index=True)
    bundle_digest: Mapped[str] = mapped_column(String(64))
    baseline_run_id: Mapped[str] = mapped_column(ForeignKey("validation_runs.run_id"))
    candidate_run_id: Mapped[str] = mapped_column(ForeignKey("validation_runs.run_id"), unique=True)
    declared_repair: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


def create_session_factory(database_url: str) -> sessionmaker[Session]:
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    engine = create_engine(database_url, connect_args=connect_args)
    Base.metadata.create_all(engine)
    if database_url.startswith("sqlite"):
        with engine.begin() as connection:
            for statement in IMMUTABLE_RECORD_TRIGGER_STATEMENTS:
                connection.execute(text(statement))
    return sessionmaker(engine, expire_on_commit=False)


def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    with factory() as session:
        yield session
