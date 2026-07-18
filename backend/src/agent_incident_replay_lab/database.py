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
