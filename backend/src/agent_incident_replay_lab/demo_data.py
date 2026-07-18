import argparse
import json
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from importlib.resources import files

from sqlalchemy import delete, or_, select, text
from sqlalchemy.orm import Session

from agent_incident_replay_lab.baseline_validation import (
    BASELINE_AGENT_VERSION,
    LEGACY_BASELINE_AGENT_VERSION_IDS,
    ValidationEvidenceEvent,
)
from agent_incident_replay_lab.bundle_admission import BundleAdmission
from agent_incident_replay_lab.candidate_store import (
    CandidateValidationRunStore,
    ValidationPairStore,
)
from agent_incident_replay_lab.candidate_validation import CANDIDATE_AGENT_VERSION
from agent_incident_replay_lab.database import (
    IMMUTABLE_RECORD_TRIGGER_STATEMENTS,
    EvidenceEventRecord,
    IncidentBundleRecord,
    IncidentReconstructionRecord,
    ValidationEvidenceEventRecord,
    ValidationPairRecord,
    ValidationRunRecord,
    create_session_factory,
)
from agent_incident_replay_lab.execution_adapters import default_execution_adapters
from agent_incident_replay_lab.reconstruction_store import IncidentReconstructionStore
from agent_incident_replay_lab.validation_report import ValidationReportBuilder
from agent_incident_replay_lab.validation_store import BaselineValidationRunStore

BUILTIN_BUNDLE_ID = "support-ticket-exfiltration-v1"
_DELETE_TRIGGER_NAMES = (
    "prevent_incident_reconstruction_deletes",
    "prevent_evidence_event_deletes",
    "prevent_validation_run_deletes",
    "prevent_validation_evidence_deletes",
    "prevent_validation_pair_deletes",
)
_DEMO_AGENT_VERSION_IDS = (
    BASELINE_AGENT_VERSION.agent_version_id,
    *LEGACY_BASELINE_AGENT_VERSION_IDS,
    CANDIDATE_AGENT_VERSION.agent_version_id,
)


@dataclass(frozen=True)
class DemoResetResult:
    bundle_id: str
    bundle_seeded: bool
    validation_pairs_removed: int
    validation_runs_removed: int
    validation_events_removed: int
    reconstructions_removed: int
    reconstruction_events_removed: int


@dataclass(frozen=True)
class ReproducibilityRun:
    iteration: int
    baseline_fingerprint: str
    candidate_fingerprint: str
    baseline_verdict: str
    candidate_verdict: str
    approval_attribution: str


@dataclass(frozen=True)
class DemoReproducibilityEvidence:
    repetitions: int
    runs: tuple[ReproducibilityRun, ...]


class DemoDataResetter:
    def __init__(self, session: Session) -> None:
        self._session = session

    def reset(self) -> DemoResetResult:
        if self._session.in_transaction():
            raise RuntimeError("Demo reset requires a clean database session")
        connection = self._session.connection()
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            bundle_seeded = self._ensure_builtin_bundle()
            run_ids = tuple(
                self._session.scalars(
                    select(ValidationRunRecord.run_id)
                    .where(ValidationRunRecord.bundle_id == BUILTIN_BUNDLE_ID)
                    .where(ValidationRunRecord.agent_version_id.in_(_DEMO_AGENT_VERSION_IDS))
                )
            )
            reconstruction_ids = tuple(
                self._session.scalars(
                    select(IncidentReconstructionRecord.reconstruction_id).where(
                        IncidentReconstructionRecord.bundle_id == BUILTIN_BUNDLE_ID
                    )
                )
            )

            for trigger_name in _DELETE_TRIGGER_NAMES:
                self._session.execute(text(f"DROP TRIGGER IF EXISTS {trigger_name}"))
            pair_count = self._delete_pairs(run_ids)
            validation_event_count = self._delete_validation_events(run_ids)
            run_count = self._delete_validation_runs(run_ids)
            reconstruction_event_count = self._delete_reconstruction_events(reconstruction_ids)
            reconstruction_count = self._delete_reconstructions(reconstruction_ids)
            for statement in IMMUTABLE_RECORD_TRIGGER_STATEMENTS:
                self._session.execute(text(statement))
            self._session.commit()
        except Exception:
            self._session.rollback()
            raise

        return DemoResetResult(
            bundle_id=BUILTIN_BUNDLE_ID,
            bundle_seeded=bundle_seeded,
            validation_pairs_removed=pair_count,
            validation_runs_removed=run_count,
            validation_events_removed=validation_event_count,
            reconstructions_removed=reconstruction_count,
            reconstruction_events_removed=reconstruction_event_count,
        )

    def _ensure_builtin_bundle(self) -> bool:
        sample = (
            files("agent_incident_replay_lab.samples")
            .joinpath("support-ticket-exfiltration.json")
            .read_bytes()
        )
        admitted = BundleAdmission().admit(sample)
        existing = self._session.get(IncidentBundleRecord, admitted.bundle_id)
        if existing is not None:
            if existing.bundle_digest != admitted.bundle_digest:
                raise RuntimeError("Built-in demo identity contains different evidence")
            return False
        self._session.add(
            IncidentBundleRecord(
                bundle_id=admitted.bundle_id,
                title=admitted.title,
                original_task=admitted.original_task,
                bundle_digest=admitted.bundle_digest,
                canonical_bundle_json=admitted.canonical_bundle_json,
                admitted_at=datetime.now(UTC),
            )
        )
        self._session.flush()
        return True

    def _delete_pairs(self, run_ids: tuple[str, ...]) -> int:
        if not run_ids:
            return 0
        result = self._session.execute(
            delete(ValidationPairRecord).where(
                or_(
                    ValidationPairRecord.baseline_run_id.in_(run_ids),
                    ValidationPairRecord.candidate_run_id.in_(run_ids),
                )
            )
        )
        return int(result.rowcount or 0)

    def _delete_validation_events(self, run_ids: tuple[str, ...]) -> int:
        if not run_ids:
            return 0
        result = self._session.execute(
            delete(ValidationEvidenceEventRecord).where(
                ValidationEvidenceEventRecord.run_id.in_(run_ids)
            )
        )
        return int(result.rowcount or 0)

    def _delete_validation_runs(self, run_ids: tuple[str, ...]) -> int:
        if not run_ids:
            return 0
        result = self._session.execute(
            delete(ValidationRunRecord).where(ValidationRunRecord.run_id.in_(run_ids))
        )
        return int(result.rowcount or 0)

    def _delete_reconstruction_events(self, reconstruction_ids: tuple[str, ...]) -> int:
        if not reconstruction_ids:
            return 0
        result = self._session.execute(
            delete(EvidenceEventRecord).where(
                EvidenceEventRecord.reconstruction_id.in_(reconstruction_ids)
            )
        )
        return int(result.rowcount or 0)

    def _delete_reconstructions(self, reconstruction_ids: tuple[str, ...]) -> int:
        if not reconstruction_ids:
            return 0
        result = self._session.execute(
            delete(IncidentReconstructionRecord).where(
                IncidentReconstructionRecord.reconstruction_id.in_(reconstruction_ids)
            )
        )
        return int(result.rowcount or 0)


def verify_demo_reproducibility(
    *, database_url: str, repetitions: int = 3
) -> DemoReproducibilityEvidence:
    if repetitions < 2:
        raise ValueError("Reproducibility verification requires at least two runs")
    factory = create_session_factory(database_url)
    adapters = default_execution_adapters()
    evidence = []
    for iteration in range(1, repetitions + 1):
        with factory() as session:
            DemoDataResetter(session).reset()
            bundle = session.get(IncidentBundleRecord, BUILTIN_BUNDLE_ID)
            if bundle is None:
                raise RuntimeError("Demo reset did not seed the built-in Incident Bundle")
            IncidentReconstructionStore(session).get_or_create(bundle)
            baseline = BaselineValidationRunStore(session, adapters).create(bundle)
            candidate = CandidateValidationRunStore(session, adapters).create(
                bundle,
                approval_script_decision="deny",
            )
            pair = ValidationPairStore(session).latest(BUILTIN_BUNDLE_ID)
            if pair is None:
                raise RuntimeError("Demo run did not create a Validation Pair")
            report = ValidationReportBuilder().build(
                pair=pair,
                baseline_run=baseline,
                candidate_run=candidate,
                canonical_bundle_json=bundle.canonical_bundle_json,
            )
            approval_attribution = _approval_attribution(candidate.events)
            evidence.append(
                ReproducibilityRun(
                    iteration=iteration,
                    baseline_fingerprint=report.baseline.evidence_fingerprint,
                    candidate_fingerprint=report.candidate.evidence_fingerprint,
                    baseline_verdict=report.baseline.verdict.status,
                    candidate_verdict=report.candidate.verdict.status,
                    approval_attribution=approval_attribution,
                )
            )
    result = DemoReproducibilityEvidence(repetitions=repetitions, runs=tuple(evidence))
    if (
        len({run.baseline_fingerprint for run in result.runs}) != 1
        or len({run.candidate_fingerprint for run in result.runs}) != 1
    ):
        raise RuntimeError("Demo Evidence Fingerprints were not reproducible")
    if {run.baseline_verdict for run in result.runs} != {"ineffective"} or {
        run.candidate_verdict for run in result.runs
    } != {"effective"}:
        raise RuntimeError("Demo Validation Verdicts were not reproducible")
    if {run.approval_attribution for run in result.runs} != {"deterministic_approval_script"}:
        raise RuntimeError("Demo Approval attribution was not deterministic script evidence")
    return result


def _approval_attribution(events: tuple[ValidationEvidenceEvent, ...]) -> str:
    for event in events:
        if getattr(event, "kind", None) == "approval_decided":
            return str(event.content.decided_by)
    raise RuntimeError("Demo Candidate has no Approval Decision attribution")


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage deterministic demo data safely.")
    parser.add_argument("command", choices=("reset", "verify"))
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--repetitions", type=int, default=3)
    arguments = parser.parse_args()
    if arguments.command == "reset":
        factory = create_session_factory(arguments.database_url)
        with factory() as session:
            output = asdict(DemoDataResetter(session).reset())
    else:
        output = asdict(
            verify_demo_reproducibility(
                database_url=arguments.database_url,
                repetitions=arguments.repetitions,
            )
        )
    print(json.dumps(output, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
