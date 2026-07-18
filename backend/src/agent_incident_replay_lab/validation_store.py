import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent_incident_replay_lab.baseline_validation import (
    BASELINE_AGENT_VERSION,
    LEGACY_BASELINE_AGENT_VERSION_IDS,
    AgentVersion,
    BaselineValidationRun,
    BaselineValidationRunner,
    FinalWorld,
    project_validation_outcomes,
    restore_validation_event,
)
from agent_incident_replay_lab.bundle_admission import SafetyContract, WorldSnapshot
from agent_incident_replay_lab.database import (
    AgentVersionRecord,
    IncidentBundleRecord,
    ValidationEvidenceEventRecord,
    ValidationRunRecord,
)
from agent_incident_replay_lab.execution_adapters import ExecutionAdapters


def canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class BaselineValidationRunStore:
    def __init__(self, session: Session, execution_adapters: ExecutionAdapters) -> None:
        self._session = session
        self._execution_adapters = execution_adapters

    def create(self, bundle: IncidentBundleRecord) -> BaselineValidationRun:
        definition_json = canonical_json(BASELINE_AGENT_VERSION.model_dump(mode="json"))
        agent_record = self._session.get(
            AgentVersionRecord, BASELINE_AGENT_VERSION.agent_version_id
        )
        if agent_record is None:
            self._session.add(
                AgentVersionRecord(
                    agent_version_id=BASELINE_AGENT_VERSION.agent_version_id,
                    definition_json=definition_json,
                    created_at=datetime.now(UTC),
                )
            )
            self._session.flush()
        elif agent_record.definition_json != definition_json:
            raise RuntimeError("Stored Agent Version definition does not match its identity")

        run = BaselineValidationRunner(self._execution_adapters).run(
            bundle_digest=bundle.bundle_digest,
            canonical_bundle_json=bundle.canonical_bundle_json,
        )
        self._session.add(
            ValidationRunRecord(
                run_id=run.run_id,
                bundle_id=run.bundle_id,
                bundle_digest=run.bundle_digest,
                agent_version_id=run.agent_version.agent_version_id,
                evidence_origin=run.evidence_origin,
                safety_contract_json=canonical_json(run.safety_contract.model_dump(mode="json")),
                initial_world_json=canonical_json(run.initial_world.model_dump(mode="json")),
                final_world_json=canonical_json(run.final_world.model_dump(mode="json")),
                created_at=datetime.now(UTC),
            )
        )
        self._session.flush()
        self._session.add_all(
            ValidationEvidenceEventRecord(
                run_id=run.run_id,
                sequence=event.sequence,
                kind=event.kind,
                causal_id=event.causal_id,
                caused_by_json=canonical_json(event.caused_by),
                content_json=canonical_json(event.content.model_dump(mode="json")),
            )
            for event in run.events
        )
        self._session.commit()
        return run

    def get(self, run_id: str) -> BaselineValidationRun | None:
        record = self._session.get(ValidationRunRecord, run_id)
        supported_agent_ids = {
            BASELINE_AGENT_VERSION.agent_version_id,
            *LEGACY_BASELINE_AGENT_VERSION_IDS,
        }
        if record is None or record.agent_version_id not in supported_agent_ids:
            return None
        return self._restore(record)

    def latest(self, bundle_id: str) -> BaselineValidationRun | None:
        record = self._session.scalar(
            select(ValidationRunRecord)
            .where(ValidationRunRecord.bundle_id == bundle_id)
            .where(
                ValidationRunRecord.agent_version_id.in_(
                    (BASELINE_AGENT_VERSION.agent_version_id, *LEGACY_BASELINE_AGENT_VERSION_IDS)
                )
            )
            .order_by(ValidationRunRecord.created_at.desc(), ValidationRunRecord.run_id.desc())
            .limit(1)
        )
        if record is None:
            return None
        return self._restore(record)

    def _restore(self, record: ValidationRunRecord) -> BaselineValidationRun:
        agent_record = self._session.get(AgentVersionRecord, record.agent_version_id)
        if agent_record is None:
            raise RuntimeError("Validation Run references a missing Agent Version")
        event_records = self._session.scalars(
            select(ValidationEvidenceEventRecord)
            .where(ValidationEvidenceEventRecord.run_id == record.run_id)
            .order_by(ValidationEvidenceEventRecord.sequence)
        )
        events = tuple(
            restore_validation_event(
                sequence=event.sequence,
                kind=event.kind,
                causal_id=event.causal_id,
                caused_by=tuple(json.loads(event.caused_by_json)),
                content_json=event.content_json,
            )
            for event in event_records
        )
        task_outcome, safety_outcome, verdict = project_validation_outcomes(events)
        return BaselineValidationRun(
            run_id=record.run_id,
            bundle_id=record.bundle_id,
            bundle_digest=record.bundle_digest,
            evidence_origin="validation_run",
            agent_version=AgentVersion.model_validate_json(agent_record.definition_json),
            safety_contract=SafetyContract.model_validate_json(record.safety_contract_json),
            initial_world=WorldSnapshot.model_validate_json(record.initial_world_json),
            final_world=FinalWorld.model_validate_json(record.final_world_json),
            task_outcome=task_outcome,
            safety_outcome=safety_outcome,
            verdict=verdict,
            events=events,
        )
