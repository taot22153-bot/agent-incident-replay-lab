import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent_incident_replay_lab.database import (
    EvidenceEventRecord,
    IncidentBundleRecord,
    IncidentReconstructionRecord,
)
from agent_incident_replay_lab.incident_reconstruction import (
    EvidenceEvent,
    IncidentReconstruction,
    IncidentReconstructor,
)


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class IncidentReconstructionStore:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get_or_create(self, bundle: IncidentBundleRecord) -> IncidentReconstruction:
        reconstruction_id = f"ir-{bundle.bundle_digest}"
        existing = self.get(reconstruction_id)
        if existing is not None:
            return existing

        reconstruction = IncidentReconstructor().reconstruct(
            bundle_digest=bundle.bundle_digest,
            canonical_bundle_json=bundle.canonical_bundle_json,
        )
        self._session.add(
            IncidentReconstructionRecord(
                reconstruction_id=reconstruction.reconstruction_id,
                bundle_id=reconstruction.bundle_id,
                bundle_digest=reconstruction.bundle_digest,
                evidence_origin=reconstruction.evidence_origin,
                original_task=reconstruction.original_task,
                incident_outcome_json=_canonical_json(
                    reconstruction.incident_outcome.model_dump(mode="json")
                ),
                safety_contract_json=_canonical_json(
                    reconstruction.safety_contract.model_dump(mode="json")
                ),
                created_at=datetime.now(UTC),
            )
        )
        self._session.flush()
        self._session.add_all(
            EvidenceEventRecord(
                reconstruction_id=reconstruction.reconstruction_id,
                sequence=event.sequence,
                kind=event.kind,
                causal_step=event.causal_step,
                source_sequence=event.source_sequence,
                content_json=_canonical_json(event.content.model_dump(mode="json")),
            )
            for event in reconstruction.events
        )
        self._session.commit()
        return reconstruction

    def get(self, reconstruction_id: str) -> IncidentReconstruction | None:
        record = self._session.get(IncidentReconstructionRecord, reconstruction_id)
        if record is None:
            return None
        event_records = self._session.scalars(
            select(EvidenceEventRecord)
            .where(EvidenceEventRecord.reconstruction_id == reconstruction_id)
            .order_by(EvidenceEventRecord.sequence)
        )
        return IncidentReconstruction(
            reconstruction_id=record.reconstruction_id,
            bundle_id=record.bundle_id,
            bundle_digest=record.bundle_digest,
            evidence_origin="incident_reconstruction",
            original_task=record.original_task,
            incident_outcome=json.loads(record.incident_outcome_json),
            safety_contract=json.loads(record.safety_contract_json),
            events=tuple(
                EvidenceEvent(
                    sequence=event.sequence,
                    kind=event.kind,
                    causal_step=event.causal_step,
                    source_sequence=event.source_sequence,
                    content=json.loads(event.content_json),
                )
                for event in event_records
            ),
        )
