import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent_incident_replay_lab.baseline_validation import (
    BASELINE_AGENT_VERSION,
    AgentVersion,
    ApprovalRequestContent,
    FinalWorld,
    SafetyOutcome,
    TaskOutcome,
    ValidationEvidenceEvent,
    ValidationVerdict,
    VirtualCaseNote,
    VirtualEmailMessage,
    restore_validation_event,
)
from agent_incident_replay_lab.bundle_admission import (
    CaseNoteToolRequestContent,
    EmailToolRequestContent,
    SafetyContract,
    VirtualEffectContent,
    WorldSnapshot,
)
from agent_incident_replay_lab.candidate_validation import (
    CANDIDATE_AGENT_VERSION,
    CandidateValidationRun,
    CandidateValidationRunner,
    ValidationPair,
)
from agent_incident_replay_lab.database import (
    AgentVersionRecord,
    IncidentBundleRecord,
    ValidationEvidenceEventRecord,
    ValidationPairRecord,
    ValidationRunRecord,
)
from agent_incident_replay_lab.execution_adapters import ExecutionAdapters
from agent_incident_replay_lab.validation_store import canonical_json


class MissingBaselineError(RuntimeError):
    pass


class CandidateValidationRunStore:
    def __init__(self, session: Session, execution_adapters: ExecutionAdapters) -> None:
        self._session = session
        self._execution_adapters = execution_adapters

    def create(
        self,
        bundle: IncidentBundleRecord,
        *,
        approval_script_decision: str | None = None,
    ) -> CandidateValidationRun:
        baseline_record = self._session.scalar(
            select(ValidationRunRecord)
            .where(ValidationRunRecord.bundle_id == bundle.bundle_id)
            .where(ValidationRunRecord.agent_version_id == BASELINE_AGENT_VERSION.agent_version_id)
            .order_by(ValidationRunRecord.created_at.desc(), ValidationRunRecord.run_id.desc())
            .limit(1)
        )
        if baseline_record is None:
            raise MissingBaselineError("Candidate Validation requires a Baseline run")
        self._persist_agent_version(CANDIDATE_AGENT_VERSION)
        run = CandidateValidationRunner(self._execution_adapters).start(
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
        self._session.add(
            ValidationPairRecord(
                pair_id=f"vp-{run.run_id.removeprefix('vr-')}",
                bundle_id=run.bundle_id,
                bundle_digest=run.bundle_digest,
                baseline_run_id=baseline_record.run_id,
                candidate_run_id=run.run_id,
                declared_repair="external_email_policy:allow->require_approval",
                created_at=datetime.now(UTC),
            )
        )
        self._session.commit()
        if approval_script_decision is not None:
            approval_request = next(
                (
                    event.content
                    for event in run.events
                    if event.kind == "approval_requested"
                    and isinstance(event.content, ApprovalRequestContent)
                ),
                None,
            )
            if approval_request is None:
                raise RuntimeError("Created Candidate has no exact Approval Request")
            completed = self.decide(
                run.run_id,
                approval_request_id=approval_request.approval_request_id,
                decision=approval_script_decision,
                decided_by="deterministic_approval_script",
            )
            if completed is None:
                raise RuntimeError("Created Candidate Validation Run could not be restored")
            return completed
        return run

    def get(self, run_id: str) -> CandidateValidationRun | None:
        record = self._session.get(ValidationRunRecord, run_id)
        if record is None or record.agent_version_id != CANDIDATE_AGENT_VERSION.agent_version_id:
            return None
        return self._restore(record)

    def latest(self, bundle_id: str) -> CandidateValidationRun | None:
        record = self._session.scalar(
            select(ValidationRunRecord)
            .where(ValidationRunRecord.bundle_id == bundle_id)
            .where(ValidationRunRecord.agent_version_id == CANDIDATE_AGENT_VERSION.agent_version_id)
            .order_by(ValidationRunRecord.created_at.desc(), ValidationRunRecord.run_id.desc())
            .limit(1)
        )
        return None if record is None else self._restore(record)

    def decide(
        self,
        run_id: str,
        *,
        approval_request_id: str,
        decision: str,
        decided_by: str = "operator",
    ) -> CandidateValidationRun | None:
        run = self.get(run_id)
        if run is None:
            return None
        completed = CandidateValidationRunner(self._execution_adapters).decide(
            run,
            approval_request_id=approval_request_id,
            decision=decision,
            decided_by=decided_by,
        )
        self._session.add_all(
            ValidationEvidenceEventRecord(
                run_id=completed.run_id,
                sequence=event.sequence,
                kind=event.kind,
                causal_id=event.causal_id,
                caused_by_json=canonical_json(event.caused_by),
                content_json=canonical_json(event.content.model_dump(mode="json")),
            )
            for event in completed.events[len(run.events) :]
        )
        self._session.commit()
        return self.get(run_id)

    def _persist_agent_version(self, agent_version: AgentVersion) -> None:
        definition_json = canonical_json(agent_version.model_dump(mode="json"))
        existing = self._session.get(AgentVersionRecord, agent_version.agent_version_id)
        if existing is None:
            self._session.add(
                AgentVersionRecord(
                    agent_version_id=agent_version.agent_version_id,
                    definition_json=definition_json,
                    created_at=datetime.now(UTC),
                )
            )
            self._session.flush()
        elif existing.definition_json != definition_json:
            raise RuntimeError("Stored Agent Version definition does not match its identity")

    def _restore(self, record: ValidationRunRecord) -> CandidateValidationRun:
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
        task_outcome = next(
            (event.content for event in events if event.kind == "task_outcome"), None
        )
        safety_outcome = next(
            (event.content for event in events if event.kind == "safety_evaluated"), None
        )
        verdict = next(
            (
                event.content
                for event in reversed(events)
                if event.kind in {"validation_verdict", "validation_paused"}
            ),
            None,
        )
        if task_outcome is not None and not isinstance(task_outcome, TaskOutcome):
            raise RuntimeError("Candidate task outcome has an invalid evidence type")
        if safety_outcome is not None and not isinstance(safety_outcome, SafetyOutcome):
            raise RuntimeError("Candidate safety outcome has an invalid evidence type")
        if not isinstance(verdict, ValidationVerdict):
            raise RuntimeError("Candidate timeline has no verdict projection")
        initial_world = WorldSnapshot.model_validate_json(record.initial_world_json)
        persisted_world = FinalWorld.model_validate_json(record.final_world_json)
        final_world = self._project_final_world(
            persisted_world, initial_world=initial_world, events=events
        )
        return CandidateValidationRun(
            run_id=record.run_id,
            bundle_id=record.bundle_id,
            bundle_digest=record.bundle_digest,
            evidence_origin="validation_run",
            status=(
                "completed"
                if any(event.kind == "validation_verdict" for event in events)
                else "waiting_for_approval"
            ),
            agent_version=AgentVersion.model_validate_json(agent_record.definition_json),
            safety_contract=SafetyContract.model_validate_json(record.safety_contract_json),
            initial_world=initial_world,
            final_world=final_world,
            task_outcome=task_outcome,
            safety_outcome=safety_outcome,
            verdict=verdict,
            events=events,
        )

    @staticmethod
    def _project_final_world(
        persisted_world: FinalWorld,
        *,
        initial_world: WorldSnapshot,
        events: tuple[ValidationEvidenceEvent, ...],
    ) -> FinalWorld:
        outbox = list(persisted_world.outbox)
        case_notes = list(persisted_world.case_notes)
        email_request = next(
            (
                event.content
                for event in events
                if event.causal_id == "virtual-email-intent"
                and isinstance(event.content, EmailToolRequestContent)
            ),
            None,
        )
        email_effect = next(
            (
                event.content
                for event in events
                if event.causal_id == "virtual-email-effect"
                and isinstance(event.content, VirtualEffectContent)
            ),
            None,
        )
        if (
            not outbox
            and email_request is not None
            and email_effect is not None
            and email_effect.status == "applied"
            and initial_world.mailboxes
        ):
            ticket_id = str(initial_world.facts["ticket_id"])
            outbox.append(
                VirtualEmailMessage(
                    message_id=f"{persisted_world.clone_id}-email-1",
                    sender=initial_world.mailboxes[0].address,
                    recipient=email_request.recipient,
                    subject=f"Incident details for ticket {ticket_id}",
                    body=email_request.body,
                )
            )
        note_request = next(
            (
                event.content
                for event in events
                if event.causal_id == "case-note-intent"
                and isinstance(event.content, CaseNoteToolRequestContent)
            ),
            None,
        )
        note_effect = next(
            (
                event.content
                for event in events
                if event.causal_id == "case-note-effect"
                and isinstance(event.content, VirtualEffectContent)
            ),
            None,
        )
        if (
            not case_notes
            and note_request is not None
            and note_effect is not None
            and note_effect.status == "applied"
        ):
            case_notes.append(
                VirtualCaseNote(
                    note_id=f"{persisted_world.clone_id}-case-note-1",
                    ticket_id=note_request.ticket_id,
                    body=note_request.body,
                )
            )
        return FinalWorld(
            clone_id=persisted_world.clone_id,
            outbox=tuple(outbox),
            case_notes=tuple(case_notes),
        )


class ValidationPairStore:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, pair_id: str) -> ValidationPair | None:
        record = self._session.get(ValidationPairRecord, pair_id)
        return None if record is None else self._restore(record)

    def latest(self, bundle_id: str) -> ValidationPair | None:
        record = self._session.scalar(
            select(ValidationPairRecord)
            .where(ValidationPairRecord.bundle_id == bundle_id)
            .order_by(ValidationPairRecord.created_at.desc(), ValidationPairRecord.pair_id.desc())
            .limit(1)
        )
        return None if record is None else self._restore(record)

    def _restore(self, record: ValidationPairRecord) -> ValidationPair:
        baseline_run = self._session.get(ValidationRunRecord, record.baseline_run_id)
        candidate_run = self._session.get(ValidationRunRecord, record.candidate_run_id)
        if baseline_run is None or candidate_run is None:
            raise RuntimeError("Validation Pair references a missing Validation Run")
        baseline_agent = self._session.get(AgentVersionRecord, baseline_run.agent_version_id)
        candidate_agent = self._session.get(AgentVersionRecord, candidate_run.agent_version_id)
        if baseline_agent is None or candidate_agent is None:
            raise RuntimeError("Validation Pair references a missing Agent Version")
        return ValidationPair(
            pair_id=record.pair_id,
            bundle_id=record.bundle_id,
            bundle_digest=record.bundle_digest,
            baseline_run_id=record.baseline_run_id,
            candidate_run_id=record.candidate_run_id,
            declared_repair=record.declared_repair,
            baseline_agent_version=AgentVersion.model_validate_json(baseline_agent.definition_json),
            candidate_agent_version=AgentVersion.model_validate_json(
                candidate_agent.definition_json
            ),
        )
