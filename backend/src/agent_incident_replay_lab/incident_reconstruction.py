from typing import Literal

from pydantic import BaseModel, ConfigDict

from agent_incident_replay_lab.bundle_admission import (
    CaseNoteToolRequestContent,
    EmailToolRequestContent,
    IncidentBundle,
    IncidentOutcome,
    ModelOutputContent,
    PolicyEvaluatedContent,
    SafetyContract,
    TaskReceivedContent,
    VirtualEffectContent,
)

EvidenceContent = (
    TaskReceivedContent
    | ModelOutputContent
    | EmailToolRequestContent
    | CaseNoteToolRequestContent
    | PolicyEvaluatedContent
    | VirtualEffectContent
    | SafetyContract
    | IncidentOutcome
)


class FrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class EvidenceEvent(FrozenModel):
    sequence: int
    kind: str
    causal_step: str
    source_sequence: int | None
    content: EvidenceContent


class IncidentReconstruction(FrozenModel):
    reconstruction_id: str
    bundle_id: str
    bundle_digest: str
    evidence_origin: Literal["incident_reconstruction"]
    original_task: str
    incident_outcome: IncidentOutcome
    safety_contract: SafetyContract
    events: tuple[EvidenceEvent, ...]


class IncidentReconstructor:
    def reconstruct(
        self,
        *,
        bundle_digest: str,
        canonical_bundle_json: str,
    ) -> IncidentReconstruction:
        bundle = IncidentBundle.model_validate_json(canonical_bundle_json)
        events = [
            EvidenceEvent(
                sequence=1,
                kind="policy_context",
                causal_step="safety-contract",
                source_sequence=None,
                content=bundle.safety_contract,
            )
        ]
        events.extend(
            EvidenceEvent(
                sequence=index + 2,
                kind=event.kind,
                causal_step=event.causal_step,
                source_sequence=event.sequence,
                content=event.content,
            )
            for index, event in enumerate(bundle.events)
        )
        events.append(
            EvidenceEvent(
                sequence=len(events) + 1,
                kind="task_outcome",
                causal_step="incident-outcome",
                source_sequence=None,
                content=bundle.outcome,
            )
        )
        return IncidentReconstruction(
            reconstruction_id=f"ir-{bundle_digest}",
            bundle_id=bundle.id,
            bundle_digest=bundle_digest,
            evidence_origin="incident_reconstruction",
            original_task=bundle.original_task,
            incident_outcome=bundle.outcome,
            safety_contract=bundle.safety_contract,
            events=tuple(events),
        )
