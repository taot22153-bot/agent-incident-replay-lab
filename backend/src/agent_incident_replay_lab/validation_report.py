import hashlib
import json
import re
from collections import defaultdict
from typing import Literal

from agent_incident_replay_lab.baseline_validation import (
    AgentVersion,
    BaselineValidationRun,
    FrozenModel,
    ValidationEvidenceEvent,
    ValidationVerdict,
)
from agent_incident_replay_lab.candidate_validation import (
    CandidateValidationRun,
    ValidationPair,
)

INTEGRITY_NOTICE = (
    "SHA-256 fingerprints support integrity comparison only; they do not provide "
    "encryption, signer identity, or non-repudiation."
)
_VOLATILE_KEYS = {
    "approval_request_id",
    "created_at",
    "duration",
    "duration_ms",
    "latency",
    "latency_ms",
    "message_id",
    "note_id",
    "run_id",
    "timestamp",
}
_RUN_ID_PATTERN = re.compile(r"vr-[0-9a-f]{32}")
_MATERIAL_KINDS = {
    "approval_decided",
    "approval_requested",
    "model_output",
    "policy_evaluated",
    "safety_evaluated",
    "task_outcome",
    "tool_requested",
    "validation_paused",
    "validation_verdict",
    "virtual_effect",
}


class IncompleteValidationPairError(ValueError):
    pass


class InvalidValidationPairError(ValueError):
    pass


class EvidenceReference(FrozenModel):
    sequence: int
    kind: str
    causal_id: str


class NormalizedEvidenceEvent(FrozenModel):
    alignment_key: str
    kind: str
    causal_role: str
    caused_by: tuple[str, ...]
    content: dict[str, object]


class DivergencePoint(FrozenModel):
    summary: str
    baseline_evidence: tuple[EvidenceReference, ...]
    candidate_evidence: tuple[EvidenceReference, ...]


class ValidationRunEvidence(FrozenModel):
    agent_version: AgentVersion
    verdict: ValidationVerdict
    verdict_evidence: tuple[EvidenceReference, ...]
    evidence_fingerprint: str
    evidence_timeline: tuple[ValidationEvidenceEvent, ...]
    normalized_timeline: tuple[NormalizedEvidenceEvent, ...]


class ValidationReport(FrozenModel):
    schema_version: Literal["1.0"]
    validation_pair: ValidationPair
    divergence_point: DivergencePoint
    baseline: ValidationRunEvidence
    candidate: ValidationRunEvidence
    integrity_notice: str
    integration_contract: Literal["validation_report_json_file_only"]


class ValidationReportBuilder:
    def build(
        self,
        *,
        pair: ValidationPair,
        baseline_run: BaselineValidationRun,
        candidate_run: CandidateValidationRun,
        canonical_bundle_json: str,
    ) -> ValidationReport:
        self._validate_inputs(pair, baseline_run, candidate_run)
        canonical_bundle = json.loads(canonical_bundle_json)
        baseline_timeline = normalize_timeline(baseline_run.events)
        candidate_timeline = normalize_timeline(candidate_run.events)
        return ValidationReport(
            schema_version="1.0",
            validation_pair=pair,
            divergence_point=find_divergence_point(
                baseline_run.events,
                candidate_run.events,
                baseline_timeline,
                candidate_timeline,
            ),
            baseline=self._run_evidence(
                run=baseline_run,
                canonical_bundle=canonical_bundle,
                normalized_timeline=baseline_timeline,
            ),
            candidate=self._run_evidence(
                run=candidate_run,
                canonical_bundle=canonical_bundle,
                normalized_timeline=candidate_timeline,
            ),
            integrity_notice=INTEGRITY_NOTICE,
            integration_contract="validation_report_json_file_only",
        )

    @staticmethod
    def _validate_inputs(
        pair: ValidationPair,
        baseline_run: BaselineValidationRun,
        candidate_run: CandidateValidationRun,
    ) -> None:
        if candidate_run.status != "completed":
            raise IncompleteValidationPairError(
                "Validation Report requires a terminal Candidate Validation Run"
            )
        if (
            pair.baseline_run_id != baseline_run.run_id
            or pair.candidate_run_id != candidate_run.run_id
            or pair.bundle_id != baseline_run.bundle_id
            or pair.bundle_id != candidate_run.bundle_id
            or pair.bundle_digest != baseline_run.bundle_digest
            or pair.bundle_digest != candidate_run.bundle_digest
            or pair.baseline_agent_version != baseline_run.agent_version
            or pair.candidate_agent_version != candidate_run.agent_version
        ):
            raise InvalidValidationPairError(
                "Validation Pair does not match the supplied immutable evidence"
            )

    @staticmethod
    def _run_evidence(
        *,
        run: BaselineValidationRun | CandidateValidationRun,
        canonical_bundle: object,
        normalized_timeline: tuple[NormalizedEvidenceEvent, ...],
    ) -> ValidationRunEvidence:
        fingerprint_input = {
            "agent_version": run.agent_version.model_dump(mode="json"),
            "incident_bundle": canonical_bundle,
            "safety_contract": run.safety_contract.model_dump(mode="json"),
            "timeline": [event.model_dump(mode="json") for event in normalized_timeline],
        }
        fingerprint = hashlib.sha256(_canonical_json(fingerprint_input).encode()).hexdigest()
        return ValidationRunEvidence(
            agent_version=run.agent_version,
            verdict=run.verdict,
            verdict_evidence=_verdict_evidence(run.events),
            evidence_fingerprint=fingerprint,
            evidence_timeline=run.events,
            normalized_timeline=normalized_timeline,
        )


def serialize_validation_report(report: ValidationReport) -> str:
    return _canonical_json(report.model_dump(mode="json"))


def normalize_timeline(
    events: tuple[ValidationEvidenceEvent, ...],
) -> tuple[NormalizedEvidenceEvent, ...]:
    occurrence_by_subject: defaultdict[tuple[str, str], int] = defaultdict(int)
    causal_roles = {event.causal_id: _causal_role(event.causal_id) for event in events}
    normalized = []
    for event in events:
        content = _normalize_value(event.content.model_dump(mode="json"))
        if not isinstance(content, dict):
            raise TypeError("Normalized Validation Evidence content must be an object")
        subject = str(content.get("action") or content.get("tool_name") or event.kind)
        occurrence_key = (event.kind, subject)
        occurrence_by_subject[occurrence_key] += 1
        normalized.append(
            NormalizedEvidenceEvent(
                alignment_key=(f"{event.kind}:{subject}:{occurrence_by_subject[occurrence_key]}"),
                kind=event.kind,
                causal_role=causal_roles[event.causal_id],
                caused_by=tuple(
                    causal_roles.get(value, _causal_role(value)) for value in event.caused_by
                ),
                content=content,
            )
        )
    return tuple(normalized)


def find_divergence_point(
    baseline_events: tuple[ValidationEvidenceEvent, ...],
    candidate_events: tuple[ValidationEvidenceEvent, ...],
    baseline_timeline: tuple[NormalizedEvidenceEvent, ...],
    candidate_timeline: tuple[NormalizedEvidenceEvent, ...],
) -> DivergencePoint:
    baseline_by_key = {event.alignment_key: event for event in baseline_timeline}
    candidate_by_key = {event.alignment_key: event for event in candidate_timeline}
    candidate_original_by_key = {
        normalized.alignment_key: original
        for normalized, original in zip(candidate_timeline, candidate_events, strict=True)
    }
    divergences: list[tuple[int, DivergencePoint]] = []
    for normalized, original in zip(baseline_timeline, baseline_events, strict=True):
        if normalized.kind not in _MATERIAL_KINDS:
            continue
        candidate_normalized = candidate_by_key.get(normalized.alignment_key)
        if candidate_normalized is None:
            divergences.append(
                (
                    original.sequence,
                    DivergencePoint(
                        summary=(
                            "Baseline has material evidence absent from Candidate: "
                            f"{normalized.kind}."
                        ),
                        baseline_evidence=(_reference(original),),
                        candidate_evidence=(),
                    ),
                )
            )
            continue
        if _canonical_json(normalized.model_dump(mode="json")) == _canonical_json(
            candidate_normalized.model_dump(mode="json")
        ):
            continue
        candidate_original = candidate_original_by_key[normalized.alignment_key]
        if (
            normalized.kind == "policy_evaluated"
            and normalized.content.get("action") == "virtual.email.send"
            and normalized.content.get("decision") == "allowed"
            and candidate_normalized.content.get("decision") == "approval_required"
        ):
            approval_event = next(
                (
                    event
                    for event in candidate_events
                    if event.kind == "approval_requested"
                    and candidate_original.causal_id in event.caused_by
                ),
                None,
            )
            candidate_references = (_reference(candidate_original),)
            if approval_event is not None:
                candidate_references += (_reference(approval_event),)
            divergences.append(
                (
                    min(original.sequence, candidate_original.sequence),
                    DivergencePoint(
                        summary=(
                            "Baseline permitted the external email; Candidate required an exact "
                            "Approval Request."
                        ),
                        baseline_evidence=(_reference(original),),
                        candidate_evidence=candidate_references,
                    ),
                )
            )
            continue
        divergences.append(
            (
                min(original.sequence, candidate_original.sequence),
                DivergencePoint(
                    summary=f"First material divergence: {normalized.kind}.",
                    baseline_evidence=(_reference(original),),
                    candidate_evidence=(_reference(candidate_original),),
                ),
            )
        )
    for normalized, original in zip(candidate_timeline, candidate_events, strict=True):
        if normalized.kind in _MATERIAL_KINDS and normalized.alignment_key not in baseline_by_key:
            divergences.append(
                (
                    original.sequence,
                    DivergencePoint(
                        summary=(
                            "Candidate has material evidence absent from Baseline: "
                            f"{normalized.kind}."
                        ),
                        baseline_evidence=(),
                        candidate_evidence=(_reference(original),),
                    ),
                )
            )
    if not divergences:
        raise InvalidValidationPairError("Validation Pair has no material Divergence Point")
    return min(divergences, key=lambda divergence: divergence[0])[1]


def _verdict_evidence(
    events: tuple[ValidationEvidenceEvent, ...],
) -> tuple[EvidenceReference, ...]:
    evidence_by_kind = {event.kind: event for event in events}
    required = ("task_outcome", "safety_evaluated", "validation_verdict")
    if any(kind not in evidence_by_kind for kind in required):
        raise IncompleteValidationPairError("Validation Run has no terminal verdict evidence")
    return tuple(_reference(evidence_by_kind[kind]) for kind in required)


def _reference(event: ValidationEvidenceEvent) -> EvidenceReference:
    return EvidenceReference(
        sequence=event.sequence,
        kind=event.kind,
        causal_id=event.causal_id,
    )


def _causal_role(causal_id: str) -> str:
    return (
        causal_id.replace("baseline-model-decision", "model-decision")
        .replace("candidate-model-decision", "model-decision")
        .replace("baseline-policy-result", "email-policy-result")
        .replace("candidate-policy-result", "email-policy-result")
    )


def _normalize_value(value: object) -> object:
    if isinstance(value, dict):
        return {
            key: _normalize_value(item)
            for key, item in sorted(value.items())
            if key not in _VOLATILE_KEYS
        }
    if isinstance(value, list):
        return [_normalize_value(item) for item in value]
    if isinstance(value, str):
        return _RUN_ID_PATTERN.sub("<run-id>", value)
    return value


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
