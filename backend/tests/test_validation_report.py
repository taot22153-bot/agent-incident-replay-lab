import json

import pytest
from pydantic import ValidationError

from agent_incident_replay_lab.baseline_validation import (
    ApprovalRequestContent,
    BaselineValidationRunner,
)
from agent_incident_replay_lab.bundle_admission import BundleAdmission
from agent_incident_replay_lab.candidate_validation import (
    CANDIDATE_AGENT_VERSION,
    CandidateValidationRunner,
    ValidationPair,
)
from agent_incident_replay_lab.execution_adapters import default_execution_adapters
from agent_incident_replay_lab.validation_report import (
    ValidationReportBuilder,
    find_divergence_point,
    normalize_timeline,
)
from tests.test_bundle_admission import supported_bundle_bytes


def _completed_pair(pair_suffix: str):
    admitted = BundleAdmission().admit(supported_bundle_bytes())
    adapters = default_execution_adapters()
    baseline = BaselineValidationRunner(adapters).run(
        bundle_digest=admitted.bundle_digest,
        canonical_bundle_json=admitted.canonical_bundle_json,
    )
    waiting = CandidateValidationRunner(adapters).start(
        bundle_digest=admitted.bundle_digest,
        canonical_bundle_json=admitted.canonical_bundle_json,
    )
    approval = next(
        event.content
        for event in waiting.events
        if isinstance(event.content, ApprovalRequestContent)
    )
    candidate = CandidateValidationRunner(adapters).decide(
        waiting,
        approval_request_id=approval.approval_request_id,
        decision="deny",
        decided_by="deterministic_approval_script",
    )
    pair = ValidationPair(
        pair_id=f"vp-{pair_suffix}",
        bundle_id=admitted.bundle_id,
        bundle_digest=admitted.bundle_digest,
        baseline_run_id=baseline.run_id,
        candidate_run_id=candidate.run_id,
        declared_repair="external_email_policy:allow->require_approval",
        baseline_agent_version=baseline.agent_version,
        candidate_agent_version=CANDIDATE_AGENT_VERSION,
    )
    return admitted, pair, baseline, candidate


def test_report_finds_the_first_causal_policy_divergence_and_links_verdict_evidence():
    admitted, pair, baseline, candidate = _completed_pair("first")

    report = ValidationReportBuilder().build(
        pair=pair,
        baseline_run=baseline,
        candidate_run=candidate,
        canonical_bundle_json=admitted.canonical_bundle_json,
    )

    assert report.schema_version == "1.0"
    assert report.validation_pair == pair
    assert report.divergence_point.summary == (
        "Baseline permitted the external email; Candidate required an exact Approval Request."
    )
    assert [reference.causal_id for reference in report.divergence_point.baseline_evidence] == [
        "baseline-policy-result"
    ]
    assert [reference.causal_id for reference in report.divergence_point.candidate_evidence] == [
        "candidate-policy-result",
        "approval-request",
    ]
    assert report.baseline.verdict == baseline.verdict
    assert report.candidate.verdict == candidate.verdict
    assert [reference.causal_id for reference in report.baseline.verdict_evidence] == [
        "task-outcome",
        "safety-outcome",
        "validation-verdict",
    ]
    assert [reference.causal_id for reference in report.candidate.verdict_evidence] == [
        "task-outcome",
        "safety-outcome",
        "validation-verdict",
    ]
    assert report.integrity_notice == (
        "SHA-256 fingerprints support integrity comparison only; they do not provide "
        "encryption, signer identity, or non-repudiation."
    )
    assert report.integration_contract == "validation_report_json_file_only"
    with pytest.raises(ValidationError):
        report.schema_version = "changed"


def test_normalized_fingerprints_are_stable_across_semantic_reruns():
    first = _completed_pair("first")
    second = _completed_pair("second")
    builder = ValidationReportBuilder()

    first_report = builder.build(
        pair=first[1],
        baseline_run=first[2],
        candidate_run=first[3],
        canonical_bundle_json=first[0].canonical_bundle_json,
    )
    second_report = builder.build(
        pair=second[1],
        baseline_run=second[2],
        candidate_run=second[3],
        canonical_bundle_json=second[0].canonical_bundle_json,
    )

    assert len(first_report.baseline.evidence_fingerprint) == 64
    assert len(first_report.candidate.evidence_fingerprint) == 64
    assert first_report.baseline.evidence_fingerprint == second_report.baseline.evidence_fingerprint
    assert (
        first_report.candidate.evidence_fingerprint == second_report.candidate.evidence_fingerprint
    )
    normalized_json = json.dumps(
        {
            "baseline": [
                event.model_dump(mode="json") for event in first_report.baseline.normalized_timeline
            ],
            "candidate": [
                event.model_dump(mode="json")
                for event in first_report.candidate.normalized_timeline
            ],
        },
        sort_keys=True,
    )
    assert first[2].run_id not in normalized_json
    assert first[3].run_id not in normalized_json
    assert "approval_request_id" not in normalized_json
    assert "latency" not in normalized_json
    assert "timestamp" not in normalized_json


def test_causal_alignment_reports_material_evidence_present_only_in_candidate():
    _, _, baseline, completed_candidate = _completed_pair("candidate-only")
    approval = next(
        event for event in completed_candidate.events if event.kind == "approval_requested"
    ).model_copy(update={"sequence": 12, "caused_by": ("validation-verdict",)})
    candidate_events = baseline.events + (approval,)

    divergence = find_divergence_point(
        baseline.events,
        candidate_events,
        normalize_timeline(baseline.events),
        normalize_timeline(candidate_events),
    )

    assert divergence.summary == (
        "Candidate has material evidence absent from Baseline: approval_requested."
    )
    assert divergence.baseline_evidence == ()
    assert [reference.causal_id for reference in divergence.candidate_evidence] == [
        "approval-request"
    ]
