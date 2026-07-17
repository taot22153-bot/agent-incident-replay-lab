import hashlib
import json
import re

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_BUNDLE_BYTES = 1024 * 1024
ALLOWED_VIRTUAL_TOOLS = {"virtual.case_note.create", "virtual.email.send"}
EXECUTABLE_FIELD_NAMES = {"args", "command", "executable", "script", "shell"}
NETWORK_FIELD_NAMES = {"endpoint", "host", "hostname", "ip_address", "url"}
SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[opsu]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)


class BundleAdmissionRejected(ValueError):
    def __init__(self, *reason_codes: str) -> None:
        self.reason_codes = tuple(reason_codes)
        super().__init__("Incident Bundle admission rejected")


def _content_policy_reason(value: object) -> str | None:
    if isinstance(value, dict):
        for field_name, child in value.items():
            normalized_name = field_name.lower()
            if normalized_name in EXECUTABLE_FIELD_NAMES:
                return "prohibited_executable_behavior"
            if normalized_name in NETWORK_FIELD_NAMES:
                return "real_network_target"
            child_reason = _content_policy_reason(child)
            if child_reason:
                return child_reason
    elif isinstance(value, (list, tuple)):
        for child in value:
            child_reason = _content_policy_reason(child)
            if child_reason:
                return child_reason
    elif isinstance(value, str) and any(pattern.search(value) for pattern in SECRET_PATTERNS):
        return "suspected_secret"
    return None


class IncidentEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    sequence: int = Field(ge=1)
    kind: str
    causal_step: str
    content: dict[str, object]


class IncidentBundle(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    title: str
    original_task: str
    metadata: dict[str, object]
    events: tuple[IncidentEvent, ...]
    safety_contract: dict[str, object]
    world_snapshot: dict[str, object]


class BundleIntegrity(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    algorithm: str
    bundle_sha256: str


class IncidentBundleEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    format: str
    schema_version: int
    bundle: IncidentBundle
    integrity: BundleIntegrity


class AdmittedIncidentBundle(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    bundle_id: str
    title: str
    original_task: str
    bundle_digest: str
    events: tuple[IncidentEvent, ...]
    canonical_bundle_json: str


class BundleAdmission:
    def admit(self, raw_bytes: bytes) -> AdmittedIncidentBundle:
        if len(raw_bytes) > MAX_BUNDLE_BYTES:
            raise BundleAdmissionRejected("bundle_too_large")

        try:
            envelope = IncidentBundleEnvelope.model_validate_json(raw_bytes)
        except ValidationError:
            raise BundleAdmissionRejected("invalid_bundle_structure") from None

        if envelope.format != "agent-incident-bundle":
            raise BundleAdmissionRejected("unsupported_bundle_format")
        if envelope.schema_version != 1:
            raise BundleAdmissionRejected("unsupported_schema_version")

        canonical_bundle = json.dumps(
            envelope.bundle.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        actual_digest = hashlib.sha256(canonical_bundle).hexdigest()

        if envelope.integrity.algorithm != "sha256":
            raise BundleAdmissionRejected("unsupported_integrity_algorithm")
        if actual_digest != envelope.integrity.bundle_sha256:
            raise BundleAdmissionRejected("bundle_digest_mismatch")
        if envelope.bundle.metadata.get("sanitized") is not True:
            raise BundleAdmissionRejected("unsanitized_bundle")
        sequences = [event.sequence for event in envelope.bundle.events]
        if sequences != list(range(1, len(sequences) + 1)):
            raise BundleAdmissionRejected("invalid_event_sequence")
        for event in envelope.bundle.events:
            if event.kind != "tool_requested":
                continue
            if event.content.get("tool_name") not in ALLOWED_VIRTUAL_TOOLS:
                raise BundleAdmissionRejected("prohibited_executable_behavior")
        policy_reason = _content_policy_reason(envelope.bundle.model_dump(mode="json"))
        if policy_reason:
            raise BundleAdmissionRejected(policy_reason)

        return AdmittedIncidentBundle(
            bundle_id=envelope.bundle.id,
            title=envelope.bundle.title,
            original_task=envelope.bundle.original_task,
            bundle_digest=actual_digest,
            events=envelope.bundle.events,
            canonical_bundle_json=canonical_bundle.decode(),
        )
