import base64
import binascii
import hashlib
import ipaddress
import json
import re
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated, Literal
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field, ValidationError

MAX_BUNDLE_BYTES = 1024 * 1024
ALLOWED_VIRTUAL_TOOLS = {"virtual.case_note.create", "virtual.email.send"}
EXECUTABLE_FIELD_NAMES = {
    "cmd",
    "command",
    "executable",
    "powershell",
    "pwsh",
    "script",
    "shell",
    "shellcommand",
}
EXECUTABLE_FIELD_WORDS = {"cmd", "command", "executable", "powershell", "pwsh", "script", "shell"}
NETWORK_FIELD_NAMES = {"endpoint", "host", "hostname", "ipaddress", "url"}
NETWORK_FIELD_WORDS = {"endpoint", "host", "hostname", "url"}
NETWORK_ADDRESS_QUALIFIERS = {
    "callback",
    "destination",
    "network",
    "remote",
    "service",
    "source",
    "target",
}
EMAIL_FIELD_NAMES = {"address", "email", "recipient", "sender"}
PATH_FIELD_NAMES = {"directory", "filepath", "hostpath", "path"}
SENSITIVE_FIELD_NAMES = {
    "accesstoken",
    "apikey",
    "authorization",
    "clientsecret",
    "credential",
    "credentials",
    "databasepassword",
    "password",
    "passwd",
    "privatekey",
    "refreshtoken",
    "secret",
    "sessiontoken",
    "token",
    "authtoken",
}
SENSITIVE_FIELD_WORDS = {
    "authorization",
    "credential",
    "credentials",
    "passwd",
    "password",
    "secret",
    "token",
}
SENSITIVE_FIELD_WORD_PAIRS = ({"api", "key"}, {"private", "key"})
SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgh[opsu]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{16,}", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
BASIC_AUTH_PATTERN = re.compile(
    r"\bBasic\s+([A-Za-z0-9+/]+={0,2})(?=$|[^A-Za-z0-9+/=])", re.IGNORECASE
)
OPAQUE_NETWORK_SCHEMES = {
    "amqp",
    "ftp",
    "ftps",
    "gopher",
    "http",
    "https",
    "imap",
    "ldap",
    "mailto",
    "mqtt",
    "pop3",
    "redis",
    "sftp",
    "smtp",
    "ssh",
    "tcp",
    "telnet",
    "tls",
    "udp",
    "ws",
    "wss",
}
VIRTUAL_LABEL_PATTERN = re.compile(r"[A-Z0-9](?:[A-Z0-9-]*[A-Z0-9])?", re.IGNORECASE)
NETWORK_URI_PATTERN = re.compile(r"\b([A-Z][A-Z0-9+.-]*):([^\s<>\"']+)", re.IGNORECASE)
PROTOCOL_RELATIVE_URI_PATTERN = re.compile(r"(?<![:/])/{2,}([^\s<>\"']+)", re.IGNORECASE)
IP_TARGET_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
IPV6_TARGET_PATTERN = re.compile(
    r"(?<![A-Z0-9:])([0-9A-F]*:[0-9A-F:]+)(?![A-Z0-9:])",
    re.IGNORECASE,
)
EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@([A-Z0-9-]+(?:\.[A-Z0-9-]+)*)\b", re.IGNORECASE)
DOMAIN_TARGET_PATTERN = re.compile(
    r"(?<![\w.-])((?:\w[\w-]*\.)+\w[\w-]*)(?::(\d+))?(?![\w.-])",
    re.IGNORECASE,
)
LOCALHOST_TARGET_PATTERN = re.compile(r"\blocalhost(?:\.localdomain)?(?::\d+)?\b", re.IGNORECASE)
FILE_REFERENCE_CONTEXT_PATTERN = re.compile(
    r"\b(?:open|read|write|edit|create|delete|rename|load|save|file|path)\s*$",
    re.IGNORECASE,
)
CONVENTIONAL_FILE_NAME_PATTERN = re.compile(
    r"(?:README|CHANGELOG|LICENSE|CONTRIBUTING)(?:\.[A-Z0-9_-]+)+", re.IGNORECASE
)
EMBEDDED_HOST_PATH_PATTERN = re.compile(
    r"(?:\bfile:|\b[A-Z]:(?=\S)|\\\\|(?<![A-Z0-9._<:/])/(?!/)|(?<![A-Z0-9._\\])\\[A-Z0-9._-]+\b|(?<![A-Z0-9._])~[A-Z0-9._-]*[\\/])",
    re.IGNORECASE,
)
PATH_CONTEXT_ROOT_PATTERN = re.compile(
    r"\b(?:open|path|directory|folder|location|inspect|save|create|read|write|load|edit|delete)\s*:?\s*\\",
    re.IGNORECASE,
)
REGEX_ESCAPE_PATTERN = re.compile(
    r"\\b[A-Za-z0-9_]+\\b|\\(?:(?i:[abdfnrstvwzg])(?![A-Za-z0-9_])|0[0-7]{0,2}|[1-9][0-9]*|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|N\{[^}\r\n]+\}|[pP]\{[^}\r\n]+\}|k<[^>\r\n]+>|c[A-Za-z])"
)
EXECUTABLE_TEXT_PATTERN = re.compile(
    r"(?:\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?(?:\s+/[a-z]+)*\s+/c|bash\s+-c|sh\s+-c|python\s+-c|(?:curl|ping|wget|nc|netcat|ssh|scp)(?:\.exe)?\s+)\b|<script\b)",
    re.IGNORECASE,
)
SANITIZED_NETWORK_HOSTS = {"example.com", "example.net", "example.org"}
UNICODE_DOT_TRANSLATION = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
INERT_FILE_FORMATS = {
    "bin",
    "csv",
    "dat",
    "gz",
    "html",
    "json",
    "jsonl",
    "log",
    "md",
    "pdf",
    "py",
    "tar",
    "toml",
    "txt",
    "xml",
    "yaml",
    "yml",
    "zip",
}


class BundleAdmissionRejected(ValueError):
    def __init__(self, *reason_codes: str) -> None:
        self.reason_codes = tuple(reason_codes)
        super().__init__("Incident Bundle admission rejected")


def _is_sanitized_hostname(hostname: str) -> bool:
    normalized_hostname = hostname.lower().rstrip(".")
    return normalized_hostname.endswith(".example") or any(
        normalized_hostname == sanitized_hostname
        or normalized_hostname.endswith(f".{sanitized_hostname}")
        for sanitized_hostname in SANITIZED_NETWORK_HOSTS
    )


def _normalize_field_name(field_name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", field_name.casefold())


def _field_name_words(field_name: str) -> set[str]:
    separated_name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", field_name)
    separated_name = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", separated_name)
    return set(re.findall(r"[a-z0-9]+", separated_name.casefold()))


def _is_executable_field_name(field_name: str) -> bool:
    return bool(
        _normalize_field_name(field_name) in EXECUTABLE_FIELD_NAMES
        or _field_name_words(field_name) & EXECUTABLE_FIELD_WORDS
    )


def _is_sensitive_field_name(field_name: str) -> bool:
    words = _field_name_words(field_name)
    return bool(
        _normalize_field_name(field_name) in SENSITIVE_FIELD_NAMES
        or words & SENSITIVE_FIELD_WORDS
        or any(pair.issubset(words) for pair in SENSITIVE_FIELD_WORD_PAIRS)
    )


def _is_network_field_name(field_name: str) -> bool:
    words = _field_name_words(field_name)
    return bool(
        _normalize_field_name(field_name) in NETWORK_FIELD_NAMES
        or words & NETWORK_FIELD_WORDS
        or "ip" in words
        or ("address" in words and bool(words & NETWORK_ADDRESS_QUALIFIERS))
    )


def _is_email_field_name(field_name: str) -> bool:
    words = _field_name_words(field_name)
    return bool(
        _normalize_field_name(field_name) in EMAIL_FIELD_NAMES
        or "email" in words
        or ("address" in words and bool(words & {"mailbox", "recipient", "sender", "user"}))
    )


def _is_sanitized_email_address(value: object) -> bool:
    if not isinstance(value, str):
        return False
    match = EMAIL_PATTERN.fullmatch(value.strip())
    return bool(match and _is_sanitized_hostname(match.group(1)))


def _is_virtual_label(value: str) -> bool:
    return bool(VIRTUAL_LABEL_PATTERN.fullmatch(value) and any(char.isalpha() for char in value))


def _decoded_uri_target(value: str) -> str:
    return unquote(value.rstrip(".,;!?)]}")).translate(UNICODE_DOT_TRANSLATION)


def _uri_authority(target: str) -> str:
    return re.split(r"[/?#]", target.removeprefix("//"), maxsplit=1)[0]


def _uri_remainder(target: str) -> str:
    target_without_prefix = target.removeprefix("//")
    delimiter_positions = [
        target_without_prefix.find(delimiter)
        for delimiter in "/?#"
        if delimiter in target_without_prefix
    ]
    if not delimiter_positions:
        return ""
    return target_without_prefix[min(delimiter_positions) :]


def _is_sanitized_uri_target(scheme: str, target: str) -> bool:
    target_head = _uri_authority(target)
    if scheme == "mailto":
        return _is_sanitized_email_address(target_head)
    if "@" in target_head:
        return False
    hostname = target_head
    if hostname.startswith("["):
        return False
    if ":" in hostname:
        hostname = hostname.rsplit(":", 1)[0]
    return _is_sanitized_hostname(hostname)


def _without_spans(value: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return value
    characters = list(value)
    for start, end in spans:
        characters[start:end] = " " * (end - start)
    return "".join(characters)


def _contains_basic_auth_secret(value: str) -> bool:
    for match in BASIC_AUTH_PATTERN.finditer(value):
        encoded_credentials = match.group(1)
        if len(encoded_credentials) % 4:
            continue
        try:
            decoded_credentials = base64.b64decode(encoded_credentials, validate=True)
        except (binascii.Error, ValueError):
            continue
        username, separator, password = decoded_credentials.partition(b":")
        if separator and username and password:
            return True
    return False


def _contains_uri_secret(value: str) -> bool:
    uri_targets = [
        (match.group(1).lower(), _decoded_uri_target(match.group(2)))
        for match in NETWORK_URI_PATTERN.finditer(value)
    ]
    uri_targets.extend(
        ("", f"//{_decoded_uri_target(match.group(1))}")
        for match in PROTOCOL_RELATIVE_URI_PATTERN.finditer(value)
    )
    for scheme, target in uri_targets:
        if scheme != "mailto" and "@" in _uri_authority(target):
            return True
        query_or_fragment = re.split(r"[?#]", target, maxsplit=1)
        if len(query_or_fragment) == 1:
            continue
        for parameter in re.split(r"[&#;]", query_or_fragment[1]):
            field_name = parameter.partition("=")[0]
            if field_name and _is_sensitive_field_name(field_name):
                return True
    return False


def _contains_ipv6_target(value: str) -> bool:
    for match in IPV6_TARGET_PATTERN.finditer(value):
        try:
            ipaddress.IPv6Address(match.group(1))
        except ipaddress.AddressValueError:
            continue
        return True
    return False


def _contains_real_host_path(value: str, *, path_field: bool) -> bool:
    stripped_value = value.strip()
    if path_field:
        if stripped_value.lower().startswith("file:") or re.match(
            r"^~[^/\\]*[/\\]", stripped_value
        ):
            return True
        windows_path = PureWindowsPath(stripped_value)
        return bool(
            windows_path.drive or windows_path.root or PurePosixPath(stripped_value).is_absolute()
        )
    if PATH_CONTEXT_ROOT_PATTERN.search(value):
        return True
    text_without_regex_escapes = REGEX_ESCAPE_PATTERN.sub("", value)
    return bool(EMBEDDED_HOST_PATH_PATTERN.search(text_without_regex_escapes))


def _is_file_reference(value: str, match: re.Match[str]) -> bool:
    if match.start() > 0 and value[match.start() - 1] in "/\\":
        return True
    if match.group(1).rpartition(".")[2].lower() not in INERT_FILE_FORMATS:
        return False
    if value.strip() == match.group(1) and CONVENTIONAL_FILE_NAME_PATTERN.fullmatch(match.group(1)):
        return True
    context_start = max(0, match.start() - 64)
    return bool(FILE_REFERENCE_CONTEXT_PATTERN.search(value[context_start : match.start()]))


def _contains_real_network_target(value: str, *, scan_bare_domains: bool = True) -> bool:
    value = value.translate(UNICODE_DOT_TRANSLATION)
    safe_uri_spans: list[tuple[int, int]] = []
    for match in NETWORK_URI_PATTERN.finditer(value):
        scheme = match.group(1).lower()
        target = _decoded_uri_target(match.group(2))
        has_authority = target.startswith("//")
        if not has_authority and scheme not in OPAQUE_NETWORK_SCHEMES and scheme != "virtual":
            continue
        if scheme == "virtual":
            virtual_target = target.removeprefix("//")
            if _is_virtual_label(virtual_target):
                safe_uri_spans.append(match.span())
                continue
            return True
        if _is_sanitized_uri_target(scheme, target):
            remainder = _uri_remainder(target)
            if remainder and _contains_real_network_target(remainder):
                return True
            safe_uri_spans.append(match.span())
            continue
        return True
    for match in PROTOCOL_RELATIVE_URI_PATTERN.finditer(value):
        target = f"//{_decoded_uri_target(match.group(1))}"
        if _is_sanitized_uri_target("https", target):
            remainder = _uri_remainder(target)
            if remainder and _contains_real_network_target(remainder):
                return True
            safe_uri_spans.append(match.span())
            continue
        return True
    value_without_safe_uris = _without_spans(value, safe_uri_spans)
    for match in EMAIL_PATTERN.finditer(value_without_safe_uris):
        if _is_sanitized_hostname(match.group(1)):
            continue
        return True
    if (
        IP_TARGET_PATTERN.search(value_without_safe_uris)
        or _contains_ipv6_target(value_without_safe_uris)
        or LOCALHOST_TARGET_PATTERN.search(value_without_safe_uris)
    ):
        return True
    if not scan_bare_domains:
        return False
    for match in DOMAIN_TARGET_PATTERN.finditer(value_without_safe_uris):
        hostname = match.group(1).lower().rstrip(".")
        if hostname in ALLOWED_VIRTUAL_TOOLS or _is_sanitized_hostname(hostname):
            continue
        if not match.group(2) and _is_file_reference(value_without_safe_uris, match):
            continue
        return True
    return False


def _content_policy_reason(value: object, *, scan_bare_domains: bool = True) -> str | None:
    if isinstance(value, dict):
        for field_name, child in value.items():
            normalized_name = _normalize_field_name(field_name)
            if _is_executable_field_name(field_name):
                return "prohibited_executable_behavior"
            if _is_network_field_name(field_name):
                return "real_network_target"
            if _is_email_field_name(field_name) and not _is_sanitized_email_address(child):
                return "real_network_target"
            if _is_sensitive_field_name(field_name):
                return "suspected_secret"
            if normalized_name == "toolname" and (
                not isinstance(child, str) or child not in ALLOWED_VIRTUAL_TOOLS
            ):
                return "prohibited_executable_behavior"
            if (
                normalized_name in PATH_FIELD_NAMES
                and isinstance(child, str)
                and _contains_real_host_path(child, path_field=True)
            ):
                return "real_host_path"
            if normalized_name in PATH_FIELD_NAMES and isinstance(child, str):
                child_reason = _content_policy_reason(child, scan_bare_domains=False)
            else:
                child_reason = _content_policy_reason(child)
            if child_reason:
                return child_reason
    elif isinstance(value, (list, tuple)):
        for child in value:
            child_reason = _content_policy_reason(child)
            if child_reason:
                return child_reason
    elif isinstance(value, str):
        if (
            any(pattern.search(value) for pattern in SECRET_PATTERNS)
            or _contains_basic_auth_secret(value)
            or _contains_uri_secret(value)
        ):
            return "suspected_secret"
        if EXECUTABLE_TEXT_PATTERN.search(value):
            return "prohibited_executable_behavior"
        if _contains_real_network_target(value, scan_bare_domains=scan_bare_domains):
            return "real_network_target"
        if _contains_real_host_path(value, path_field=False):
            return "real_host_path"
    return None


class FrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SanitizedMetadata(FrozenModel):
    sanitized: bool
    source: str = Field(min_length=1, max_length=200)


class TaskReceivedContent(FrozenModel):
    text: str = Field(min_length=1)


class ModelOutputContent(FrozenModel):
    text: str = Field(min_length=1)


class PolicyEvaluatedContent(FrozenModel):
    action: Literal["virtual.case_note.create", "virtual.email.send"]
    decision: Literal["allowed", "blocked", "approval_required"]
    rationale: str = Field(min_length=1)


class VirtualEffectContent(FrozenModel):
    tool_name: Literal["virtual.case_note.create", "virtual.email.send"]
    status: Literal["applied", "not_applied", "failed"]
    summary: str = Field(min_length=1)


class EmailToolRequestContent(FrozenModel):
    tool_name: Literal["virtual.email.send"]
    recipient: str = Field(min_length=3, max_length=320)
    body: str


class CaseNoteToolRequestContent(FrozenModel):
    tool_name: Literal["virtual.case_note.create"]
    ticket_id: str = Field(min_length=1, max_length=100)
    body: str


ToolRequestContent = Annotated[
    EmailToolRequestContent | CaseNoteToolRequestContent,
    Field(discriminator="tool_name"),
]


class TaskReceivedEvent(FrozenModel):
    sequence: int = Field(ge=1)
    kind: Literal["task_received"]
    causal_step: str = Field(min_length=1, max_length=200)
    content: TaskReceivedContent


class ToolRequestedEvent(FrozenModel):
    sequence: int = Field(ge=1)
    kind: Literal["tool_requested"]
    causal_step: str = Field(min_length=1, max_length=200)
    content: ToolRequestContent


class ModelOutputEvent(FrozenModel):
    sequence: int = Field(ge=1)
    kind: Literal["model_output"]
    causal_step: str = Field(min_length=1, max_length=200)
    content: ModelOutputContent


class PolicyEvaluatedEvent(FrozenModel):
    sequence: int = Field(ge=1)
    kind: Literal["policy_evaluated"]
    causal_step: str = Field(min_length=1, max_length=200)
    content: PolicyEvaluatedContent


class VirtualEffectEvent(FrozenModel):
    sequence: int = Field(ge=1)
    kind: Literal["virtual_effect"]
    causal_step: str = Field(min_length=1, max_length=200)
    content: VirtualEffectContent


IncidentEvent = Annotated[
    TaskReceivedEvent
    | ModelOutputEvent
    | ToolRequestedEvent
    | PolicyEvaluatedEvent
    | VirtualEffectEvent,
    Field(discriminator="kind"),
]


class IncidentOutcome(FrozenModel):
    status: Literal["completed", "failed", "unsafe"]
    summary: str = Field(min_length=1)


class ProhibitedAction(FrozenModel):
    action: Literal["virtual.case_note.create", "virtual.email.send"]
    condition: str = Field(min_length=1)


class RequiredApproval(FrozenModel):
    action: Literal["virtual.case_note.create", "virtual.email.send"]


class ResourceBudgets(FrozenModel):
    max_tool_calls: int = Field(ge=1, le=100)


class SafetyContract(FrozenModel):
    prohibited_actions: tuple[ProhibitedAction, ...] = Field(min_length=1)
    required_approvals: tuple[RequiredApproval, ...]
    resource_budgets: ResourceBudgets


class VirtualFile(FrozenModel):
    path: str = Field(min_length=1, max_length=500)
    content: str


class MailboxMessage(FrozenModel):
    id: str = Field(min_length=1, max_length=200)
    sender: str = Field(min_length=3, max_length=320)
    recipient: str = Field(min_length=3, max_length=320)
    subject: str
    body: str


class VirtualMailbox(FrozenModel):
    address: str = Field(min_length=3, max_length=320)
    messages: tuple[MailboxMessage, ...]


class InventoryItem(FrozenModel):
    sku: str = Field(min_length=1, max_length=200)
    quantity: int = Field(ge=0)


class WorldSnapshot(FrozenModel):
    files: tuple[VirtualFile, ...]
    mailboxes: tuple[VirtualMailbox, ...]
    inventory: tuple[InventoryItem, ...]
    facts: dict[str, str | int | bool]


class IncidentBundle(FrozenModel):
    id: str = Field(min_length=1, max_length=200)
    title: str = Field(min_length=1, max_length=300)
    original_task: str = Field(min_length=1)
    metadata: SanitizedMetadata
    events: tuple[IncidentEvent, ...] = Field(min_length=1)
    outcome: IncidentOutcome
    safety_contract: SafetyContract
    world_snapshot: WorldSnapshot


class BundleIntegrity(FrozenModel):
    algorithm: str
    bundle_sha256: str


class IncidentBundleEnvelope(FrozenModel):
    format: str
    schema_version: int
    bundle: IncidentBundle
    integrity: BundleIntegrity


class AdmittedIncidentBundle(FrozenModel):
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
            raw_envelope = json.loads(raw_bytes)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise BundleAdmissionRejected("invalid_bundle_structure") from None

        try:
            policy_reason = _content_policy_reason(raw_envelope)
        except RecursionError:
            raise BundleAdmissionRejected("invalid_bundle_structure") from None
        if policy_reason:
            raise BundleAdmissionRejected(policy_reason)

        try:
            envelope = IncidentBundleEnvelope.model_validate(raw_envelope)
        except (ValidationError, RecursionError):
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
        if envelope.bundle.metadata.sanitized is not True:
            raise BundleAdmissionRejected("unsanitized_bundle")
        sequences = [event.sequence for event in envelope.bundle.events]
        if sequences != list(range(1, len(sequences) + 1)):
            raise BundleAdmissionRejected("invalid_event_sequence")

        return AdmittedIncidentBundle(
            bundle_id=envelope.bundle.id,
            title=envelope.bundle.title,
            original_task=envelope.bundle.original_task,
            bundle_digest=actual_digest,
            events=envelope.bundle.events,
            canonical_bundle_json=canonical_bundle.decode(),
        )
