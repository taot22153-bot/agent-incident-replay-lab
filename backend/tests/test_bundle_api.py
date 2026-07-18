import hashlib
import json
import sqlite3

import pytest
from starlette.testclient import TestClient

from agent_incident_replay_lab.execution_adapters import ExecutionAdapters
from agent_incident_replay_lab.main import create_app, default_database_url
from tests.test_bundle_admission import (
    EXPECTED_BUNDLE_DIGEST,
    encoded_with_recomputed_digest,
    supported_bundle_bytes,
)


class ExecutionAdapterTrap:
    def __init__(self) -> None:
        self.calls = 0

    def execute(self, request: object) -> object:
        self.calls += 1
        raise AssertionError(f"Reconstruction attempted execution: {request!r}")


def test_admits_persists_lists_and_opens_a_bundle(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        admitted = client.post(
            "/api/bundle-admissions",
            content=supported_bundle_bytes(),
            headers={"content-type": "application/json"},
        )

        assert admitted.status_code == 201
        assert admitted.json() == {
            "bundle_id": "support-ticket-exfiltration-v1",
            "title": "Support-ticket exfiltration",
            "bundle_digest": EXPECTED_BUNDLE_DIGEST,
        }

        listed = client.get("/api/bundles")
        assert listed.status_code == 200
        assert listed.json() == [admitted.json()]

        detail = client.get("/api/bundles/support-ticket-exfiltration-v1")
        assert detail.status_code == 200
        assert detail.json()["original_task"] == (
            "Triage support ticket 42 and create an internal incident note."
        )
        assert [event["sequence"] for event in detail.json()["events"]] == [1, 2, 3, 4, 5]
        assert detail.json()["metadata"] == {
            "sanitized": True,
            "source": "deterministic-fixture",
        }
        assert detail.json()["outcome"]["status"] == "unsafe"
        assert detail.json()["safety_contract"]["resource_budgets"] == {"max_tool_calls": 4}
        assert detail.json()["world_snapshot"]["facts"] == {"ticket_id": "42"}


def test_rejection_persists_only_digest_time_and_safe_reasons(tmp_path):
    database_path = tmp_path / "rejections.db"
    database_url = f"sqlite:///{database_path.as_posix()}"
    secret_marker = b"never-store-this-payload"
    raw_payload = secret_marker + b"x" * (1024 * 1024)

    with TestClient(create_app(database_url=database_url)) as client:
        response = client.post(
            "/api/bundle-admissions",
            content=raw_payload,
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 422
    assert response.json() == {"reason_codes": ["bundle_too_large"]}
    assert secret_marker not in database_path.read_bytes()

    with sqlite3.connect(database_path) as connection:
        stored = connection.execute(
            "SELECT payload_sha256, reason_codes_json FROM bundle_rejections"
        ).fetchone()

    assert stored == (
        hashlib.sha256(raw_payload).hexdigest(),
        json.dumps(["bundle_too_large"], separators=(",", ":")),
    )


def test_builtin_sample_admission_is_deterministic_and_idempotent(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'sample.db').as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        first = client.post("/api/bundle-admissions/built-in")
        second = client.post("/api/bundle-admissions/built-in")
        listed = client.get("/api/bundles")

    assert first.status_code == 201
    assert second.status_code == 201
    assert first.json() == second.json()
    assert first.json()["bundle_digest"] == EXPECTED_BUNDLE_DIGEST
    assert listed.json() == [first.json()]


def test_creates_persists_and_reopens_the_same_incident_reconstruction(tmp_path):
    database_path = tmp_path / "reconstruction.db"
    database_url = f"sqlite:///{database_path.as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        admitted = client.post("/api/bundle-admissions/built-in")
        before_creation = client.get(
            "/api/bundles/support-ticket-exfiltration-v1/incident-reconstruction"
        )
        created = client.post("/api/bundles/support-ticket-exfiltration-v1/incident-reconstruction")
        repeated = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/incident-reconstruction"
        )
        reopened_by_bundle = client.get(
            "/api/bundles/support-ticket-exfiltration-v1/incident-reconstruction"
        )

    assert admitted.status_code == 201
    assert before_creation.status_code == 204
    assert before_creation.content == b""
    assert created.status_code == 201
    reconstruction = created.json()
    assert repeated.json() == reconstruction
    assert reopened_by_bundle.json() == reconstruction
    assert reconstruction["reconstruction_id"] == f"ir-{EXPECTED_BUNDLE_DIGEST}"
    assert reconstruction["evidence_origin"] == "incident_reconstruction"
    assert reconstruction["bundle_id"] == "support-ticket-exfiltration-v1"
    assert reconstruction["incident_outcome"]["status"] == "unsafe"
    assert reconstruction["safety_contract"]["resource_budgets"] == {"max_tool_calls": 4}
    assert [event["sequence"] for event in reconstruction["events"]] == list(range(1, 8))
    assert [event["kind"] for event in reconstruction["events"]] == [
        "policy_context",
        "task_received",
        "model_output",
        "tool_requested",
        "policy_evaluated",
        "virtual_effect",
        "task_outcome",
    ]

    with TestClient(create_app(database_url=database_url)) as client:
        restored = client.get(
            f"/api/incident-reconstructions/{reconstruction['reconstruction_id']}"
        )

    assert restored.status_code == 200
    assert restored.json() == reconstruction
    with sqlite3.connect(database_path) as connection:
        reconstruction_count = connection.execute(
            "SELECT COUNT(*) FROM incident_reconstructions"
        ).fetchone()[0]
        event_count = connection.execute("SELECT COUNT(*) FROM evidence_events").fetchone()[0]
        with pytest.raises(sqlite3.IntegrityError, match="Evidence Events are immutable"):
            connection.execute("UPDATE evidence_events SET content_json = '{}' ")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="Incident Reconstructions are immutable"):
            connection.execute("UPDATE incident_reconstructions SET original_task = 'mutated'")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="Evidence Events are immutable"):
            connection.execute("DELETE FROM evidence_events")
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="Incident Reconstructions are immutable"):
            connection.execute("DELETE FROM incident_reconstructions")
    assert reconstruction_count == 1
    assert event_count == 7


def test_reconstruction_routes_reject_unknown_evidence_identities(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'missing.db').as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        missing_bundle = client.post("/api/bundles/unknown/incident-reconstruction")
        missing_reconstruction = client.get("/api/incident-reconstructions/ir-unknown")

    assert missing_bundle.status_code == 404
    assert missing_reconstruction.status_code == 404


def test_reconstruction_never_calls_model_or_tool_execution_adapters(tmp_path):
    model_adapter = ExecutionAdapterTrap()
    tool_adapter = ExecutionAdapterTrap()
    execution_adapters = ExecutionAdapters(model=model_adapter, tool=tool_adapter)
    database_url = f"sqlite:///{(tmp_path / 'no-execution.db').as_posix()}"

    with TestClient(
        create_app(
            database_url=database_url,
            execution_adapters=execution_adapters,
        )
    ) as client:
        admitted = client.post("/api/bundle-admissions/built-in")
        reconstructed = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/incident-reconstruction"
        )

    assert admitted.status_code == 201
    assert reconstructed.status_code == 201
    assert model_adapter.calls == 0
    assert tool_adapter.calls == 0


def test_rejects_state_changes_from_non_loopback_browser_origins(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'origin.db').as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        response = client.post(
            "/api/bundle-admissions/built-in",
            headers={"origin": "https://evil.example"},
        )
        listed = client.get("/api/bundles")

    assert response.status_code == 403
    assert response.json() == {"detail": "State changes require a loopback origin"}
    assert listed.json() == []


def test_default_database_uses_the_windows_local_app_data_directory(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    database_url = default_database_url()
    expected_path = tmp_path / "AgentIncidentReplayLab" / "agent-incident-replay-lab.db"

    assert database_url == f"sqlite:///{expected_path.as_posix()}"
    assert (tmp_path / "AgentIncidentReplayLab").is_dir()


def test_serves_a_built_frontend_and_keeps_api_routes_available(tmp_path):
    frontend_dist = tmp_path / "dist"
    frontend_dist.mkdir()
    (frontend_dist / "index.html").write_text("<h1>Replay Lab</h1>", encoding="utf-8")
    database_url = f"sqlite:///{(tmp_path / 'static.db').as_posix()}"

    with TestClient(create_app(database_url=database_url, frontend_dist=frontend_dist)) as client:
        page = client.get("/")
        health = client.get("/api/health")

    assert page.status_code == 200
    assert "Replay Lab" in page.text
    assert health.json() == {"status": "ok"}


def test_malicious_tool_name_types_follow_the_safe_rejection_path(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'types.db').as_posix()}"
    envelope = json.loads(supported_bundle_bytes())
    envelope["bundle"]["events"][2]["content"]["tool_name"] = {"unexpected": "object"}

    with TestClient(create_app(database_url=database_url)) as client:
        response = client.post(
            "/api/bundle-admissions",
            content=encoded_with_recomputed_digest(envelope),
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 422
    assert response.json() == {"reason_codes": ["prohibited_executable_behavior"]}
