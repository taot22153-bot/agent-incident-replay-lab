import hashlib
import json
import sqlite3

from starlette.testclient import TestClient

from agent_incident_replay_lab.main import create_app, default_database_url
from tests.test_bundle_admission import (
    EXPECTED_BUNDLE_DIGEST,
    encoded_with_recomputed_digest,
    supported_bundle_bytes,
)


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
        assert [event["sequence"] for event in detail.json()["events"]] == [1, 2, 3]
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
