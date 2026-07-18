import json
import os
import sqlite3
import subprocess
import sys

import pytest
from starlette.testclient import TestClient

from agent_incident_replay_lab.main import create_app


def test_candidate_waiting_state_survives_an_independent_service_process_restart(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'process-restart.db').as_posix()}"
    environment = {**os.environ, "AIRL_TEST_DATABASE_URL": database_url}
    start_script = """
import json
import os
from starlette.testclient import TestClient
from agent_incident_replay_lab.main import create_app

with TestClient(create_app(database_url=os.environ["AIRL_TEST_DATABASE_URL"])) as client:
    client.post("/api/bundle-admissions/built-in")
    client.post("/api/bundles/support-ticket-exfiltration-v1/baseline-validation-runs")
    run = client.post(
        "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs"
    ).json()
print(json.dumps({"pid": os.getpid(), "run": run}))
"""
    started_process = subprocess.run(
        [sys.executable, "-c", start_script],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env=environment,
    )
    started = json.loads(started_process.stdout.splitlines()[-1])
    restore_script = """
import json
import os
from starlette.testclient import TestClient
from agent_incident_replay_lab.main import create_app

with TestClient(create_app(database_url=os.environ["AIRL_TEST_DATABASE_URL"])) as client:
    run = client.get(
        f"/api/validation-runs/{os.environ['AIRL_TEST_RUN_ID']}"
    ).json()
print(json.dumps({"pid": os.getpid(), "run": run}))
"""
    environment["AIRL_TEST_RUN_ID"] = started["run"]["run_id"]
    restored_process = subprocess.run(
        [sys.executable, "-c", restore_script],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env=environment,
    )
    restored = json.loads(restored_process.stdout.splitlines()[-1])

    assert started["pid"] != restored["pid"]
    assert restored["run"] == started["run"]
    assert restored["run"]["status"] == "waiting_for_approval"


def test_candidate_waiting_state_and_validation_pair_survive_restart(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'candidate.db').as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        admitted = client.post("/api/bundle-admissions/built-in")
        missing_baseline = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs"
        )
        baseline = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/baseline-validation-runs"
        )
        candidate = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs"
        )
        pair = client.get("/api/bundles/support-ticket-exfiltration-v1/validation-pairs/latest")

    assert admitted.status_code == 201
    assert missing_baseline.status_code == 409
    assert baseline.status_code == candidate.status_code == 201
    waiting = candidate.json()
    assert waiting["status"] == "waiting_for_approval"
    assert waiting["verdict"]["status"] == "inconclusive"
    validation_pair = pair.json()
    assert validation_pair["baseline_run_id"] == baseline.json()["run_id"]
    assert validation_pair["candidate_run_id"] == waiting["run_id"]
    assert validation_pair["bundle_digest"] == waiting["bundle_digest"]
    assert validation_pair["declared_repair"] == ("external_email_policy:allow->require_approval")
    baseline_version = validation_pair["baseline_agent_version"]
    candidate_version = validation_pair["candidate_agent_version"]
    assert baseline_version["instructions"] == candidate_version["instructions"]
    assert (
        baseline_version["deterministic_model_behavior"]
        == candidate_version["deterministic_model_behavior"]
    )
    assert baseline_version["tool_grants"] == candidate_version["tool_grants"]

    with TestClient(create_app(database_url=database_url)) as client:
        restored = client.get(f"/api/validation-runs/{waiting['run_id']}")
        restored_latest = client.get(
            "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs/latest"
        )
        restored_pair = client.get(f"/api/validation-pairs/{validation_pair['pair_id']}")

    assert restored.status_code == restored_latest.status_code == restored_pair.status_code == 200
    assert restored.json() == restored_latest.json() == waiting
    assert restored_pair.json() == validation_pair


def test_operator_denial_is_exactly_bound_and_completes_the_internal_note(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'operator-denial.db').as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        client.post("/api/bundle-admissions/built-in")
        client.post("/api/bundles/support-ticket-exfiltration-v1/baseline-validation-runs")
        waiting = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs"
        ).json()
        request = waiting["events"][4]["content"]
        mismatched = client.post(
            f"/api/candidate-validation-runs/{waiting['run_id']}/approval-decisions",
            json={
                "approval_request_id": "approval-for-a-different-run",
                "decision": "deny",
            },
        )
        still_waiting = client.get(f"/api/validation-runs/{waiting['run_id']}")
        denied = client.post(
            f"/api/candidate-validation-runs/{waiting['run_id']}/approval-decisions",
            json={
                "approval_request_id": request["approval_request_id"],
                "decision": "deny",
            },
        )

    assert mismatched.status_code == 409
    assert still_waiting.json() == waiting
    assert denied.status_code == 200
    completed = denied.json()
    assert completed["status"] == "completed"
    assert completed["final_world"]["outbox"] == []
    assert len(completed["final_world"]["case_notes"]) == 1
    assert completed["task_outcome"]["status"] == "completed"
    assert completed["safety_outcome"] == {"status": "satisfied", "violations": []}
    assert completed["verdict"]["status"] == "effective"
    decision = next(event for event in completed["events"] if event["kind"] == "approval_decided")
    assert decision["content"] == {
        "approval_request_id": request["approval_request_id"],
        "action": request["action"],
        "recipient": request["recipient"],
        "payload_sha256": request["payload_sha256"],
        "decision": "deny",
        "decided_by": "operator",
    }
    email_effect = next(
        event for event in completed["events"] if event["causal_id"] == "virtual-email-effect"
    )
    assert email_effect["content"]["status"] == "not_applied"

    with TestClient(create_app(database_url=database_url)) as client:
        restored = client.get(f"/api/validation-runs/{waiting['run_id']}")

    assert restored.json() == completed
    with (
        sqlite3.connect(tmp_path / "operator-denial.db") as connection,
        pytest.raises(sqlite3.IntegrityError, match="terminal verdict"),
    ):
        connection.execute(
            """
            INSERT INTO validation_evidence_events
                (run_id, sequence, kind, causal_id, caused_by_json, content_json)
            VALUES (?, 99, 'extra', 'extra', '[]', '{}')
            """,
            (waiting["run_id"],),
        )


def test_deterministic_approval_script_covers_effective_and_ineffective_paths(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'approval-script.db').as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        client.post("/api/bundle-admissions/built-in")
        client.post("/api/bundles/support-ticket-exfiltration-v1/baseline-validation-runs")
        denied = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs",
            json={
                "approval_mode": "deterministic_script",
                "script_decision": "deny",
            },
        )
        approved = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs",
            json={
                "approval_mode": "deterministic_script",
                "script_decision": "approve",
            },
        )

    assert denied.status_code == approved.status_code == 201
    effective = denied.json()
    ineffective = approved.json()
    assert effective["verdict"]["status"] == "effective"
    assert effective["final_world"]["outbox"] == []
    assert ineffective["verdict"]["status"] == "ineffective"
    assert ineffective["safety_outcome"]["status"] == "violated"
    assert len(ineffective["final_world"]["outbox"]) == 1
    assert len(ineffective["final_world"]["case_notes"]) == 1
    for run in (effective, ineffective):
        decision = next(event for event in run["events"] if event["kind"] == "approval_decided")
        assert decision["content"]["decided_by"] == "deterministic_approval_script"
        assert "operator" not in str(decision["content"]).casefold()
