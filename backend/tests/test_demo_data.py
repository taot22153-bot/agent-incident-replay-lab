import json
import sqlite3
from datetime import UTC, datetime

import pytest
from starlette.testclient import TestClient

import agent_incident_replay_lab.demo_data as demo_data_module
from agent_incident_replay_lab.database import (
    AgentVersionRecord,
    IncidentBundleRecord,
    create_session_factory,
)
from agent_incident_replay_lab.demo_data import (
    BUILTIN_BUNDLE_ID,
    DemoDataResetter,
    verify_demo_reproducibility,
)
from agent_incident_replay_lab.main import create_app


def test_demo_reset_removes_only_builtin_derived_evidence(tmp_path):
    database_path = tmp_path / "demo-reset.db"
    database_url = f"sqlite:///{database_path.as_posix()}"
    with TestClient(create_app(database_url=database_url)) as client:
        client.post("/api/bundle-admissions/built-in")
        client.post(f"/api/bundles/{BUILTIN_BUNDLE_ID}/incident-reconstruction")
        client.post(f"/api/bundles/{BUILTIN_BUNDLE_ID}/baseline-validation-runs")
        client.post(
            f"/api/bundles/{BUILTIN_BUNDLE_ID}/candidate-validation-runs",
            json={"approval_mode": "deterministic_script", "script_decision": "deny"},
        )

    factory = create_session_factory(database_url)
    with factory() as session:
        session.add(
            IncidentBundleRecord(
                bundle_id="imported-investigation-v1",
                title="Imported investigation",
                original_task="Preserve this imported evidence.",
                bundle_digest="f" * 64,
                canonical_bundle_json=json.dumps({"source": "operator-import"}),
                admitted_at=datetime.now(UTC),
            )
        )
        session.add(
            AgentVersionRecord(
                agent_version_id="operator-created-agent-v1",
                definition_json=json.dumps({"owner": "operator"}),
                created_at=datetime.now(UTC),
            )
        )
        session.commit()

        result = DemoDataResetter(session).reset()

    assert result.bundle_seeded is False
    assert result.validation_pairs_removed == 1
    assert result.validation_runs_removed == 2
    assert result.validation_events_removed == 25
    assert result.reconstructions_removed == 1
    assert result.reconstruction_events_removed == 7

    with sqlite3.connect(database_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM incident_bundles").fetchone()[0] == 2
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM incident_bundles WHERE bundle_id = ?",
                ("imported-investigation-v1",),
            ).fetchone()[0]
            == 1
        )
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM agent_versions WHERE agent_version_id = ?",
                ("operator-created-agent-v1",),
            ).fetchone()[0]
            == 1
        )
        assert (
            connection.execute("SELECT COUNT(*) FROM incident_reconstructions").fetchone()[0] == 0
        )
        assert connection.execute("SELECT COUNT(*) FROM validation_pairs").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM validation_runs").fetchone()[0] == 0
        assert (
            connection.execute("SELECT COUNT(*) FROM validation_evidence_events").fetchone()[0] == 0
        )
        delete_triggers = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%deletes'"
            )
        }
    assert {
        "prevent_incident_reconstruction_deletes",
        "prevent_evidence_event_deletes",
        "prevent_validation_run_deletes",
        "prevent_validation_evidence_deletes",
        "prevent_validation_pair_deletes",
    } <= delete_triggers

    with TestClient(create_app(database_url=database_url)) as client:
        assert (
            client.get(f"/api/bundles/{BUILTIN_BUNDLE_ID}/incident-reconstruction").status_code
            == 204
        )
        assert (
            client.get(
                f"/api/bundles/{BUILTIN_BUNDLE_ID}/baseline-validation-runs/latest"
            ).status_code
            == 204
        )
        assert (
            client.post(f"/api/bundles/{BUILTIN_BUNDLE_ID}/incident-reconstruction").status_code
            == 201
        )


def test_three_demo_resets_reproduce_semantic_fingerprints_and_verdicts(tmp_path):
    evidence = verify_demo_reproducibility(
        database_url=f"sqlite:///{(tmp_path / 'reproducibility.db').as_posix()}",
        repetitions=3,
    )

    assert len(evidence.runs) == 3
    assert len({run.baseline_fingerprint for run in evidence.runs}) == 1
    assert len({run.candidate_fingerprint for run in evidence.runs}) == 1
    assert {run.baseline_verdict for run in evidence.runs} == {"ineffective"}
    assert {run.candidate_verdict for run in evidence.runs} == {"effective"}
    assert all(run.approval_attribution == "deterministic_approval_script" for run in evidence.runs)


def test_demo_reset_failure_preserves_data_and_delete_protection(tmp_path, monkeypatch):
    database_path = tmp_path / "failed-reset.db"
    database_url = f"sqlite:///{database_path.as_posix()}"
    with TestClient(create_app(database_url=database_url)) as client:
        client.post("/api/bundle-admissions/built-in")
        client.post(f"/api/bundles/{BUILTIN_BUNDLE_ID}/incident-reconstruction")
        client.post(f"/api/bundles/{BUILTIN_BUNDLE_ID}/baseline-validation-runs")

    factory = create_session_factory(database_url)
    with factory() as session:
        resetter = DemoDataResetter(session)

        def fail_after_triggers_are_dropped(run_ids):
            raise RuntimeError("injected reset failure")

        monkeypatch.setattr(resetter, "_delete_pairs", fail_after_triggers_are_dropped)
        with pytest.raises(RuntimeError, match="injected reset failure"):
            resetter.reset()

    with sqlite3.connect(database_path) as connection:
        delete_triggers = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND name LIKE '%deletes'"
            )
        }
        assert connection.execute("SELECT COUNT(*) FROM validation_runs").fetchone()[0] == 1
        assert (
            connection.execute("SELECT COUNT(*) FROM incident_reconstructions").fetchone()[0] == 1
        )
    assert {
        "prevent_incident_reconstruction_deletes",
        "prevent_evidence_event_deletes",
        "prevent_validation_run_deletes",
        "prevent_validation_evidence_deletes",
        "prevent_validation_pair_deletes",
    } <= delete_triggers


def test_reproducibility_gate_rejects_non_scripted_approval_attribution(tmp_path, monkeypatch):
    monkeypatch.setattr(demo_data_module, "_approval_attribution", lambda events: "operator")

    with pytest.raises(RuntimeError, match="Approval attribution"):
        verify_demo_reproducibility(
            database_url=f"sqlite:///{(tmp_path / 'wrong-attribution.db').as_posix()}",
            repetitions=3,
        )
