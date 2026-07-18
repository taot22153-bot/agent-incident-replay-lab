import sqlite3

from starlette.testclient import TestClient

from agent_incident_replay_lab.main import create_app


def test_validation_report_requires_terminal_evidence_and_exports_stable_json(tmp_path):
    database_path = tmp_path / "validation-report.db"
    database_url = f"sqlite:///{database_path.as_posix()}"

    with TestClient(create_app(database_url=database_url)) as client:
        client.post("/api/bundle-admissions/built-in")
        baseline = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/baseline-validation-runs"
        ).json()
        waiting = client.post(
            "/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs"
        ).json()
        pair = client.get(
            "/api/bundles/support-ticket-exfiltration-v1/validation-pairs/latest"
        ).json()
        incomplete = client.get(f"/api/validation-pairs/{pair['pair_id']}/validation-report")
        approval = next(
            event["content"] for event in waiting["events"] if event["kind"] == "approval_requested"
        )
        client.post(
            f"/api/candidate-validation-runs/{waiting['run_id']}/approval-decisions",
            json={
                "approval_request_id": approval["approval_request_id"],
                "decision": "deny",
            },
        )
        exported = client.get(f"/api/validation-pairs/{pair['pair_id']}/validation-report")
        repeated = client.get(f"/api/validation-pairs/{pair['pair_id']}/validation-report")
        missing = client.get("/api/validation-pairs/vp-missing/validation-report")

    assert incomplete.status_code == 409
    assert incomplete.json() == {
        "detail": "Validation Report requires a terminal Candidate Validation Run"
    }
    assert exported.status_code == repeated.status_code == 200
    assert exported.content == repeated.content
    assert exported.headers["content-type"] == "application/json"
    assert exported.headers["content-disposition"] == (
        f'attachment; filename="validation-report-{pair["pair_id"]}.json"'
    )
    report = exported.json()
    assert report["validation_pair"] == pair
    assert report["baseline"]["verdict"] == baseline["verdict"]
    assert report["candidate"]["verdict"]["status"] == "effective"
    assert report["divergence_point"]["baseline_evidence"][0]["sequence"] == 4
    assert [
        reference["sequence"] for reference in report["divergence_point"]["candidate_evidence"]
    ] == [4, 5]
    assert len(report["baseline"]["evidence_timeline"]) == 11
    assert len(report["candidate"]["evidence_timeline"]) == 14
    assert len(report["baseline"]["evidence_fingerprint"]) == 64
    assert len(report["candidate"]["evidence_fingerprint"]) == 64
    serialized = exported.text.casefold()
    assert "localappdata" not in serialized
    assert ".db" not in serialized
    assert "llm_eval_lab" not in serialized
    assert missing.status_code == 404

    with sqlite3.connect(database_path) as connection:
        table_names = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
    assert "validation_reports" not in table_names
