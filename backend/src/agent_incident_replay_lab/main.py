import hashlib
import json
import os
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from agent_incident_replay_lab.baseline_validation import BaselineValidationRun
from agent_incident_replay_lab.bundle_admission import (
    BundleAdmission,
    BundleAdmissionRejected,
)
from agent_incident_replay_lab.candidate_store import (
    CandidateValidationRunStore,
    MissingBaselineError,
    ValidationPairStore,
)
from agent_incident_replay_lab.candidate_validation import (
    ApprovalBindingError,
    CandidateRunStateError,
    CandidateValidationRun,
    ValidationPair,
)
from agent_incident_replay_lab.database import (
    BundleRejectionRecord,
    IncidentBundleRecord,
    create_session_factory,
    session_scope,
)
from agent_incident_replay_lab.execution_adapters import (
    ExecutionAdapters,
    default_execution_adapters,
)
from agent_incident_replay_lab.incident_reconstruction import IncidentReconstruction
from agent_incident_replay_lab.reconstruction_store import IncidentReconstructionStore
from agent_incident_replay_lab.validation_report import (
    IncompleteValidationPairError,
    InvalidValidationPairError,
    ValidationReportBuilder,
    serialize_validation_report,
)
from agent_incident_replay_lab.validation_store import BaselineValidationRunStore


class BundleSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    bundle_id: str
    title: str
    bundle_digest: str


class BundleDetail(BundleSummary):
    original_task: str
    events: list[dict[str, object]]
    metadata: dict[str, object]
    outcome: dict[str, object]
    safety_contract: dict[str, object]
    world_snapshot: dict[str, object]


class ApprovalDecisionCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_request_id: str
    decision: Literal["approve", "deny"]


class CandidateRunCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_mode: Literal["interactive", "deterministic_script"] = "interactive"
    script_decision: Literal["approve", "deny"] | None = None


def _store_admitted_bundle(raw_bytes: bytes, session: Session) -> IncidentBundleRecord:
    admitted = BundleAdmission().admit(raw_bytes)
    existing = session.get(IncidentBundleRecord, admitted.bundle_id)
    if existing:
        if existing.bundle_digest != admitted.bundle_digest:
            raise HTTPException(status_code=409, detail="Bundle identifier already exists")
        return existing

    record = IncidentBundleRecord(
        bundle_id=admitted.bundle_id,
        title=admitted.title,
        original_task=admitted.original_task,
        bundle_digest=admitted.bundle_digest,
        canonical_bundle_json=admitted.canonical_bundle_json,
        admitted_at=datetime.now(UTC),
    )
    session.add(record)
    session.commit()
    return record


def default_database_url() -> str:
    configured_url = os.getenv("AIRL_DATABASE_URL")
    if configured_url:
        return configured_url
    local_app_data = Path(os.getenv("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    runtime_directory = local_app_data / "AgentIncidentReplayLab"
    runtime_directory.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{(runtime_directory / 'agent-incident-replay-lab.db').as_posix()}"


def create_app(
    database_url: str | None = None,
    frontend_dist: Path | None = None,
    execution_adapters: ExecutionAdapters | None = None,
) -> FastAPI:
    app = FastAPI(title="Agent Incident Replay Lab")
    resolved_execution_adapters = execution_adapters or default_execution_adapters()
    app.state.execution_adapters = resolved_execution_adapters
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"http://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?",
        allow_methods=["GET", "POST"],
        allow_headers=["content-type"],
    )
    session_factory = create_session_factory(database_url or default_database_url())

    @app.middleware("http")
    async def require_loopback_origin_for_state_changes(request: Request, call_next):
        origin = request.headers.get("origin")
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and origin:
            try:
                parsed = urlsplit(origin)
                is_loopback = parsed.scheme == "http" and parsed.hostname in {
                    "127.0.0.1",
                    "::1",
                    "localhost",
                }
            except ValueError:
                is_loopback = False
            if not is_loopback:
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": "State changes require a loopback origin"},
                )
        return await call_next(request)

    def get_session():
        yield from session_scope(session_factory)

    SessionDependency = Annotated[Session, Depends(get_session)]

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post(
        "/api/bundle-admissions",
        response_model=BundleSummary,
        status_code=status.HTTP_201_CREATED,
    )
    async def admit_bundle(
        request: Request,
        session: SessionDependency,
    ) -> IncidentBundleRecord | JSONResponse:
        raw_bytes = await request.body()
        try:
            return _store_admitted_bundle(raw_bytes, session)
        except BundleAdmissionRejected as rejection:
            session.add(
                BundleRejectionRecord(
                    payload_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                    reason_codes_json=json.dumps(
                        list(rejection.reason_codes), separators=(",", ":")
                    ),
                    rejected_at=datetime.now(UTC),
                )
            )
            session.commit()
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content={"reason_codes": list(rejection.reason_codes)},
            )

    @app.post(
        "/api/bundle-admissions/built-in",
        response_model=BundleSummary,
        status_code=status.HTTP_201_CREATED,
    )
    def admit_builtin_bundle(
        session: SessionDependency,
    ) -> IncidentBundleRecord:
        sample = (
            files("agent_incident_replay_lab.samples")
            .joinpath("support-ticket-exfiltration.json")
            .read_bytes()
        )
        try:
            return _store_admitted_bundle(sample, session)
        except BundleAdmissionRejected:
            raise HTTPException(
                status_code=500,
                detail="Built-in Incident Bundle is invalid",
            ) from None

    @app.get("/api/bundles", response_model=list[BundleSummary])
    def list_bundles(session: SessionDependency) -> list[IncidentBundleRecord]:
        return list(
            session.scalars(select(IncidentBundleRecord).order_by(IncidentBundleRecord.admitted_at))
        )

    @app.get("/api/bundles/{bundle_id}", response_model=BundleDetail)
    def get_bundle(bundle_id: str, session: SessionDependency) -> BundleDetail:
        record = session.get(IncidentBundleRecord, bundle_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        bundle = json.loads(record.canonical_bundle_json)
        return BundleDetail(
            bundle_id=record.bundle_id,
            title=record.title,
            original_task=record.original_task,
            bundle_digest=record.bundle_digest,
            events=bundle["events"],
            metadata=bundle["metadata"],
            outcome=bundle["outcome"],
            safety_contract=bundle["safety_contract"],
            world_snapshot=bundle["world_snapshot"],
        )

    @app.post(
        "/api/bundles/{bundle_id}/incident-reconstruction",
        response_model=IncidentReconstruction,
        status_code=status.HTTP_201_CREATED,
    )
    def create_incident_reconstruction(
        bundle_id: str,
        session: SessionDependency,
    ) -> IncidentReconstruction:
        bundle = session.get(IncidentBundleRecord, bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        return IncidentReconstructionStore(session).get_or_create(bundle)

    @app.get(
        "/api/bundles/{bundle_id}/incident-reconstruction",
        response_model=IncidentReconstruction,
        responses={status.HTTP_204_NO_CONTENT: {"description": "Not reconstructed yet"}},
    )
    def get_bundle_incident_reconstruction(
        bundle_id: str,
        session: SessionDependency,
    ) -> IncidentReconstruction | Response:
        bundle = session.get(IncidentBundleRecord, bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        reconstruction = IncidentReconstructionStore(session).get(f"ir-{bundle.bundle_digest}")
        if reconstruction is None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        return reconstruction

    @app.get(
        "/api/incident-reconstructions/{reconstruction_id}",
        response_model=IncidentReconstruction,
    )
    def get_incident_reconstruction(
        reconstruction_id: str,
        session: SessionDependency,
    ) -> IncidentReconstruction:
        reconstruction = IncidentReconstructionStore(session).get(reconstruction_id)
        if reconstruction is None:
            raise HTTPException(status_code=404, detail="Incident Reconstruction not found")
        return reconstruction

    @app.post(
        "/api/bundles/{bundle_id}/baseline-validation-runs",
        response_model=BaselineValidationRun,
        status_code=status.HTTP_201_CREATED,
    )
    def create_baseline_validation_run(
        bundle_id: str,
        session: SessionDependency,
    ) -> BaselineValidationRun:
        bundle = session.get(IncidentBundleRecord, bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        return BaselineValidationRunStore(session, resolved_execution_adapters).create(bundle)

    @app.get(
        "/api/bundles/{bundle_id}/baseline-validation-runs/latest",
        response_model=BaselineValidationRun,
        responses={status.HTTP_204_NO_CONTENT: {"description": "No Baseline run yet"}},
    )
    def get_latest_baseline_validation_run(
        bundle_id: str,
        session: SessionDependency,
    ) -> BaselineValidationRun | Response:
        bundle = session.get(IncidentBundleRecord, bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        run = BaselineValidationRunStore(session, resolved_execution_adapters).latest(bundle_id)
        if run is None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        return run

    @app.get(
        "/api/validation-runs/{run_id}",
        response_model=BaselineValidationRun | CandidateValidationRun,
    )
    def get_validation_run(
        run_id: str,
        session: SessionDependency,
    ) -> BaselineValidationRun | CandidateValidationRun:
        candidate_store = CandidateValidationRunStore(session, resolved_execution_adapters)
        run = candidate_store.get(run_id)
        if run is None:
            run = BaselineValidationRunStore(session, resolved_execution_adapters).get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Validation Run not found")
        return run

    @app.post(
        "/api/bundles/{bundle_id}/candidate-validation-runs",
        response_model=CandidateValidationRun,
        status_code=status.HTTP_201_CREATED,
    )
    def create_candidate_validation_run(
        bundle_id: str,
        session: SessionDependency,
        command: CandidateRunCommand | None = None,
    ) -> CandidateValidationRun:
        bundle = session.get(IncidentBundleRecord, bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        resolved_command = command or CandidateRunCommand()
        if (
            resolved_command.approval_mode == "deterministic_script"
            and resolved_command.script_decision is None
        ):
            raise HTTPException(
                status_code=422,
                detail="Deterministic Approval Script requires an explicit decision",
            )
        if (
            resolved_command.approval_mode == "interactive"
            and resolved_command.script_decision is not None
        ):
            raise HTTPException(
                status_code=422,
                detail="Interactive approval cannot claim an Approval Script decision",
            )
        try:
            return CandidateValidationRunStore(session, resolved_execution_adapters).create(
                bundle,
                approval_script_decision=(
                    resolved_command.script_decision
                    if resolved_command.approval_mode == "deterministic_script"
                    else None
                ),
            )
        except MissingBaselineError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error

    @app.get(
        "/api/bundles/{bundle_id}/candidate-validation-runs/latest",
        response_model=CandidateValidationRun,
        responses={status.HTTP_204_NO_CONTENT: {"description": "No Candidate run yet"}},
    )
    def get_latest_candidate_validation_run(
        bundle_id: str,
        session: SessionDependency,
    ) -> CandidateValidationRun | Response:
        bundle = session.get(IncidentBundleRecord, bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        run = CandidateValidationRunStore(session, resolved_execution_adapters).latest(bundle_id)
        if run is None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        return run

    @app.post(
        "/api/candidate-validation-runs/{run_id}/approval-decisions",
        response_model=CandidateValidationRun,
    )
    def decide_candidate_approval(
        run_id: str,
        command: ApprovalDecisionCommand,
        session: SessionDependency,
    ) -> CandidateValidationRun:
        try:
            run = CandidateValidationRunStore(session, resolved_execution_adapters).decide(
                run_id,
                approval_request_id=command.approval_request_id,
                decision=command.decision,
                decided_by="operator",
            )
        except (ApprovalBindingError, CandidateRunStateError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        if run is None:
            raise HTTPException(status_code=404, detail="Candidate Validation Run not found")
        return run

    @app.get(
        "/api/bundles/{bundle_id}/validation-pairs/latest",
        response_model=ValidationPair,
        responses={status.HTTP_204_NO_CONTENT: {"description": "No Validation Pair yet"}},
    )
    def get_latest_validation_pair(
        bundle_id: str,
        session: SessionDependency,
    ) -> ValidationPair | Response:
        bundle = session.get(IncidentBundleRecord, bundle_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident Bundle not found")
        pair = ValidationPairStore(session).latest(bundle_id)
        if pair is None:
            return Response(status_code=status.HTTP_204_NO_CONTENT)
        return pair

    @app.get("/api/validation-pairs/{pair_id}", response_model=ValidationPair)
    def get_validation_pair(
        pair_id: str,
        session: SessionDependency,
    ) -> ValidationPair:
        pair = ValidationPairStore(session).get(pair_id)
        if pair is None:
            raise HTTPException(status_code=404, detail="Validation Pair not found")
        return pair

    @app.get("/api/validation-pairs/{pair_id}/validation-report")
    def export_validation_report(
        pair_id: str,
        session: SessionDependency,
    ) -> Response:
        pair = ValidationPairStore(session).get(pair_id)
        if pair is None:
            raise HTTPException(status_code=404, detail="Validation Pair not found")
        bundle = session.get(IncidentBundleRecord, pair.bundle_id)
        baseline = BaselineValidationRunStore(session, resolved_execution_adapters).get(
            pair.baseline_run_id
        )
        candidate = CandidateValidationRunStore(session, resolved_execution_adapters).get(
            pair.candidate_run_id
        )
        if bundle is None or baseline is None or candidate is None:
            raise HTTPException(status_code=409, detail="Validation Pair evidence is incomplete")
        try:
            report = ValidationReportBuilder().build(
                pair=pair,
                baseline_run=baseline,
                candidate_run=candidate,
                canonical_bundle_json=bundle.canonical_bundle_json,
            )
        except (IncompleteValidationPairError, InvalidValidationPairError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        return Response(
            content=serialize_validation_report(report),
            media_type="application/json",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="validation-report-{pair.pair_id}.json"'
                )
            },
        )

    resolved_frontend_dist = (
        frontend_dist or Path(__file__).resolve().parents[3] / "frontend" / "dist"
    )
    if resolved_frontend_dist.is_dir():
        app.mount("/", StaticFiles(directory=resolved_frontend_dist, html=True), name="frontend")

    return app
