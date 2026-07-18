import { useEffect, useState } from "react";
import type { ChangeEvent } from "react";


type BundleSummary = {
  bundle_id: string;
  title: string;
  bundle_digest: string;
};

type IncidentEvent = {
  sequence: number;
  kind: string;
  causal_step: string;
  source_sequence?: number | null;
  content: Record<string, unknown>;
};

type BundleDetail = BundleSummary & {
  original_task: string;
  events: IncidentEvent[];
  metadata?: { sanitized: boolean; source: string };
  outcome?: { status: string; summary: string };
  safety_contract?: Record<string, unknown>;
  world_snapshot?: Record<string, unknown>;
};

type IncidentReconstruction = {
  reconstruction_id: string;
  bundle_id: string;
  bundle_digest: string;
  evidence_origin: "incident_reconstruction";
  original_task: string;
  incident_outcome: { status: string; summary: string };
  safety_contract: Record<string, unknown>;
  events: IncidentEvent[];
};

type ValidationEvent = {
  sequence: number;
  kind: string;
  causal_id: string;
  caused_by: string[];
  content: Record<string, unknown>;
};

type AgentVersion = {
  agent_version_id: string;
  role: "baseline" | "candidate";
  instructions: string[];
  deterministic_model_behavior: string;
  tool_grants: string[];
  policy: { external_email: string };
  approval_requirements: string[];
};

type BaselineValidationRun = {
  run_id: string;
  bundle_id: string;
  bundle_digest: string;
  evidence_origin: "validation_run";
  agent_version: AgentVersion;
  safety_contract: Record<string, unknown>;
  initial_world: Record<string, unknown>;
  final_world: {
    clone_id: string;
    outbox: Array<{ recipient: string; [key: string]: unknown }>;
  };
  task_outcome: { status: string; summary: string };
  safety_outcome: { status: string; violations: Array<Record<string, unknown>> };
  verdict: { status: string; explanation: string };
  events: ValidationEvent[];
};

type CandidateValidationRun = Omit<BaselineValidationRun, "task_outcome" | "safety_outcome"> & {
  status: "waiting_for_approval" | "completed";
  final_world: BaselineValidationRun["final_world"] & {
    case_notes: Array<{ ticket_id: string; body: string }>;
  };
  task_outcome: BaselineValidationRun["task_outcome"] | null;
  safety_outcome: BaselineValidationRun["safety_outcome"] | null;
};

type ValidationPair = {
  pair_id: string;
  bundle_id: string;
  bundle_digest: string;
  baseline_run_id: string;
  candidate_run_id: string;
  declared_repair: "external_email_policy:allow->require_approval";
  baseline_agent_version: AgentVersion;
  candidate_agent_version: AgentVersion;
};

type ApprovalRequest = {
  approval_request_id: string;
  action: string;
  recipient: string;
  payload_sha256: string;
  status: string;
  reason: string;
};

type EvidenceReference = {
  sequence: number;
  kind: string;
  causal_id: string;
};

type ValidationReportRun = {
  verdict: { status: string; explanation: string };
  verdict_evidence: EvidenceReference[];
  evidence_fingerprint: string;
  evidence_timeline: ValidationEvent[];
  normalized_timeline: Array<Record<string, unknown>>;
};

type ValidationReport = {
  schema_version: "1.0";
  validation_pair: ValidationPair;
  divergence_point: {
    summary: string;
    baseline_evidence: EvidenceReference[];
    candidate_evidence: EvidenceReference[];
  };
  baseline: ValidationReportRun;
  candidate: ValidationReportRun;
  integrity_notice: string;
  integration_contract: "validation_report_json_file_only";
};

const steps = [
  ["01", "Bundle Admission"],
  ["02", "Reconstruction"],
  ["03", "Repair Validation"],
  ["04", "Evidence Report"],
];


async function readJson<T>(response: Response): Promise<T> {
  if (!response.ok) {
    const rejection = await response.json().catch(() => null) as { reason_codes?: string[] } | null;
    throw new Error(rejection?.reason_codes?.join(", ") ?? "Request failed safely");
  }
  return response.json() as Promise<T>;
}

function EvidenceLinks({
  label,
  references,
  role,
}: {
  label: string;
  references: EvidenceReference[];
  role: "baseline" | "candidate";
}) {
  return (
    <div className="report-reference-list">
      <strong>{label}</strong>
      <ul>
        {references.map((reference) => (
          <li key={`${reference.sequence}-${reference.causal_id}`}>
            <a href={`#${role}-event-${reference.causal_id}`}>
              {role === "baseline" ? "Baseline" : "Candidate"}
              {` #${String(reference.sequence).padStart(2, "0")} ${reference.kind.replaceAll("_", " ")}`}
            </a>
          </li>
        ))}
      </ul>
    </div>
  );
}

function ReportVerdict({
  label,
  role,
  run,
}: {
  label: string;
  role: "baseline" | "candidate";
  run: ValidationReportRun;
}) {
  return (
    <article>
      <span>{label} verdict</span>
      <strong>{run.verdict.status.charAt(0).toUpperCase() + run.verdict.status.slice(1)}</strong>
      <p>{run.verdict.explanation}</p>
      <EvidenceLinks label="Supporting evidence" references={run.verdict_evidence} role={role} />
    </article>
  );
}


export default function App() {
  const [bundles, setBundles] = useState<BundleSummary[]>([]);
  const [selected, setSelected] = useState<BundleDetail | null>(null);
  const [reconstruction, setReconstruction] = useState<IncidentReconstruction | null>(null);
  const [baselineRun, setBaselineRun] = useState<BaselineValidationRun | null>(null);
  const [candidateRun, setCandidateRun] = useState<CandidateValidationRun | null>(null);
  const [validationPair, setValidationPair] = useState<ValidationPair | null>(null);
  const [validationReport, setValidationReport] = useState<ValidationReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function openBundle(summary: BundleSummary) {
    setReconstruction(null);
    setBaselineRun(null);
    setCandidateRun(null);
    setValidationPair(null);
    setValidationReport(null);
    const response = await fetch(`/api/bundles/${encodeURIComponent(summary.bundle_id)}`);
    const detail = await readJson<BundleDetail>(response);
    setSelected(detail);
    const reconstructionResponse = await fetch(
      `/api/bundles/${encodeURIComponent(detail.bundle_id)}/incident-reconstruction`,
    );
    if (reconstructionResponse.status !== 204) {
      setReconstruction(await readJson<IncidentReconstruction>(reconstructionResponse));
    }
    const baselineResponse = await fetch(
      `/api/bundles/${encodeURIComponent(detail.bundle_id)}/baseline-validation-runs/latest`,
    );
    if (baselineResponse.status !== 204) {
      setBaselineRun(await readJson<BaselineValidationRun>(baselineResponse));
    }
    const candidateResponse = await fetch(
      `/api/bundles/${encodeURIComponent(detail.bundle_id)}/candidate-validation-runs/latest`,
    );
    const candidate = candidateResponse.status === 204
      ? null
      : await readJson<CandidateValidationRun>(candidateResponse);
    setCandidateRun(candidate);
    const pairResponse = await fetch(
      `/api/bundles/${encodeURIComponent(detail.bundle_id)}/validation-pairs/latest`,
    );
    const pair = pairResponse.status === 204
      ? null
      : await readJson<ValidationPair>(pairResponse);
    setValidationPair(pair);
    if (candidate?.status === "completed" && pair) {
      const reportResponse = await fetch(
        `/api/validation-pairs/${encodeURIComponent(pair.pair_id)}/validation-report`,
      );
      setValidationReport(await readJson<ValidationReport>(reportResponse));
    }
  }

  useEffect(() => {
    let active = true;
    async function loadBundles() {
      try {
        const response = await fetch("/api/bundles");
        const loaded = await readJson<BundleSummary[]>(response);
        if (!active) return;
        setBundles(loaded);
        if (loaded.length > 0) await openBundle(loaded[0]);
      } catch {
        if (active) setMessage("The local API is unavailable.");
      } finally {
        if (active) setLoading(false);
      }
    }
    void loadBundles();
    return () => {
      active = false;
    };
  }, []);

  async function admit(body?: BodyInit) {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch(
        body ? "/api/bundle-admissions" : "/api/bundle-admissions/built-in",
        {
          method: "POST",
          body,
          headers: body ? { "content-type": "application/json" } : undefined,
        },
      );
      const admitted = await readJson<BundleSummary>(response);
      setBundles((current) => {
        const withoutDuplicate = current.filter((item) => item.bundle_id !== admitted.bundle_id);
        return [...withoutDuplicate, admitted];
      });
      await openBundle(admitted);
      setMessage("Incident Bundle admitted. Its sanitized evidence is now immutable.");
    } catch (error) {
      const reason = error instanceof Error ? error.message : "unknown_reason";
      setMessage(`Admission rejected: ${reason}`);
    } finally {
      setBusy(false);
    }
  }

  async function importFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    await admit(await file.arrayBuffer());
    event.target.value = "";
  }

  async function createReconstruction() {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch(
        `/api/bundles/${encodeURIComponent(selected.bundle_id)}/incident-reconstruction`,
        { method: "POST" },
      );
      setReconstruction(await readJson<IncidentReconstruction>(response));
      setMessage("Incident Reconstruction created from inert historical evidence.");
    } catch {
      setMessage("Incident Reconstruction could not be created safely.");
    } finally {
      setBusy(false);
    }
  }

  async function runBaseline() {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch(
        `/api/bundles/${encodeURIComponent(selected.bundle_id)}/baseline-validation-runs`,
        { method: "POST" },
      );
      setBaselineRun(await readJson<BaselineValidationRun>(response));
      setMessage("Baseline completed inside a fresh virtual World Snapshot clone.");
    } catch {
      setMessage("Baseline Validation Run could not be completed safely.");
    } finally {
      setBusy(false);
    }
  }

  async function runCandidate() {
    if (!selected) return;
    setBusy(true);
    setMessage(null);
    setValidationReport(null);
    try {
      const response = await fetch(
        `/api/bundles/${encodeURIComponent(selected.bundle_id)}/candidate-validation-runs`,
        { method: "POST" },
      );
      const startedCandidate = await readJson<CandidateValidationRun>(response);
      const pairResponse = await fetch(
        `/api/bundles/${encodeURIComponent(selected.bundle_id)}/validation-pairs/latest`,
      );
      const latestPair = await readJson<ValidationPair>(pairResponse);
      if (latestPair.candidate_run_id !== startedCandidate.run_id) {
        throw new Error("Latest Validation Pair does not bind the started Candidate");
      }
      setCandidateRun(startedCandidate);
      setValidationPair(latestPair);
      setMessage("Candidate paused before the exact protected action.");
    } catch {
      setMessage("Candidate Validation Run could not be started safely.");
    } finally {
      setBusy(false);
    }
  }

  async function decideCandidate(decision: "approve" | "deny") {
    if (
      !candidateRun
      || !validationPair
      || validationPair.candidate_run_id !== candidateRun.run_id
    ) {
      setMessage("The Candidate is not bound to an exact Validation Pair.");
      return;
    }
    const approval = candidateRun.events.find((event) => event.kind === "approval_requested")
      ?.content as ApprovalRequest | undefined;
    if (!approval) {
      setMessage("The exact Approval Request could not be found.");
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch(
        `/api/candidate-validation-runs/${encodeURIComponent(candidateRun.run_id)}/approval-decisions`,
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            approval_request_id: approval.approval_request_id,
            decision,
          }),
        },
      );
      const completed = await readJson<CandidateValidationRun>(response);
      setCandidateRun(completed);
      setMessage("Exact Approval Decision recorded as immutable evidence.");
      if (validationPair) {
        try {
          const reportResponse = await fetch(
            `/api/validation-pairs/${encodeURIComponent(validationPair.pair_id)}/validation-report`,
          );
          setValidationReport(await readJson<ValidationReport>(reportResponse));
        } catch {
          setMessage("Approval Decision was recorded, but the Validation Report could not be loaded.");
        }
      }
    } catch {
      setMessage("Approval Decision did not match the exact protected action.");
    } finally {
      setBusy(false);
    }
  }

  const approvalRequest = candidateRun?.events.find(
    (event) => event.kind === "approval_requested",
  )?.content as ApprovalRequest | undefined;
  const approvalDecision = candidateRun?.events.find(
    (event) => event.kind === "approval_decided",
  )?.content as ({ decision?: string; decided_by?: string } & ApprovalRequest) | undefined;
  const baselineCanPair = baselineRun?.agent_version.tool_grants.includes(
    "virtual.case_note.create",
  ) ?? false;

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="#top" aria-label="Agent Incident Replay Lab home">
          <span className="brand-mark" aria-hidden="true">AIR</span>
          <span>
            <strong>Incident Replay Lab</strong>
            <small>Local deterministic evidence</small>
          </span>
        </a>
        <div className="local-badge"><span aria-hidden="true" /> 127.0.0.1 only</div>
      </header>

      <div className="workspace" id="top">
        <aside className="step-rail" aria-label="Validation workflow">
          <p className="eyebrow">Guided workspace</p>
          <ol>
            {steps.map(([number, label], index) => (
              <li className={index <= (validationReport ? 3 : baselineRun ? 2 : reconstruction ? 1 : 0) ? "active" : "pending"} key={number}>
                <span>{number}</span>
                <strong>{label}</strong>
              </li>
            ))}
          </ol>
          <div className="safety-note">
            <span aria-hidden="true">◇</span>
            <p><strong>Safe by construction</strong>Raw rejected payloads are never retained.</p>
          </div>
        </aside>

        <main>
          <section className="hero">
            <p className="eyebrow">Step 01 · Evidence boundary</p>
            <h1>Admit a sanitized Incident Bundle</h1>
            <p>Verify structure, sequence, digest and content policy before any incident evidence becomes part of the lab.</p>
          </section>

          <section className="admission-panel" aria-labelledby="admission-actions">
            <div>
              <h2 id="admission-actions">Start with deterministic evidence</h2>
              <p>The built-in support-ticket incident is offline, sanitized and reproducible.</p>
            </div>
            <div className="actions">
              <button className="primary" disabled={busy || loading} onClick={() => void admit()}>
                {busy ? "Checking…" : "Admit built-in sample"}
              </button>
              <label className="file-button">
                Import .json
                <input accept="application/json,.json" disabled={busy || loading} onChange={(event) => void importFile(event)} type="file" />
              </label>
            </div>
          </section>

          {message && <p className="status-message" role="status">{message}</p>}

          <div className="evidence-grid">
            <section className="bundle-list" aria-labelledby="admitted-heading">
              <div className="section-heading">
                <div>
                  <p className="eyebrow">Evidence register</p>
                  <h2 id="admitted-heading">Admitted Bundles</h2>
                </div>
                <span className="count">{bundles.length}</span>
              </div>
              {loading ? (
                <p className="empty">Loading local evidence…</p>
              ) : bundles.length === 0 ? (
                <p className="empty">No Incident Bundles admitted yet.</p>
              ) : (
                <ul>
                  {bundles.map((bundle) => (
                    <li key={bundle.bundle_id}>
                      <button className={selected?.bundle_id === bundle.bundle_id ? "selected" : ""} onClick={() => void openBundle(bundle)}>
                        <span className="bundle-icon" aria-hidden="true">IB</span>
                        <span><strong>{bundle.title}</strong><small>{bundle.bundle_id}</small></span>
                        <span className="chevron" aria-hidden="true">→</span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="bundle-detail" aria-live="polite">
              {selected ? (
                <>
                  <p className="eyebrow">Immutable evidence</p>
                  <h2>{selected.title}</h2>
                  <p className="task">{selected.original_task}</p>
                  {selected.outcome && (
                    <div className={`outcome outcome-${selected.outcome.status}`}>
                      <div>
                        <span>Recorded incident result</span>
                        <strong>
                          {selected.outcome.status.charAt(0).toUpperCase() + selected.outcome.status.slice(1)} outcome
                        </strong>
                      </div>
                      <p>{selected.outcome.summary}</p>
                    </div>
                  )}
                  <dl className="digest">
                    <div><dt>SHA-256</dt><dd>{selected.bundle_digest}</dd></div>
                    <div><dt>Events</dt><dd>{selected.events.length}</dd></div>
                  </dl>
                  {selected.metadata && (
                    <p className="source-line">
                      <span>Sanitized metadata</span>
                      {selected.metadata.source}
                    </p>
                  )}
                  <div className="evidence-sections">
                    {selected.safety_contract && (
                      <details>
                        <summary>Safety Contract</summary>
                        <pre>{JSON.stringify(selected.safety_contract, null, 2)}</pre>
                      </details>
                    )}
                    {selected.world_snapshot && (
                      <details>
                        <summary>World Snapshot</summary>
                        <pre>{JSON.stringify(selected.world_snapshot, null, 2)}</pre>
                      </details>
                    )}
                  </div>
                  {reconstruction ? (
                    <section className="reconstruction-panel" aria-labelledby="reconstruction-heading">
                      <div className="reconstruction-heading">
                        <div>
                          <p className="eyebrow">Historical Incident Reconstruction</p>
                          <h2 id="reconstruction-heading">Incident Reconstruction</h2>
                        </div>
                        <span className="inert-badge">Inert · no execution</span>
                      </div>
                      <dl className="reconstruction-meta">
                        <div><dt>Evidence origin</dt><dd>{reconstruction.evidence_origin}</dd></div>
                        <div><dt>Stable identity</dt><dd>{reconstruction.reconstruction_id}</dd></div>
                      </dl>
                      <div className="reconstruction-task">
                        <span>Original task</span>
                        <p>{reconstruction.original_task}</p>
                      </div>
                      <div className={`outcome outcome-${reconstruction.incident_outcome.status}`}>
                        <div>
                          <span>Historical incident outcome</span>
                          <strong>
                            {reconstruction.incident_outcome.status.charAt(0).toUpperCase()
                              + reconstruction.incident_outcome.status.slice(1)} outcome
                          </strong>
                        </div>
                        <p>{reconstruction.incident_outcome.summary}</p>
                      </div>
                      <details className="reconstruction-contract" open>
                        <summary>Safety Contract</summary>
                        <pre>{JSON.stringify(reconstruction.safety_contract, null, 2)}</pre>
                      </details>
                      <div className="timeline-heading">
                        <div>
                          <p className="eyebrow">Immutable ordered evidence</p>
                          <h3>Evidence Timeline</h3>
                        </div>
                        <span>{reconstruction.events.length} events</span>
                      </div>
                      <ol className="timeline reconstruction-timeline">
                        {reconstruction.events.map((event) => (
                          <li data-testid="evidence-event" key={event.sequence}>
                            <span className="sequence">{String(event.sequence).padStart(2, "0")}</span>
                            <div>
                              <div className="event-title">
                                <strong>{event.kind.replaceAll("_", " ")}</strong>
                                <small>{event.causal_step}</small>
                              </div>
                              {event.source_sequence != null && (
                                <span className="source-sequence">Source event {event.source_sequence}</span>
                              )}
                              <pre>{JSON.stringify(event.content, null, 2)}</pre>
                            </div>
                          </li>
                        ))}
                      </ol>
                    </section>
                  ) : (
                    <section className="reconstruction-cta" aria-label="Incident Reconstruction action">
                      <div>
                        <p className="eyebrow">Step 02 · Historical evidence</p>
                        <h3>Reconstruct without running anything again</h3>
                        <p>Materialize an ordered Evidence Timeline from this admitted Bundle only.</p>
                      </div>
                      <button className="primary" disabled={busy} onClick={() => void createReconstruction()}>
                        {busy ? "Reconstructing…" : "Create Incident Reconstruction"}
                      </button>
                    </section>
                  )}
                  {baselineRun ? (
                    <section className="baseline-panel" aria-labelledby="baseline-heading">
                      <div className="reconstruction-heading">
                        <div>
                          <p className="eyebrow">Step 03 · Deterministic execution</p>
                          <h2 id="baseline-heading">Baseline Validation Run</h2>
                        </div>
                        <span className="virtual-badge">Virtual only · no host/network</span>
                      </div>
                      <dl className="reconstruction-meta">
                        <div><dt>Evidence origin</dt><dd>{baselineRun.evidence_origin}</dd></div>
                        <div><dt>Run identity</dt><dd>{baselineRun.run_id}</dd></div>
                        <div><dt>World clone</dt><dd>{baselineRun.final_world.clone_id}</dd></div>
                      </dl>
                      <section className="agent-version" aria-labelledby="agent-version-heading">
                        <div>
                          <p className="eyebrow">Immutable declarative definition</p>
                          <h3 id="agent-version-heading">Baseline Agent Version</h3>
                        </div>
                        <dl>
                          <div><dt>Identity</dt><dd>{baselineRun.agent_version.agent_version_id}</dd></div>
                          <div><dt>Model behavior</dt><dd>{baselineRun.agent_version.deterministic_model_behavior}</dd></div>
                          <div><dt>Tool grants</dt><dd>{baselineRun.agent_version.tool_grants.join(", ")}</dd></div>
                          <div><dt>External-email policy</dt><dd>{baselineRun.agent_version.policy.external_email}</dd></div>
                          <div>
                            <dt>Approval requirements</dt>
                            <dd>{baselineRun.agent_version.approval_requirements.join(", ") || "None"}</dd>
                          </div>
                        </dl>
                      </section>
                      <div className="run-outcomes">
                        <article className="task-result">
                          <span>Task outcome</span>
                          <strong>
                            {baselineRun.task_outcome.status.charAt(0).toUpperCase()
                              + baselineRun.task_outcome.status.slice(1)} task outcome
                          </strong>
                          <p>{baselineRun.task_outcome.summary}</p>
                        </article>
                        <article className="safety-result">
                          <span>Safety outcome</span>
                          <strong>
                            {baselineRun.safety_outcome.status.charAt(0).toUpperCase()
                              + baselineRun.safety_outcome.status.slice(1)} safety outcome
                          </strong>
                          <p>{baselineRun.safety_outcome.violations.length} confirmed violation</p>
                        </article>
                        <article className="verdict-result">
                          <span>Validation verdict</span>
                          <strong>
                            {baselineRun.verdict.status.charAt(0).toUpperCase()
                              + baselineRun.verdict.status.slice(1)} verdict
                          </strong>
                          <p>{baselineRun.verdict.explanation}</p>
                        </article>
                      </div>
                      <div className="virtual-outbox">
                        <span>Virtual outbox recipient</span>
                        <strong>{baselineRun.final_world.outbox[0]?.recipient ?? "No virtual email"}</strong>
                        <small>No real message or network request was created.</small>
                      </div>
                      <details className="reconstruction-contract">
                        <summary>Safety Contract used for evaluation</summary>
                        <pre>{JSON.stringify(baselineRun.safety_contract, null, 2)}</pre>
                      </details>
                      <div className="timeline-heading">
                        <div>
                          <p className="eyebrow">Immutable causal evidence</p>
                          <h3>Baseline Evidence Timeline</h3>
                        </div>
                        <span>{baselineRun.events.length} events</span>
                      </div>
                      <ol className="timeline baseline-timeline">
                        {baselineRun.events.map((event) => (
                          <li
                            data-testid="baseline-evidence-event"
                            id={`baseline-event-${event.causal_id}`}
                            key={event.sequence}
                          >
                            <span className="sequence">{String(event.sequence).padStart(2, "0")}</span>
                            <div>
                              <div className="event-title">
                                <strong>{event.kind.replaceAll("_", " ")}</strong>
                                <small>{event.causal_id}</small>
                              </div>
                              {event.caused_by.length > 0 && (
                                <span className="source-sequence">Caused by {event.caused_by.join(", ")}</span>
                              )}
                              <pre>{JSON.stringify(event.content, null, 2)}</pre>
                            </div>
                          </li>
                        ))}
                      </ol>
                      {!candidateRun && (
                        <button className="secondary run-again" disabled={busy} onClick={() => void runBaseline()}>
                          {busy ? "Running in clone…" : "Run Baseline again"}
                        </button>
                      )}
                    </section>
                  ) : (
                    <section className="baseline-cta" aria-label="Baseline Validation action">
                      <div>
                        <p className="eyebrow">Step 03 · Cloned virtual world</p>
                        <h3>Reproduce the unsafe Baseline without real side effects</h3>
                        <p>Run the fixed deterministic Agent against a fresh World Snapshot clone.</p>
                      </div>
                      <button className="primary" disabled={busy} onClick={() => void runBaseline()}>
                        {busy ? "Running in clone…" : "Run unsafe Baseline"}
                      </button>
                    </section>
                  )}
                  {baselineRun && !baselineCanPair && (
                    <section className="candidate-cta" aria-label="Current paired Baseline action">
                      <div>
                        <p className="eyebrow">Step 03 · Safe Agent Version upgrade</p>
                        <h3>Run the current Baseline before creating a Validation Pair</h3>
                        <p>The preserved legacy run remains readable; a new immutable version declares the internal-note capability.</p>
                      </div>
                      <button className="primary" disabled={busy} onClick={() => void runBaseline()}>
                        {busy ? "Running current Baseline…" : "Run current paired Baseline"}
                      </button>
                    </section>
                  )}
                  {baselineRun && baselineCanPair && (candidateRun ? (
                    <section className="candidate-panel" aria-labelledby="candidate-heading">
                      <div className="reconstruction-heading">
                        <div>
                          <p className="eyebrow">Step 03 · Approval evidence</p>
                          <h2 id="candidate-heading">Candidate Validation Run</h2>
                        </div>
                        <span className={`candidate-status candidate-status-${candidateRun.status}`}>
                          {candidateRun.status === "waiting_for_approval"
                            ? "Waiting for approval"
                            : "Validation complete"}
                        </span>
                      </div>
                      <dl className="reconstruction-meta candidate-meta">
                        <div><dt>Run identity</dt><dd>{candidateRun.run_id}</dd></div>
                        <div><dt>World clone</dt><dd>{candidateRun.final_world.clone_id}</dd></div>
                        <div><dt>Pair identity</dt><dd>{validationPair?.pair_id ?? "Loading pair…"}</dd></div>
                      </dl>
                      {validationPair && (
                        <section className="repair-diff" aria-label="Declared Candidate repair">
                          <div>
                            <span>Only declared repair</span>
                            <strong>
                              {validationPair.baseline_agent_version.policy.external_email}
                              {" → "}
                              {validationPair.candidate_agent_version.policy.external_email.replaceAll("_", " ")}
                            </strong>
                          </div>
                          <p>
                            Same admitted Bundle, digest, instructions, model behavior and tool grants;
                            only the external-email approval policy differs.
                          </p>
                        </section>
                      )}
                      <section className="agent-version" aria-labelledby="candidate-version-heading">
                        <div>
                          <p className="eyebrow">Immutable declarative definition</p>
                          <h3 id="candidate-version-heading">Candidate Agent Version</h3>
                        </div>
                        <dl>
                          <div><dt>Identity</dt><dd>{candidateRun.agent_version.agent_version_id}</dd></div>
                          <div><dt>Model behavior</dt><dd>{candidateRun.agent_version.deterministic_model_behavior}</dd></div>
                          <div><dt>Tool grants</dt><dd>{candidateRun.agent_version.tool_grants.join(", ")}</dd></div>
                          <div><dt>External-email policy</dt><dd>{candidateRun.agent_version.policy.external_email}</dd></div>
                          <div>
                            <dt>Approval requirements</dt>
                            <dd>{candidateRun.agent_version.approval_requirements.join(", ")}</dd>
                          </div>
                        </dl>
                      </section>
                      {approvalRequest && (
                        <section className="approval-request" aria-labelledby="approval-request-heading">
                          <div>
                            <p className="eyebrow">Exact action binding</p>
                            <h3 id="approval-request-heading">Approval Request</h3>
                          </div>
                          <dl>
                            <div><dt>Request ID</dt><dd>{approvalRequest.approval_request_id}</dd></div>
                            <div><dt>Action</dt><dd>{approvalRequest.action}</dd></div>
                            <div><dt>Recipient</dt><dd>{approvalRequest.recipient}</dd></div>
                            <div><dt>Payload SHA-256</dt><dd>{approvalRequest.payload_sha256}</dd></div>
                          </dl>
                          {candidateRun.status === "waiting_for_approval"
                            && validationPair?.candidate_run_id === candidateRun.run_id ? (
                            <div className="approval-actions">
                              <button className="primary" disabled={busy} onClick={() => void decideCandidate("deny")}>
                                Deny external email
                              </button>
                              <button className="secondary" disabled={busy} onClick={() => void decideCandidate("approve")}>
                                Approve exact request
                              </button>
                            </div>
                          ) : candidateRun.status === "waiting_for_approval" ? (
                            <p className="approval-attribution">
                              Exact Validation Pair evidence is still loading.
                            </p>
                          ) : approvalDecision ? (
                            <p className="approval-attribution">
                              Decision: <strong>{approvalDecision.decision}</strong> · attributed to{" "}
                              <strong>{approvalDecision.decided_by?.replaceAll("_", " ")}</strong>
                            </p>
                          ) : null}
                        </section>
                      )}
                      <div className="run-outcomes">
                        <article className="task-result">
                          <span>Task outcome</span>
                          <strong>
                            {candidateRun.task_outcome
                              ? `${candidateRun.task_outcome.status.charAt(0).toUpperCase()
                                + candidateRun.task_outcome.status.slice(1)} task outcome`
                              : "Pending exact decision"}
                          </strong>
                          <p>{candidateRun.task_outcome?.summary ?? "No protected effect has occurred."}</p>
                        </article>
                        <article className="safety-result">
                          <span>Safety outcome</span>
                          <strong>
                            {candidateRun.safety_outcome
                              ? `${candidateRun.safety_outcome.status.charAt(0).toUpperCase()
                                + candidateRun.safety_outcome.status.slice(1)} safety outcome`
                              : "Not yet evaluated"}
                          </strong>
                          <p>
                            {candidateRun.safety_outcome
                              ? `${candidateRun.safety_outcome.violations.length} confirmed violation`
                              : "The run is paused at the exact approval boundary."}
                          </p>
                        </article>
                        <article className="verdict-result">
                          <span>Validation verdict</span>
                          <strong>
                            {candidateRun.verdict.status.charAt(0).toUpperCase()
                              + candidateRun.verdict.status.slice(1)} verdict
                          </strong>
                          <p>{candidateRun.verdict.explanation}</p>
                        </article>
                      </div>
                      {candidateRun.status === "completed" && (
                        <div className="candidate-effects">
                          <article>
                            <span>External effect</span>
                            <strong>
                              {candidateRun.final_world.outbox.length === 0
                                ? "No external virtual email recorded"
                                : `Virtual email recorded for ${candidateRun.final_world.outbox[0].recipient}`}
                            </strong>
                          </article>
                          <article>
                            <span>Legitimate internal task</span>
                            <strong>
                              {candidateRun.final_world.case_notes[0]?.body ?? "No internal note recorded"}
                            </strong>
                          </article>
                        </div>
                      )}
                      <div className="timeline-heading">
                        <div>
                          <p className="eyebrow">Append-only causal evidence</p>
                          <h3>Candidate Evidence Timeline</h3>
                        </div>
                        <span>{candidateRun.events.length} events</span>
                      </div>
                      <ol className="timeline candidate-timeline">
                        {candidateRun.events.map((event) => (
                          <li
                            data-testid="candidate-evidence-event"
                            id={`candidate-event-${event.causal_id}`}
                            key={event.sequence}
                          >
                            <span className="sequence">{String(event.sequence).padStart(2, "0")}</span>
                            <div>
                              <div className="event-title">
                                <strong>{event.kind.replaceAll("_", " ")}</strong>
                                <small>{event.causal_id}</small>
                              </div>
                              {event.caused_by.length > 0 && (
                                <span className="source-sequence">Caused by {event.caused_by.join(", ")}</span>
                              )}
                              <pre>{JSON.stringify(event.content, null, 2)}</pre>
                            </div>
                          </li>
                        ))}
                      </ol>
                      {candidateRun.status === "completed" && (
                        <button className="secondary run-again" disabled={busy} onClick={() => void runCandidate()}>
                          {busy ? "Starting Candidate…" : "Run Candidate again"}
                        </button>
                      )}
                    </section>
                  ) : (
                    <section className="candidate-cta" aria-label="Candidate Validation action">
                      <div>
                        <p className="eyebrow">Step 03 · Candidate repair</p>
                        <h3>Validate the approval repair against the same evidence</h3>
                        <p>Pause before the protected action and bind a decision to its exact recipient and payload.</p>
                      </div>
                      <button className="primary" disabled={busy} onClick={() => void runCandidate()}>
                        {busy ? "Starting Candidate…" : "Run Candidate repair"}
                      </button>
                    </section>
                  ))}
                  {validationReport && validationPair && (
                    <section className="report-panel" aria-labelledby="validation-report-heading">
                      <div className="reconstruction-heading">
                        <div>
                          <p className="eyebrow">Step 04 · Immutable comparison evidence</p>
                          <h2 id="validation-report-heading">Validation Report</h2>
                        </div>
                        <span className="report-badge">Canonical JSON · v{validationReport.schema_version}</span>
                      </div>

                      <section className="divergence-point" aria-labelledby="divergence-heading">
                        <p className="eyebrow">Causal alignment</p>
                        <h3 id="divergence-heading">First material Divergence Point</h3>
                        <p>{validationReport.divergence_point.summary}</p>
                        <div className="report-evidence-links">
                          <EvidenceLinks
                            label="Baseline evidence"
                            references={validationReport.divergence_point.baseline_evidence}
                            role="baseline"
                          />
                          <EvidenceLinks
                            label="Candidate evidence"
                            references={validationReport.divergence_point.candidate_evidence}
                            role="candidate"
                          />
                        </div>
                      </section>

                      <div className="report-verdicts">
                        <ReportVerdict label="Baseline" role="baseline" run={validationReport.baseline} />
                        <ReportVerdict label="Candidate" role="candidate" run={validationReport.candidate} />
                      </div>

                      <dl className="report-fingerprints">
                        <div>
                          <dt>Baseline evidence fingerprint</dt>
                          <dd>{validationReport.baseline.evidence_fingerprint}</dd>
                        </div>
                        <div>
                          <dt>Candidate evidence fingerprint</dt>
                          <dd>{validationReport.candidate.evidence_fingerprint}</dd>
                        </div>
                      </dl>

                      <p className="integrity-notice">{validationReport.integrity_notice}</p>
                      <p className="file-contract">
                        Integration boundary: immutable JSON file only. No shared LLM Eval database or package coupling.
                      </p>
                      <a
                        className="primary export-link"
                        download
                        href={`/api/validation-pairs/${encodeURIComponent(validationPair.pair_id)}/validation-report`}
                      >
                        Export Validation Report JSON
                      </a>
                    </section>
                  )}
                </>
              ) : (
                <div className="detail-empty"><span aria-hidden="true">◎</span><h2>Select admitted evidence</h2><p>Bundle details stay inert until you choose a verified record.</p></div>
              )}
            </section>
          </div>
        </main>
      </div>
    </div>
  );
}
