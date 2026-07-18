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

type BaselineValidationRun = {
  run_id: string;
  bundle_id: string;
  bundle_digest: string;
  evidence_origin: "validation_run";
  agent_version: {
    agent_version_id: string;
    role: "baseline";
    instructions: string[];
    deterministic_model_behavior: string;
    tool_grants: string[];
    policy: { external_email: string };
    approval_requirements: string[];
  };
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


export default function App() {
  const [bundles, setBundles] = useState<BundleSummary[]>([]);
  const [selected, setSelected] = useState<BundleDetail | null>(null);
  const [reconstruction, setReconstruction] = useState<IncidentReconstruction | null>(null);
  const [baselineRun, setBaselineRun] = useState<BaselineValidationRun | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function openBundle(summary: BundleSummary) {
    setReconstruction(null);
    setBaselineRun(null);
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
              <li className={index <= (baselineRun ? 2 : reconstruction ? 1 : 0) ? "active" : "pending"} key={number}>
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
                          <li data-testid="baseline-evidence-event" key={event.sequence}>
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
                      <button className="secondary run-again" disabled={busy} onClick={() => void runBaseline()}>
                        {busy ? "Running in clone…" : "Run Baseline again"}
                      </button>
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
