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
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  async function openBundle(summary: BundleSummary) {
    setReconstruction(null);
    const response = await fetch(`/api/bundles/${encodeURIComponent(summary.bundle_id)}`);
    const detail = await readJson<BundleDetail>(response);
    setSelected(detail);
    const reconstructionResponse = await fetch(
      `/api/bundles/${encodeURIComponent(detail.bundle_id)}/incident-reconstruction`,
    );
    if (reconstructionResponse.status === 204) return;
    setReconstruction(await readJson<IncidentReconstruction>(reconstructionResponse));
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
              <li className={index <= (reconstruction ? 1 : 0) ? "active" : "pending"} key={number}>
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
