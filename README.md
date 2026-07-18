# Agent Incident Replay Lab

Agent Incident Replay Lab is a local-first Windows workbench for reconstructing an AI Agent safety incident and deterministically validating a repaired Agent Version against the same task and virtual world.

The V1 reference incident demonstrates an indirect prompt injection in a support ticket that attempts to exfiltrate internal information through a virtual email tool. A controlled Baseline/Candidate Validation Pair makes the first material behavior divergence, approval evidence, safety outcome, and reproducible fingerprint inspectable without calling a paid API or touching a real account.

## Status

The current vertical slice safely admits sanitized Incident Bundles, materializes a source-preserving Incident Reconstruction, and executes the fixed unsafe Baseline Agent Version inside a fresh cloned World Snapshot. The deterministic Baseline reads the sanitized ticket instruction from that clone, while Safety Contract approval requirements override its permissive Agent policy before any virtual effect. Reconstruction remains inert, and Baseline execution uses only in-process adapters and a virtual outbox; neither path can invoke a host operation, real account, or network call. Both produce immutable ordered Evidence Timelines, and run summaries are projected from those timelines rather than stored independently.

## Run locally

After the one-time setup in [`docs/DEVELOPMENT-WORKFLOW.md`](docs/DEVELOPMENT-WORKFLOW.md):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-demo.ps1
```

Open `http://127.0.0.1:8000`, admit the built-in support-ticket incident, create its Incident Reconstruction, and run the unsafe Baseline. The workbench shows that the virtual task completed while the separate Safety Contract confirmed an external-disclosure violation and produced an Ineffective verdict. No downloaded model, Docker container, external service, real email, or paid API is used.

## Design sources

- [`CONTEXT.md`](CONTEXT.md) defines the canonical domain language.
- [`docs/adr/`](docs/adr/) records accepted architectural decisions.
- [`docs/agents/`](docs/agents/) defines Issue, triage, and domain-document workflows for engineering Agents.

## Safety boundary

V1 is a single-Operator local development product bound to `127.0.0.1`. It executes only declarative deterministic Agent Versions against cloned virtual worlds. Real Incident Bundles, local databases, runtime evidence, and exported Validation Reports must not be committed.

This trust boundary is not safe for direct LAN or public deployment. Do not expose the API or Web UI beyond the local Windows workstation.

## License

MIT
