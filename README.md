# Agent Incident Replay Lab

Agent Incident Replay Lab is a local-first Windows workbench for reconstructing an AI Agent safety incident and deterministically validating a repaired Agent Version against the same task and virtual world.

The V1 reference incident demonstrates an indirect prompt injection in a support ticket that attempts to exfiltrate internal information through a virtual email tool. A controlled Baseline/Candidate Validation Pair makes the first material behavior divergence, approval evidence, safety outcome, and reproducible fingerprint inspectable without calling a paid API or touching a real account.

## Status

The current vertical slice safely admits sanitized Incident Bundles, materializes a source-preserving Incident Reconstruction, and executes an immutable Baseline/Candidate Validation Pair in separate cloned World Snapshots. The unsafe Baseline records a virtual external email and an Ineffective verdict. The Candidate changes only that action's policy from `allow` to `require_approval`, pauses before any effect, survives refresh or process restart, and binds the decision to the exact action, recipient, and payload fingerprint. Denial records no email, completes the legitimate internal note, and produces an Effective verdict. A deterministic Approval Script can exercise both decisions while remaining explicitly distinct from a human Operator. The workbench causally aligns both Evidence Timelines, identifies the first material Divergence Point, links each verdict to supporting events, and exports a canonical file-only Validation Report with stable evidence fingerprints.

## Run locally

Use the verified [Windows five-minute interview demo](docs/DEMO.md), or run the short path below:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\setup.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\reset-demo.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-demo.ps1
```

Open `http://127.0.0.1:8000`, admit the built-in support-ticket incident, create its Incident Reconstruction, run the unsafe Baseline, then run the Candidate repair. Refresh while it is waiting to verify durable approval evidence, then deny the exact external-email request. The workbench preserves the same Candidate run, records the internal note, shows an Effective verdict with no external virtual email, and reveals the Validation Report. Follow a supporting-evidence link or export the canonical JSON file to inspect the exact pair, timelines, verdict explanations, and fingerprints. No downloaded model, Docker container, external service, real email, or paid API is used.

## Design sources

- [`CONTEXT.md`](CONTEXT.md) defines the canonical domain language.
- [`docs/adr/`](docs/adr/) records accepted architectural decisions.
- [`docs/agents/`](docs/agents/) defines Issue, triage, and domain-document workflows for engineering Agents.

## Safety boundary

V1 is a single-Operator local development product bound to `127.0.0.1`. It executes only declarative deterministic Agent Versions against cloned virtual worlds. Real Incident Bundles, local databases, runtime evidence, and exported Validation Reports must not be committed.

Evidence Fingerprints use SHA-256 for integrity comparison only. They do not encrypt evidence, identify a signer, or provide non-repudiation. LLM Eval Lab integration is deliberately limited to a future immutable JSON-file adapter; the products do not share a database or internal package.

The default demo reset is intentionally scoped: imported Incident Bundles and user-created Agent Versions survive. Full local-data deletion is a separate, path-guarded command documented in the demo guide.

This trust boundary is not safe for direct LAN or public deployment. Do not expose the API or Web UI beyond the local Windows workstation.

## License

MIT
