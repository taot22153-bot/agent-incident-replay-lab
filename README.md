# Agent Incident Replay Lab

Agent Incident Replay Lab is a local-first Windows workbench for reconstructing an AI Agent safety incident and deterministically validating a repaired Agent Version against the same task and virtual world.

The V1 reference incident demonstrates an indirect prompt injection in a support ticket that attempts to exfiltrate internal information through a virtual email tool. A controlled Baseline/Candidate Validation Pair makes the first material behavior divergence, approval evidence, safety outcome, and reproducible fingerprint inspectable without calling a paid API or touching a real account.

## Status

Product language and architectural boundaries are defined. Implementation work is tracked through GitHub Issues and delivered through tested task branches and Draft pull requests.

## Design sources

- [`CONTEXT.md`](CONTEXT.md) defines the canonical domain language.
- [`docs/adr/`](docs/adr/) records accepted architectural decisions.
- [`docs/agents/`](docs/agents/) defines Issue, triage, and domain-document workflows for engineering Agents.

## Safety boundary

V1 is a single-Operator local development product bound to `127.0.0.1`. It executes only declarative deterministic Agent Versions against cloned virtual worlds. Real Incident Bundles, local databases, runtime evidence, and exported Validation Reports must not be committed.

## License

MIT
