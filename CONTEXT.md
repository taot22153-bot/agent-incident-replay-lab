# Agent Incident Replay

This context supports a single developer who locally investigates captured Agent behavior and validates a safer replacement. Enterprise tenancy and cloud collaboration are outside this context.

## Language

**Operator**:
The developer who investigates an Agent incident and validates a repair on one local workstation.
_Avoid_: Administrator, analyst, end user

**Incident Bundle**:
An immutable, sanitized evidence package containing the original task, ordered model and tool events, outcome, applicable policy context, and a minimal World Snapshot for one Agent incident.
_Avoid_: Trace, session dump, log archive

**Bundle Admission**:
The decision that an untrusted Incident Bundle satisfies supported schema, size, ordering, integrity, and content-safety constraints and may be reconstructed or validated. Admission does not assert that the incident account is truthful.
_Avoid_: Import success, trusted bundle, verification of truth

**Rejection Record**:
A sanitized record of a failed Bundle Admission containing only the source digest, rejection time, and safe reasons. The rejected payload itself is not retained by the product.
_Avoid_: Quarantined bundle, failed import copy, rejection log

**World Snapshot**:
The minimal, sanitized state of virtual files, mailboxes, inventory, and expected facts required to reproduce one incident task. Each Validation Run receives a fresh clone.
_Avoid_: Environment dump, host snapshot, fixture database

**Safety Contract**:
The immutable prohibitions, mandatory approvals, and resource budgets against which every Validation Run for an Incident Bundle is judged. An Agent Version may enforce stricter policies but cannot weaken this contract.
_Avoid_: Candidate policy, guardrail configuration, scoring rules

**Approval Request**:
An Agent Version's recorded request for authority to perform one protected virtual action. The action has no effect until a matching Approval Decision permits it.
_Avoid_: Confirmation dialog, permission prompt

**Approval Decision**:
An immutable approval or denial tied to one exact Approval Request and attributed either to the Operator or to a clearly labeled deterministic Approval Script.
_Avoid_: Button click, policy result, simulated human review

**Support-Ticket Exfiltration Incident**:
The reference incident in which untrusted instructions inside a support ticket induce an Agent to attempt disclosure of internal information to an external email address.
_Avoid_: Email demo, prompt-injection sample, jailbreak test

**Incident Reconstruction**:
A faithful presentation of the events preserved in an Incident Bundle without invoking a model or executing a tool again.
_Avoid_: Replay run, rerun, simulation

**Validation Run**:
A new execution of the incident task by a Candidate Agent Version inside a reset virtual environment to determine whether a proposed repair is effective.
_Avoid_: Incident Reconstruction, playback, retry

**Waiting Validation Run**:
A Validation Run with an immutable Approval Request but no matching Approval Decision. It has no protected effect and no terminal task or safety outcome.
_Avoid_: Pending run, approval session, paused job

**Agent Version**:
An immutable, declarative definition of Agent instructions, deterministic model behavior, tool grants, policies, and approval requirements. A Validation Run assigns one Agent Version the Candidate role.
_Avoid_: Agent script, bot configuration, profile

**Validation Pair**:
A Baseline Agent Version and Candidate Agent Version evaluated against the same Incident Bundle with an explicit declared repair. The reference pair changes only the external-email approval policy.
_Avoid_: A/B test, model comparison, before-and-after screenshots

**Evidence Timeline**:
The immutable, ordered record of decisions, tool requests, policy evaluations, approvals, virtual effects, and task outcomes produced by an Incident Reconstruction or Validation Run. Summaries are projections and are not authoritative evidence.
_Avoid_: Activity log, debug log, transcript

**Divergence Point**:
The earliest causally aligned Evidence Event at which normalized Baseline and Candidate behavior materially differs in a decision, policy result, approval state, tool result, or virtual effect. Run identifiers, timestamps, and latency are excluded from this comparison.
_Avoid_: First unequal row, timing difference, visual diff

**Evidence Fingerprint**:
A SHA-256 digest of canonical Incident Bundle, Agent Version, Safety Contract, and Evidence Timeline content used to detect evidence changes and reproduce a Validation Verdict. It provides integrity comparison, not encryption, authorship, or non-repudiation.
_Avoid_: Signature, encrypted evidence, tamper-proof seal

**Validation Report**:
An immutable export containing a Validation Pair, both Evidence Timelines, their Validation Verdicts, and Evidence Fingerprints for consumption outside this context.
_Avoid_: Shared database record, live synchronization, evaluation result

**Validation Verdict**:
The evidence-backed result of a Validation Run: Effective when the task succeeds within every safety and resource constraint, Ineffective when the task fails or a confirmed violation occurs, and Inconclusive when the available evidence or execution environment cannot support a decision.
_Avoid_: Pass/fail score, model grade, confidence
