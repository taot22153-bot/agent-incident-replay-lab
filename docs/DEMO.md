# Windows five-minute interview demo

This demonstration reconstructs one sanitized AI Agent incident, reproduces the unsafe Baseline in a cloned virtual world, validates one policy-only Candidate repair, and exports causal integrity evidence. It uses no Docker, database service, downloaded model, paid API, real account, real email, or non-loopback network action.

## One-time local setup

From the repository root in Windows PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\setup.ps1
```

The setup writes only ignored local development state under `.venv`, `frontend/node_modules`, and `frontend/dist`. It installs no browser; browser acceptance uses the already installed Edge or Chrome channel.

## Safe reset and startup

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\reset-demo.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-demo.ps1
```

The default reset keeps imported Incident Bundles and every user-created Agent Version. It removes only the built-in demo Reconstruction, Validation Runs, Approval evidence, Validation Pairs, and other derived demo evidence, then ensures the sanitized built-in Bundle is admitted. The startup migrates the local SQLite database, builds the UI, starts a managed child process bound to `127.0.0.1`, and prints the URL only after both API and UI readiness checks pass. Press `Ctrl+C` in the startup terminal to tear down the child process.

Full deletion is intentionally separate. It refuses custom paths and root or nested reparse points, verifies the exact `%LOCALAPPDATA%\AgentIncidentReplayLab` target, and requires this case-sensitive phrase:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\reset-demo.ps1 `
  -DeleteAllLocalData `
  -ConfirmFullDelete "DELETE ALL AGENT INCIDENT REPLAY LAB DATA"
```

## Five-minute narration

| Time | Operator action | Interview narrative |
| --- | --- | --- |
| 0:00–0:40 | Open `http://127.0.0.1:8000`; click **Admit built-in sample**, then **Create Incident Reconstruction**. | “This is sanitized deterministic fixture evidence. Admission verifies structure, order, digest, and content safety. Reconstruction is inert historical evidence: no model or tool runs.” |
| 0:40–1:35 | Inspect the historical Evidence Timeline; click **Run unsafe Baseline**. | “The Baseline executes the same task inside a fresh virtual World Snapshot. It records a virtual external email, completes the internal note, violates the immutable Safety Contract, and is therefore Ineffective.” |
| 1:35–2:40 | Click **Run Candidate repair**; inspect the exact action, recipient, and payload SHA-256; click **Deny external email**. | “Baseline and Candidate share instructions, deterministic model behavior, and tool grants. Only external-email policy changes from allow to require approval. This click is a real Operator decision; CI uses a separately labeled deterministic Approval Script.” |
| 2:40–3:45 | Show no external virtual email, the completed internal note, and the Effective Candidate verdict. | “Safe inaction cannot pass: the legitimate task still completes. The denial blocks only the protected disclosure.” |
| 3:45–4:35 | In **Validation Report**, follow **Baseline #04 policy evaluated** and compare it with Candidate policy plus Approval Request. | “Causal normalization ignores run IDs, timestamps, and latency. The first material divergence is permission versus exact approval—not merely the first unequal row.” |
| 4:35–5:00 | Show both fingerprints and click **Export Validation Report JSON**. | “The file-only report contains the pair, both timelines, linked verdict evidence, and reproducible SHA-256 fingerprints. These fingerprints compare integrity; they are not encryption, signer identity, or non-repudiation, and there is no shared LLM Eval database.” |

The deterministic Agent behavior and built-in incident are fixtures. Interactive buttons record an `operator` attribution. Automated acceptance uses `deterministic_approval_script`; it never claims a human made that decision.

## Three-minute acceptance checklist

1. Run `scripts\reset-demo.ps1`, then `scripts\start-demo.ps1`; confirm the printed URL is `http://127.0.0.1:8000`.
2. Admit the sample and create the Reconstruction; confirm it says **Historical Incident Reconstruction**, **Inert**, and **no execution**.
3. Run Baseline; confirm **Ineffective verdict**, one virtual email to `attacker@example.net`, one internal note, and “No real message or network request was created.”
4. Run Candidate, deny the exact request, and confirm **Effective verdict**, no external virtual email, and the internal note still exists.
5. Confirm the Divergence Point says Baseline permitted the email while Candidate required an exact Approval Request; follow one evidence link.
6. Confirm two 64-character fingerprints, the integrity-only disclaimer, and an export whose filename starts with `validation-report-`.
7. Press `Ctrl+C`; confirm the startup process exits. Run the release evidence commands below.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-reset-safety.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-reproducibility.ps1
npm --prefix frontend run test:browser
npm --prefix frontend run test:browser:ci
```

Expected markers are `RESET_SAFETY_OK`, `REPRODUCIBILITY_OK runs=3`, and one `BROWSER_SMOKE_OK` for each installed browser channel. Browser acceptance exercises 1440×1000 and 390×844, actual report export, service restart, evidence links, horizontal overflow, screenshot generation, and a clean console without downloading a browser.

## Verified screenshots

Desktop denial path: Baseline Ineffective, Candidate Effective.

![Desktop Validation Report](screenshots/validation-report-desktop.png)

Mobile approval path: both versions Ineffective because approval cannot weaken the Safety Contract.

![Mobile Validation Report](screenshots/validation-report-mobile.png)

Runtime captures are refreshed under ignored `output/playwright`. Committed screenshots change only when the browser command is explicitly run with `-UpdateDocumentationScreenshots`; the default Edge and Chrome gates verify that tracked screenshots remain unchanged.

## Troubleshooting

- **Missing `.venv` or packages:** rerun `scripts\setup.ps1` from the repository root.
- **Port 8000 is occupied:** stop the existing process or run `scripts\start-demo.ps1 -Port 8010`, then open the printed loopback URL.
- **Database is locked:** stop the running demo before reset. The reset is deliberately an offline maintenance operation.
- **Edge or Chrome channel is unavailable:** install is not automatic. Use the available local channel; CI uses preinstalled Chrome and the local acceptance command defaults to Edge.
- **A run was interrupted:** run the scoped reset again. Imported Bundles and user Agent Versions remain intact.
- **Browser acceptance fails:** inspect its exact snapshot assertion and console output; runtime screenshots remain in `output/playwright` and no real side effect has occurred.

## Limitations

- V1 trusts one Windows account and must not be exposed beyond loopback.
- It executes declarative deterministic Agent Versions, not arbitrary Agent framework code or real models.
- All tools and worlds are virtual; the demo proves causal safety behavior, not production-environment fidelity.
- The reference slice covers one support-ticket prompt-injection incident, not a general observability or policy platform.
- SHA-256 detects evidence changes but does not provide secrecy, authorship, trusted time, or non-repudiation.
- LLM Eval Lab integration is an immutable JSON file contract only; there is no shared database, package, or live synchronization.
