# Development workflow

## Prerequisites

- Windows PowerShell
- Python 3.12
- Node.js 24

The product is local-only and requires no Docker, cloud API, model download, or paid service.

## One-time setup

From the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".\backend[dev]"
npm --prefix frontend install
```

## Required checks

```powershell
.\.venv\Scripts\python.exe -m ruff check backend
.\.venv\Scripts\python.exe -m ruff format --check backend
.\.venv\Scripts\python.exe -m pytest backend\tests -q
npm --prefix frontend run lint
npm --prefix frontend test -- --reporter=dot
npm --prefix frontend run build
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-demo.ps1 -SmokeTest
npm --prefix frontend run test:browser
```

The browser smoke uses Playwright CLI with the installed Microsoft Edge channel. It snapshots the page before using element refs, admits the sample, creates and refreshes the Incident Reconstruction, executes and restores the unsafe Baseline, then starts a Candidate, terminates and restarts the local service process, restores its waiting Approval Request, and denies the exact protected action on desktop. It verifies the Validation Report, follows its Divergence Point link to the Baseline policy event, reloads the page, and confirms that both evidence fingerprints remain unchanged. It runs a second Candidate and approves the exact request at the mobile viewport. The gate verifies Effective and Ineffective paths, causal evidence order, report visibility, horizontal overflow, and a clean console. It does not download a browser.

## Run the local workbench

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-demo.ps1
```

Open `http://127.0.0.1:8000`. The server binds only to loopback. Its SQLite runtime database is stored under `%LOCALAPPDATA%\AgentIncidentReplayLab`, not in the repository.

## Delivery

Feature work starts from a GitHub Issue on a task branch, follows red-green-refactor, and receives separate Standards and Spec reviews. Commit with a Conventional Commit message, push the task branch, and open a Draft PR containing `Closes #N`. Mark it ready and squash-merge only after local checks, both review axes, GitHub CI, and review threads are all clear.
