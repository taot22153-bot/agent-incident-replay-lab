# Development workflow

## Prerequisites

- Windows PowerShell
- Python 3.12
- Node.js 24

The product is local-only and requires no Docker, cloud API, model download, or paid service.

## One-time setup

From the repository root, the supported setup wrapper is:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\setup.ps1
```

Its equivalent manual commands are:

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
npm --prefix frontend run test:browser:ci
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-reset-safety.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-reproducibility.ps1
```

The browser smoke uses Playwright CLI with an installed browser channel: local acceptance defaults to Microsoft Edge and CI explicitly selects Chrome. It runs the complete journey at 1440×1000 and 390×844, snapshots the page before using element refs, restarts the API while approval is waiting, probes actual report export, follows a Divergence Point link, verifies stable fingerprints and verdicts, captures ignored runtime screenshots, checks horizontal overflow, and requires a clean console. It does not download a browser. Committed documentation screenshots are protected from mutation unless `scripts\browser-smoke.ps1 -UpdateDocumentationScreenshots` is explicitly selected.

## Run the local workbench

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-demo.ps1
```

Open `http://127.0.0.1:8000`. The server binds only to loopback. Its SQLite runtime database is stored under `%LOCALAPPDATA%\AgentIncidentReplayLab`, not in the repository.

Use `scripts\reset-demo.ps1` for the normal scoped reset. The separately confirmed full deletion and the complete interview flow are documented in [`DEMO.md`](DEMO.md).

## Delivery

Feature work starts from a GitHub Issue on a task branch, follows red-green-refactor, and receives separate Standards and Spec reviews. Commit with a Conventional Commit message, push the task branch, and open a Draft PR containing `Closes #N`. Mark it ready and squash-merge only after local checks, both review axes, GitHub CI, and review threads are all clear.
