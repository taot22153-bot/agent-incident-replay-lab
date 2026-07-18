param()

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $Python)) {
    & py -3.12 -m venv (Join-Path $RepoRoot ".venv")
    if ($LASTEXITCODE -ne 0) { throw "Python 3.12 virtual environment setup failed." }
}

& $Python -m pip install -e "$RepoRoot\backend[dev]"
if ($LASTEXITCODE -ne 0) { throw "Local backend dependency setup failed." }

& npm --prefix (Join-Path $RepoRoot "frontend") install
if ($LASTEXITCODE -ne 0) { throw "Local frontend dependency setup failed." }
& npm --prefix (Join-Path $RepoRoot "frontend") run build
if ($LASTEXITCODE -ne 0) { throw "Local frontend build verification failed." }

Write-Output "SETUP_OK local-only=.venv,frontend/node_modules docker=not-required paid-api=not-required model-download=not-required"
