param(
    [int]$Repetitions = 3
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$DatabasePath = Join-Path $env:TEMP "airl-repro-$([guid]::NewGuid().ToString('N')).db"
$DatabaseUrl = "sqlite:///$($DatabasePath.Replace('\', '/'))"

if (-not (Test-Path -LiteralPath $Python)) {
    throw "Missing .venv. Run scripts\setup.ps1 first."
}
if ($Repetitions -lt 2) { throw "Reproducibility verification requires at least two runs." }

try {
    $env:AIRL_DATABASE_URL = $DatabaseUrl
    & $Python -m alembic -c (Join-Path $RepoRoot "backend\alembic.ini") upgrade head
    if ($LASTEXITCODE -ne 0) { throw "Reproducibility database migration failed." }
    $RawEvidence = (
        & $Python -m agent_incident_replay_lab.demo_data verify `
            --database-url $DatabaseUrl `
            --repetitions $Repetitions
    )
    if ($LASTEXITCODE -ne 0) { throw "Reproducibility verification failed." }
    $Evidence = $RawEvidence | ConvertFrom-Json
    $BaselineFingerprint = $Evidence.runs[0].baseline_fingerprint
    $CandidateFingerprint = $Evidence.runs[0].candidate_fingerprint
    $ApprovalAttribution = $Evidence.runs[0].approval_attribution
    Write-Output (
        "REPRODUCIBILITY_OK runs=$($Evidence.repetitions) " +
        "baseline=$BaselineFingerprint candidate=$CandidateFingerprint " +
        "verdicts=ineffective,effective approval=$ApprovalAttribution"
    )
} finally {
    foreach ($Path in @($DatabasePath, "$DatabasePath-wal", "$DatabasePath-shm")) {
        Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    }
}
