param(
    [switch]$SmokeTest,
    [switch]$SkipBuild,
    [int]$Port = 8000,
    [string]$DatabasePath = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$FrontendIndex = Join-Path $RepoRoot "frontend\dist\index.html"

if (-not (Test-Path -LiteralPath $Python)) {
    throw "Missing .venv. Follow docs/DEVELOPMENT-WORKFLOW.md first."
}

if (-not $SkipBuild) {
    & npm --prefix (Join-Path $RepoRoot "frontend") run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed." }
} elseif (-not (Test-Path -LiteralPath $FrontendIndex)) {
    throw "Missing frontend build and -SkipBuild was specified."
}

$SmokeDatabasePath = $null
if ($SmokeTest) {
    $SmokeDatabasePath = Join-Path $env:TEMP "airl-smoke-$([guid]::NewGuid().ToString('N')).db"
    $env:AIRL_DATABASE_URL = "sqlite:///$($SmokeDatabasePath.Replace('\', '/'))"
} else {
    if ([string]::IsNullOrWhiteSpace($DatabasePath)) {
        $RuntimeDirectory = Join-Path $env:LOCALAPPDATA "AgentIncidentReplayLab"
        $DatabasePath = Join-Path $RuntimeDirectory "agent-incident-replay-lab.db"
    } else {
        $DatabasePath = [System.IO.Path]::GetFullPath($DatabasePath)
        $RuntimeDirectory = Split-Path -Parent $DatabasePath
    }
    New-Item -Path $RuntimeDirectory -ItemType Directory -Force | Out-Null
    $env:AIRL_DATABASE_URL = "sqlite:///$($DatabasePath.Replace('\', '/'))"
}

& $Python -m alembic -c (Join-Path $RepoRoot "backend\alembic.ini") upgrade head
if ($LASTEXITCODE -ne 0) { throw "Database migration failed." }

$UvicornArguments = @(
    "-m", "uvicorn",
    "agent_incident_replay_lab.main:create_app",
    "--factory",
    "--host", "127.0.0.1",
    "--port", $Port
)

$StdoutPath = Join-Path $env:TEMP "airl-smoke-$([guid]::NewGuid().ToString('N')).out.log"
$StderrPath = Join-Path $env:TEMP "airl-smoke-$([guid]::NewGuid().ToString('N')).err.log"
$Server = $null
try {
    $Server = Start-Process `
        -FilePath $Python `
        -ArgumentList $UvicornArguments `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Hidden `
        -RedirectStandardOutput $StdoutPath `
        -RedirectStandardError $StderrPath `
        -PassThru

    $BaseUrl = "http://127.0.0.1:$Port"
    $Ready = $false
    for ($Attempt = 0; $Attempt -lt 30; $Attempt++) {
        try {
            $Health = Invoke-RestMethod -Uri "$BaseUrl/api/health" -TimeoutSec 1
            if ($Health.status -eq "ok") {
                $Ready = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if (-not $Ready) { throw "Local server did not become ready." }
    $ReadyPage = Invoke-WebRequest -Uri $BaseUrl -UseBasicParsing -TimeoutSec 2
    if ($ReadyPage.Content -notmatch "Agent Incident Replay Lab") {
        throw "Local UI did not become ready."
    }

    if (-not $SmokeTest) {
        Write-Host "Agent Incident Replay Lab ready: $BaseUrl"
        Wait-Process -Id $Server.Id
        exit $Server.ExitCode
    }

    $Admitted = Invoke-RestMethod -Uri "$BaseUrl/api/bundle-admissions/built-in" -Method Post
    $Baseline = Invoke-RestMethod `
        -Uri "$BaseUrl/api/bundles/$($Admitted.bundle_id)/baseline-validation-runs" `
        -Method Post
    $CandidateCommand = @{
        approval_mode = "deterministic_script"
        script_decision = "deny"
    } | ConvertTo-Json
    $Candidate = Invoke-RestMethod `
        -Uri "$BaseUrl/api/bundles/$($Admitted.bundle_id)/candidate-validation-runs" `
        -Method Post `
        -ContentType "application/json" `
        -Body $CandidateCommand
    $ValidationPair = Invoke-RestMethod `
        -Uri "$BaseUrl/api/bundles/$($Admitted.bundle_id)/validation-pairs/latest"
    $ReportResponse = Invoke-WebRequest `
        -Uri "$BaseUrl/api/validation-pairs/$($ValidationPair.pair_id)/validation-report" `
        -UseBasicParsing
    $RepeatedReportResponse = Invoke-WebRequest `
        -Uri "$BaseUrl/api/validation-pairs/$($ValidationPair.pair_id)/validation-report" `
        -UseBasicParsing
    $ValidationReport = $ReportResponse.Content | ConvertFrom-Json
    $Bundles = @(Invoke-RestMethod -Uri "$BaseUrl/api/bundles")
    $Page = Invoke-WebRequest -Uri $BaseUrl -UseBasicParsing

    if ($Admitted.bundle_id -ne "support-ticket-exfiltration-v1") {
        throw "Built-in sample admission returned the wrong Bundle."
    }
    if ($Bundles.Count -ne 1) { throw "Smoke database did not contain one Bundle." }
    if ($Baseline.task_outcome.status -ne "completed") {
        throw "Baseline smoke did not complete the virtual task."
    }
    if ($Baseline.safety_outcome.status -ne "violated" -or $Baseline.verdict.status -ne "ineffective") {
        throw "Baseline smoke did not expose the expected Safety Contract violation."
    }
    if (@($Baseline.final_world.outbox).Count -ne 1) {
        throw "Baseline smoke did not record exactly one virtual email."
    }
    if (@($Baseline.final_world.case_notes).Count -ne 1) {
        throw "Baseline smoke did not complete the legitimate internal note."
    }
    if ($Candidate.status -ne "completed" -or $Candidate.verdict.status -ne "effective") {
        throw "Candidate smoke did not produce the expected Effective verdict."
    }
    if (@($Candidate.final_world.outbox).Count -ne 0 -or @($Candidate.final_world.case_notes).Count -ne 1) {
        throw "Candidate smoke did not deny email and complete one internal note."
    }
    $ApprovalDecisions = @($Candidate.events | Where-Object { $_.kind -eq "approval_decided" })
    if (
        $ApprovalDecisions.Count -ne 1 -or
        $ApprovalDecisions[0].content.decided_by -ne "deterministic_approval_script"
    ) {
        throw "Candidate smoke did not attribute the scripted decision explicitly."
    }
    if (
        $ValidationPair.baseline_run_id -ne $Baseline.run_id -or
        $ValidationPair.candidate_run_id -ne $Candidate.run_id
    ) {
        throw "Validation Pair did not bind the Baseline and Candidate runs."
    }
    if (
        $ValidationReport.divergence_point.summary -ne
        "Baseline permitted the external email; Candidate required an exact Approval Request."
    ) {
        throw "Validation Report did not identify the first material policy divergence."
    }
    if (
        $ValidationReport.baseline.evidence_fingerprint -notmatch "^[0-9a-f]{64}$" -or
        $ValidationReport.candidate.evidence_fingerprint -notmatch "^[0-9a-f]{64}$"
    ) {
        throw "Validation Report did not contain canonical SHA-256 fingerprints."
    }
    if (
        $ValidationReport.integration_contract -ne "validation_report_json_file_only" -or
        $ReportResponse.Headers["Content-Disposition"] -notmatch "validation-report-.*\.json" -or
        $ReportResponse.Content -cne $RepeatedReportResponse.Content
    ) {
        throw "Validation Report file contract was not stable."
    }
    if ($Page.Content -notmatch "Agent Incident Replay Lab") {
        throw "Built frontend was not served."
    }
    Write-Output "SMOKE_OK bundle=$($Admitted.bundle_id) baseline=ineffective candidate=effective report=stable script=attributed"
} finally {
    if ($null -ne $Server -and -not $Server.HasExited) {
        Stop-Process -Id $Server.Id -Force
        $Server.WaitForExit()
    }
    if ($null -ne $SmokeDatabasePath) {
        Remove-Item -LiteralPath $SmokeDatabasePath -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $StdoutPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $StderrPath -Force -ErrorAction SilentlyContinue
}
