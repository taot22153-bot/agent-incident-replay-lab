param(
    [switch]$SmokeTest,
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$FrontendIndex = Join-Path $RepoRoot "frontend\dist\index.html"

if (-not (Test-Path -LiteralPath $Python)) {
    throw "Missing .venv. Follow docs/DEVELOPMENT-WORKFLOW.md first."
}

if (-not (Test-Path -LiteralPath $FrontendIndex)) {
    & npm --prefix (Join-Path $RepoRoot "frontend") run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed." }
}

$SmokeDatabasePath = $null
if ($SmokeTest) {
    $SmokeDatabasePath = Join-Path $env:TEMP "airl-smoke-$([guid]::NewGuid().ToString('N')).db"
    $env:AIRL_DATABASE_URL = "sqlite:///$($SmokeDatabasePath.Replace('\', '/'))"
} else {
    $RuntimeDirectory = Join-Path $env:LOCALAPPDATA "AgentIncidentReplayLab"
    New-Item -Path $RuntimeDirectory -ItemType Directory -Force | Out-Null
    $DatabasePath = Join-Path $RuntimeDirectory "agent-incident-replay-lab.db"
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

if (-not $SmokeTest) {
    Write-Host "Agent Incident Replay Lab: http://127.0.0.1:$Port"
    & $Python @UvicornArguments
    exit $LASTEXITCODE
}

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

    $Admitted = Invoke-RestMethod -Uri "$BaseUrl/api/bundle-admissions/built-in" -Method Post
    $Bundles = @(Invoke-RestMethod -Uri "$BaseUrl/api/bundles")
    $Page = Invoke-WebRequest -Uri $BaseUrl -UseBasicParsing

    if ($Admitted.bundle_id -ne "support-ticket-exfiltration-v1") {
        throw "Built-in sample admission returned the wrong Bundle."
    }
    if ($Bundles.Count -ne 1) { throw "Smoke database did not contain one Bundle." }
    if ($Page.Content -notmatch "Agent Incident Replay Lab") {
        throw "Built frontend was not served."
    }
    Write-Output "SMOKE_OK bundle=$($Admitted.bundle_id) count=$($Bundles.Count)"
} finally {
    if ($null -ne $Server -and -not $Server.HasExited) {
        Stop-Process -Id $Server.Id -Force
        $Server.WaitForExit()
    }
    Remove-Item -LiteralPath $SmokeDatabasePath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $StdoutPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $StderrPath -Force -ErrorAction SilentlyContinue
}
