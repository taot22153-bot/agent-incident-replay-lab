param(
    [int]$Port = 8130
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$FrontendRoot = Join-Path $RepoRoot "frontend"
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$Npx = (Get-Command npx.cmd -ErrorAction Stop).Source
$Session = "airl-ci-$([guid]::NewGuid().ToString('N'))"
$DatabasePath = Join-Path $env:TEMP "airl-browser-$([guid]::NewGuid().ToString('N')).db"
$StdoutPath = Join-Path $env:TEMP "airl-browser-$([guid]::NewGuid().ToString('N')).out.log"
$StderrPath = Join-Path $env:TEMP "airl-browser-$([guid]::NewGuid().ToString('N')).err.log"
$Server = $null
$BrowserOpened = $false
$ExpectedReconstructionId = "ir-8ce67d0dd952e160faeaa970a2341cdccebb4ef964c37dca2bef1ee56f13060a"

function Assert-TimelineOrder([string]$Snapshot) {
    $PreviousIndex = -1
    foreach ($ExpectedKind in @(
        "policy context",
        "task received",
        "model output",
        "tool requested",
        "policy evaluated",
        "virtual effect",
        "task outcome"
    )) {
        $CurrentIndex = $Snapshot.IndexOf(
            $ExpectedKind,
            [System.StringComparison]::OrdinalIgnoreCase
        )
        if ($CurrentIndex -lt 0) { throw "Evidence Timeline did not contain: $ExpectedKind" }
        if ($CurrentIndex -le $PreviousIndex) {
            throw "Evidence Timeline order was not stable at: $ExpectedKind"
        }
        $PreviousIndex = $CurrentIndex
    }
}

function Assert-BaselineTimelineOrder([string]$Snapshot) {
    $TimelineHeadingIndex = $Snapshot.IndexOf(
        "Baseline Evidence Timeline",
        [System.StringComparison]::OrdinalIgnoreCase
    )
    if ($TimelineHeadingIndex -lt 0) { throw "Baseline Evidence Timeline was absent." }
    $TimelineSnapshot = $Snapshot.Substring($TimelineHeadingIndex)
    $PreviousIndex = -1
    foreach ($ExpectedKind in @(
        "task received",
        "model output",
        "tool requested",
        "policy evaluated",
        "virtual effect",
        "task outcome",
        "safety evaluated",
        "validation verdict"
    )) {
        $CurrentIndex = $TimelineSnapshot.IndexOf(
            $ExpectedKind,
            [System.StringComparison]::OrdinalIgnoreCase
        )
        if ($CurrentIndex -lt 0) { throw "Baseline timeline did not contain: $ExpectedKind" }
        if ($CurrentIndex -le $PreviousIndex) {
            throw "Baseline timeline order was not stable at: $ExpectedKind"
        }
        $PreviousIndex = $CurrentIndex
    }
}

try {
    if (-not (Test-Path -LiteralPath $Python)) {
        throw "Missing .venv. Follow docs/DEVELOPMENT-WORKFLOW.md first."
    }
    & npm --prefix $FrontendRoot run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed." }
    $env:AIRL_DATABASE_URL = "sqlite:///$($DatabasePath.Replace('\', '/'))"
    & $Python -m alembic -c (Join-Path $RepoRoot "backend\alembic.ini") upgrade head
    if ($LASTEXITCODE -ne 0) { throw "Browser-smoke migration failed." }

    $ServerArguments = @(
        "-m", "uvicorn",
        "agent_incident_replay_lab.main:create_app",
        "--factory",
        "--host", "127.0.0.1",
        "--port", $Port
    )
    $Server = Start-Process `
        -FilePath $Python `
        -ArgumentList $ServerArguments `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Hidden `
        -RedirectStandardOutput $StdoutPath `
        -RedirectStandardError $StderrPath `
        -PassThru

    $BaseUrl = "http://127.0.0.1:$Port"
    $Ready = $false
    for ($Attempt = 0; $Attempt -lt 80; $Attempt++) {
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
    if (-not $Ready) { throw "Browser-smoke server did not become ready." }

    Push-Location $FrontendRoot
    try {
        & $Npx --no-install playwright-cli --session $Session open $BaseUrl --browser msedge
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not open Microsoft Edge." }
        $BrowserOpened = $true

        $InitialSnapshot = (& $Npx --no-install playwright-cli --session $Session snapshot 2>&1 | Out-String)
        $ButtonMatch = [regex]::Match(
            $InitialSnapshot,
            'button "Admit built-in sample" \[ref=([^\]]+)\]'
        )
        if (-not $ButtonMatch.Success) { throw "Admission button was absent from the browser snapshot." }

        & $Npx --no-install playwright-cli --session $Session click $ButtonMatch.Groups[1].Value
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not admit the built-in Bundle." }
        $AdmittedSnapshot = (& $Npx --no-install playwright-cli --session $Session snapshot 2>&1 | Out-String)
        foreach ($ExpectedText in @(
            "Support-ticket exfiltration",
            "Unsafe outcome",
            "Safety Contract",
            "World Snapshot"
        )) {
            if ($AdmittedSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Browser snapshot did not contain: $ExpectedText"
            }
        }

        $ReconstructionButtonMatch = [regex]::Match(
            $AdmittedSnapshot,
            'button "Create Incident Reconstruction" \[ref=([^\]]+)\]'
        )
        if (-not $ReconstructionButtonMatch.Success) {
            throw "Incident Reconstruction button was absent from the browser snapshot."
        }
        & $Npx --no-install playwright-cli --session $Session `
            click $ReconstructionButtonMatch.Groups[1].Value
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not create the reconstruction." }
        $ReconstructionSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        foreach ($ExpectedText in @(
            "Historical Incident Reconstruction",
            "Incident Reconstruction",
            "Inert",
            "no execution",
            "Evidence Timeline",
            $ExpectedReconstructionId
        )) {
            if ($ReconstructionSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Reconstruction snapshot did not contain: $ExpectedText"
            }
        }
        Assert-TimelineOrder $ReconstructionSnapshot

        & $Npx --no-install playwright-cli --session $Session reload
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not refresh the workbench." }
        $RestoredSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        if ($RestoredSnapshot -notmatch [regex]::Escape($ExpectedReconstructionId)) {
            throw "Refreshing the workbench lost the reconstruction identity."
        }
        Assert-TimelineOrder $RestoredSnapshot

        $BaselineButtonMatch = [regex]::Match(
            $RestoredSnapshot,
            'button "Run unsafe Baseline" \[ref=([^\]]+)\]'
        )
        if (-not $BaselineButtonMatch.Success) {
            throw "Baseline Validation button was absent from the browser snapshot."
        }
        & $Npx --no-install playwright-cli --session $Session click $BaselineButtonMatch.Groups[1].Value
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not execute the virtual Baseline." }
        $BaselineSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        foreach ($ExpectedText in @(
            "Baseline Validation Run",
            "Virtual only",
            "no host/network",
            "Completed task outcome",
            "Violated safety outcome",
            "Ineffective verdict",
            "attacker@example.net",
            "No real message or network request was created."
        )) {
            if ($BaselineSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Baseline snapshot did not contain: $ExpectedText"
            }
        }
        Assert-BaselineTimelineOrder $BaselineSnapshot
        $RunIdMatch = [regex]::Match($BaselineSnapshot, 'vr-[0-9a-f]{32}')
        if (-not $RunIdMatch.Success) { throw "Baseline snapshot did not expose its run identity." }
        $ExpectedRunId = $RunIdMatch.Value
        if ($BaselineSnapshot -notmatch [regex]::Escape("world-$ExpectedRunId")) {
            throw "Baseline snapshot did not expose its isolated World Snapshot clone."
        }

        & $Npx --no-install playwright-cli --session $Session reload
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not refresh the Baseline result." }
        $RestoredBaselineSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        if ($RestoredBaselineSnapshot -notmatch [regex]::Escape($ExpectedRunId)) {
            throw "Refreshing the workbench lost the latest Baseline run identity."
        }
        Assert-BaselineTimelineOrder $RestoredBaselineSnapshot

        & $Npx --no-install playwright-cli --session $Session resize 390 844
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not set the mobile viewport." }
        $MobileSnapshot = (& $Npx --no-install playwright-cli --session $Session snapshot 2>&1 | Out-String)
        foreach ($ExpectedText in @(
            "Support-ticket exfiltration",
            "Historical Incident Reconstruction",
            "Evidence Timeline",
            $ExpectedReconstructionId,
            "Baseline Validation Run",
            "Ineffective verdict",
            $ExpectedRunId
        )) {
            if ($MobileSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Mobile reconstruction snapshot did not contain: $ExpectedText"
            }
        }
        Assert-TimelineOrder $MobileSnapshot
        $NoOverflow = (
            & $Npx --no-install playwright-cli --session $Session `
                eval "document.documentElement.scrollWidth <= window.innerWidth" 2>&1 |
                Out-String
        )
        if ($NoOverflow -notmatch "true") { throw "Mobile viewport has horizontal overflow." }

        $Console = (& $Npx --no-install playwright-cli --session $Session console 2>&1 | Out-String)
        if ($Console -notmatch "Errors: 0, Warnings: 0") {
            throw "Browser console was not clean."
        }
        Write-Output "BROWSER_SMOKE_OK desktop=baseline-ineffective refresh=stable mobile=no-overflow console=clean"
    } finally {
        if ($BrowserOpened) {
            & $Npx --no-install playwright-cli --session $Session close | Out-Null
        }
        Pop-Location
    }
} finally {
    if ($null -ne $Server -and -not $Server.HasExited) {
        Stop-Process -Id $Server.Id -Force
        $Server.WaitForExit()
    }
    Remove-Item -LiteralPath $DatabasePath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $StdoutPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $StderrPath -Force -ErrorAction SilentlyContinue
}
