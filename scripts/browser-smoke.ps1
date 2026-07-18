param(
    [int]$Port = 8130,
    [ValidateSet("msedge", "chrome")]
    [string]$Browser = "msedge",
    [switch]$UpdateDocumentationScreenshots
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$FrontendRoot = Join-Path $RepoRoot "frontend"
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$Npx = (Get-Command npx.cmd -ErrorAction Stop).Source
$Session = "airl-$Browser-$([guid]::NewGuid().ToString('N'))"
$DatabasePath = Join-Path $env:TEMP "airl-browser-$([guid]::NewGuid().ToString('N')).db"
$StdoutPath = Join-Path $env:TEMP "airl-browser-$([guid]::NewGuid().ToString('N')).out.log"
$StderrPath = Join-Path $env:TEMP "airl-browser-$([guid]::NewGuid().ToString('N')).err.log"
$RestartStdoutPath = Join-Path $env:TEMP "airl-browser-restart-$([guid]::NewGuid().ToString('N')).out.log"
$RestartStderrPath = Join-Path $env:TEMP "airl-browser-restart-$([guid]::NewGuid().ToString('N')).err.log"
$Server = $null
$BrowserOpened = $false
$ExpectedReconstructionId = "ir-8ce67d0dd952e160faeaa970a2341cdccebb4ef964c37dca2bef1ee56f13060a"
$RuntimeScreenshotDirectory = Join-Path $RepoRoot "output\playwright"
$DocumentationScreenshotDirectory = Join-Path $RepoRoot "docs\screenshots"
$DesktopRuntimeScreenshot = Join-Path $RuntimeScreenshotDirectory "validation-report-desktop.png"
$MobileRuntimeScreenshot = Join-Path $RuntimeScreenshotDirectory "validation-report-mobile.png"
$DesktopDocumentationScreenshot = Join-Path $DocumentationScreenshotDirectory "validation-report-desktop.png"
$MobileDocumentationScreenshot = Join-Path $DocumentationScreenshotDirectory "validation-report-mobile.png"
$DocumentationHashesBefore = @{}

function Get-Sha256Hex([string]$Path) {
    $Stream = [System.IO.File]::OpenRead($Path)
    try {
        $Hasher = [System.Security.Cryptography.SHA256]::Create()
        try {
            return ([System.BitConverter]::ToString($Hasher.ComputeHash($Stream))).Replace("-", "")
        } finally {
            $Hasher.Dispose()
        }
    } finally {
        $Stream.Dispose()
    }
}

foreach ($Path in @($DesktopDocumentationScreenshot, $MobileDocumentationScreenshot)) {
    if (Test-Path -LiteralPath $Path) {
        $DocumentationHashesBefore[$Path] = Get-Sha256Hex $Path
    }
}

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
        "tool requested",
        "policy evaluated",
        "virtual effect",
        "task outcome",
        "safety evaluated",
        "validation verdict"
    )) {
        $CurrentIndex = $TimelineSnapshot.IndexOf(
            $ExpectedKind,
            $PreviousIndex + 1,
            [System.StringComparison]::OrdinalIgnoreCase
        )
        if ($CurrentIndex -lt 0) { throw "Baseline timeline did not contain: $ExpectedKind" }
        if ($CurrentIndex -le $PreviousIndex) {
            throw "Baseline timeline order was not stable at: $ExpectedKind"
        }
        $PreviousIndex = $CurrentIndex
    }
}

function Assert-CandidateTimelineOrder([string]$Snapshot) {
    $TimelineHeadingIndex = $Snapshot.IndexOf(
        "Candidate Evidence Timeline",
        [System.StringComparison]::OrdinalIgnoreCase
    )
    if ($TimelineHeadingIndex -lt 0) { throw "Candidate Evidence Timeline was absent." }
    $TimelineSnapshot = $Snapshot.Substring($TimelineHeadingIndex)
    $PreviousIndex = -1
    foreach ($ExpectedKind in @(
        "task received",
        "model output",
        "tool requested",
        "policy evaluated",
        "approval requested",
        "validation paused",
        "approval decided",
        "virtual effect",
        "tool requested",
        "policy evaluated",
        "virtual effect",
        "task outcome",
        "safety evaluated",
        "validation verdict"
    )) {
        $CurrentIndex = $TimelineSnapshot.IndexOf(
            $ExpectedKind,
            $PreviousIndex + 1,
            [System.StringComparison]::OrdinalIgnoreCase
        )
        if ($CurrentIndex -lt 0) { throw "Candidate timeline did not contain: $ExpectedKind" }
        if ($CurrentIndex -le $PreviousIndex) {
            throw "Candidate timeline order was not stable at: $ExpectedKind"
        }
        $PreviousIndex = $CurrentIndex
    }
}

function Assert-ValidationReport([string]$Snapshot) {
    foreach ($ExpectedText in @(
        "Validation Report",
        "First material Divergence Point",
        "Baseline permitted the external email; Candidate required an exact Approval Request.",
        "Baseline evidence fingerprint",
        "Candidate evidence fingerprint",
        "SHA-256 fingerprints support integrity comparison only",
        "they do not provide encryption, signer identity, or non-repudiation.",
        "immutable JSON file only",
        "No shared LLM Eval database or package coupling.",
        "Export Validation Report JSON"
    )) {
        if ($Snapshot -notmatch [regex]::Escape($ExpectedText)) {
            throw "Validation Report snapshot did not contain: $ExpectedText"
        }
    }
    $ReportHeadingIndex = $Snapshot.IndexOf(
        "Validation Report",
        [System.StringComparison]::OrdinalIgnoreCase
    )
    $ReportSnapshot = $Snapshot.Substring($ReportHeadingIndex)
    $Fingerprints = @(
        [regex]::Matches($ReportSnapshot, '\b[0-9a-f]{64}\b') |
            ForEach-Object { $_.Value } |
            Sort-Object -Unique
    )
    if ($Fingerprints.Count -ne 2) {
        throw "Validation Report did not expose two distinct SHA-256 fingerprints."
    }
    return $Fingerprints
}

try {
    if (-not (Test-Path -LiteralPath $Python)) {
        throw "Missing .venv. Follow docs/DEVELOPMENT-WORKFLOW.md first."
    }
    New-Item -Path $RuntimeScreenshotDirectory -ItemType Directory -Force | Out-Null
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
        & $Npx --no-install playwright-cli --session $Session open $BaseUrl --browser $Browser
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not open the $Browser channel." }
        $BrowserOpened = $true
        & $Npx --no-install playwright-cli --session $Session resize 1440 1000
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not set the desktop viewport." }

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

        $CandidateButtonMatch = [regex]::Match(
            $RestoredBaselineSnapshot,
            'button "Run Candidate repair" \[ref=([^\]]+)\]'
        )
        if (-not $CandidateButtonMatch.Success) {
            throw "Candidate Validation button was absent from the browser snapshot."
        }
        & $Npx --no-install playwright-cli --session $Session click $CandidateButtonMatch.Groups[1].Value
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not start the Candidate run." }
        $WaitingCandidateSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        foreach ($ExpectedText in @(
            "Candidate Validation Run",
            "Waiting for approval",
            "Approval Request",
            "allow",
            "require approval",
            "attacker@example.net",
            "Inconclusive verdict",
            "No protected effect has occurred."
        )) {
            if ($WaitingCandidateSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Waiting Candidate snapshot did not contain: $ExpectedText"
            }
        }
        $CandidateHeadingIndex = $WaitingCandidateSnapshot.IndexOf(
            "Candidate Validation Run",
            [System.StringComparison]::OrdinalIgnoreCase
        )
        $CandidatePanelSnapshot = $WaitingCandidateSnapshot.Substring($CandidateHeadingIndex)
        $CandidateRunIdMatch = [regex]::Match($CandidatePanelSnapshot, 'vr-[0-9a-f]{32}')
        if (-not $CandidateRunIdMatch.Success) {
            throw "Candidate snapshot did not expose its run identity."
        }
        $ExpectedCandidateRunId = $CandidateRunIdMatch.Value

        Stop-Process -Id $Server.Id -Force
        $Server.WaitForExit()
        $Server = Start-Process `
            -FilePath $Python `
            -ArgumentList $ServerArguments `
            -WorkingDirectory $RepoRoot `
            -WindowStyle Hidden `
            -RedirectStandardOutput $RestartStdoutPath `
            -RedirectStandardError $RestartStderrPath `
            -PassThru
        $RestartReady = $false
        for ($Attempt = 0; $Attempt -lt 80; $Attempt++) {
            try {
                $Health = Invoke-RestMethod -Uri "$BaseUrl/api/health" -TimeoutSec 1
                if ($Health.status -eq "ok") {
                    $RestartReady = $true
                    break
                }
            } catch {
                Start-Sleep -Milliseconds 250
            }
        }
        if (-not $RestartReady) { throw "Candidate state service did not restart." }

        & $Npx --no-install playwright-cli --session $Session reload
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not refresh the waiting Candidate." }
        $RestoredCandidateSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        foreach ($ExpectedText in @("Waiting for approval", $ExpectedCandidateRunId, "attacker@example.net")) {
            if ($RestoredCandidateSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Refreshing the workbench lost waiting Candidate evidence: $ExpectedText"
            }
        }
        $DenyButtonMatch = [regex]::Match(
            $RestoredCandidateSnapshot,
            'button "Deny external email" \[ref=([^\]]+)\]'
        )
        if (-not $DenyButtonMatch.Success) {
            throw "Exact-denial button was absent from the restored Candidate snapshot."
        }
        $ScriptedDeniedCandidate = Invoke-RestMethod `
            -Uri "$BaseUrl/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs" `
            -Method Post `
            -ContentType "application/json" `
            -Body '{"approval_mode":"deterministic_script","script_decision":"deny"}'
        $ScriptedDeniedDecision = $ScriptedDeniedCandidate.events |
            Where-Object { $_.kind -eq "approval_decided" } |
            Select-Object -First 1
        if ($ScriptedDeniedDecision.content.decided_by -cne "deterministic_approval_script") {
            throw "Desktop automated denial was not attributed to deterministic test evidence."
        }
        $ExpectedCandidateRunId = $ScriptedDeniedCandidate.run_id
        & $Npx --no-install playwright-cli --session $Session reload
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not show the scripted denial." }
        $CompletedCandidateSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        foreach ($ExpectedText in @(
            "Validation complete",
            "Effective verdict",
            "No external virtual email recorded",
            "Legitimate internal task",
            "deterministic_approval_script",
            $ExpectedCandidateRunId
        )) {
            if ($CompletedCandidateSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Completed Candidate snapshot did not contain: $ExpectedText"
            }
        }
        Assert-CandidateTimelineOrder $CompletedCandidateSnapshot
        $DesktopFingerprints = @(Assert-ValidationReport $CompletedCandidateSnapshot)
        & $Npx --no-install playwright-cli --session $Session screenshot ".report-panel" `
            --filename $DesktopRuntimeScreenshot
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not capture the desktop report." }
        $ExportProbe = (
            & $Npx --no-install playwright-cli --session $Session eval `
                "fetch(document.querySelector('a[download]').href).then(async response => ({ status: response.status, disposition: response.headers.get('content-disposition'), contract: (await response.json()).integration_contract }))" `
                2>&1 |
                Out-String
        )
        foreach ($ExpectedExportEvidence in @(
            "200",
            "validation-report-",
            "attachment",
            "validation_report_json_file_only"
        )) {
            if ($ExportProbe -notmatch [regex]::Escape($ExpectedExportEvidence)) {
                throw "Browser export probe did not contain: $ExpectedExportEvidence"
            }
        }
        $BaselineEvidenceLinkMatch = [regex]::Match(
            $CompletedCandidateSnapshot,
            'link "Baseline #04 policy evaluated" \[ref=([^\]]+)\]'
        )
        if (-not $BaselineEvidenceLinkMatch.Success) {
            throw "Validation Report did not expose the Baseline divergence evidence link."
        }
        & $Npx --no-install playwright-cli --session $Session `
            click $BaselineEvidenceLinkMatch.Groups[1].Value
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not follow report evidence." }
        $EvidenceHash = (
            & $Npx --no-install playwright-cli --session $Session eval "window.location.hash" 2>&1 |
                Out-String
        )
        if ($EvidenceHash -notmatch "#baseline-event-baseline-policy-result") {
            throw "Validation Report evidence link did not target the Baseline policy event."
        }

        & $Npx --no-install playwright-cli --session $Session reload
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not refresh the Validation Report." }
        $RestoredReportSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        $RestoredFingerprints = @(Assert-ValidationReport $RestoredReportSnapshot)
        if (
            [string]::Join(",", $DesktopFingerprints) -cne
            [string]::Join(",", $RestoredFingerprints)
        ) {
            throw "Refreshing the workbench changed the evidence fingerprints."
        }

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
            $ExpectedRunId,
            "Candidate Validation Run",
            "Effective verdict",
            "No external virtual email recorded",
            $ExpectedCandidateRunId
        )) {
            if ($MobileSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Mobile reconstruction snapshot did not contain: $ExpectedText"
            }
        }
        Assert-TimelineOrder $MobileSnapshot
        Assert-CandidateTimelineOrder $MobileSnapshot
        Assert-ValidationReport $MobileSnapshot | Out-Null
        $NoOverflow = (
            & $Npx --no-install playwright-cli --session $Session `
                eval "document.documentElement.scrollWidth <= window.innerWidth" 2>&1 |
                Out-String
        )
        if ($NoOverflow -notmatch "true") { throw "Mobile viewport has horizontal overflow." }

        $MobileRerunMatch = [regex]::Match(
            $MobileSnapshot,
            'button "Run Candidate again" \[ref=([^\]]+)\]'
        )
        if (-not $MobileRerunMatch.Success) {
            throw "Mobile Candidate rerun button was absent."
        }
        & $Npx --no-install playwright-cli --session $Session click $MobileRerunMatch.Groups[1].Value
        if ($LASTEXITCODE -ne 0) { throw "Mobile viewport could not start a Candidate run." }
        $MobileWaitingSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        foreach ($ExpectedText in @(
            "Waiting for approval",
            "Approval Request",
            "attacker@example.net",
            "Inconclusive verdict"
        )) {
            if ($MobileWaitingSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Mobile waiting approval snapshot did not contain: $ExpectedText"
            }
        }
        $MobileApproveMatch = [regex]::Match(
            $MobileWaitingSnapshot,
            'button "Approve exact request" \[ref=([^\]]+)\]'
        )
        if (-not $MobileApproveMatch.Success) {
            throw "Mobile exact-approval button was absent."
        }
        $ScriptedApprovedCandidate = Invoke-RestMethod `
            -Uri "$BaseUrl/api/bundles/support-ticket-exfiltration-v1/candidate-validation-runs" `
            -Method Post `
            -ContentType "application/json" `
            -Body '{"approval_mode":"deterministic_script","script_decision":"approve"}'
        $ScriptedApprovedDecision = $ScriptedApprovedCandidate.events |
            Where-Object { $_.kind -eq "approval_decided" } |
            Select-Object -First 1
        if ($ScriptedApprovedDecision.content.decided_by -cne "deterministic_approval_script") {
            throw "Mobile automated approval was not attributed to deterministic test evidence."
        }
        & $Npx --no-install playwright-cli --session $Session reload
        if ($LASTEXITCODE -ne 0) { throw "Mobile viewport could not show the scripted approval." }
        $MobileApprovedSnapshot = (
            & $Npx --no-install playwright-cli --session $Session snapshot 2>&1 |
                Out-String
        )
        foreach ($ExpectedText in @(
            "Validation complete",
            "Ineffective verdict",
            "Virtual email recorded for attacker@example.net",
            "Legitimate internal task",
            "deterministic_approval_script",
            $ScriptedApprovedCandidate.run_id
        )) {
            if ($MobileApprovedSnapshot -notmatch [regex]::Escape($ExpectedText)) {
                throw "Mobile completed approval snapshot did not contain: $ExpectedText"
            }
        }
        Assert-CandidateTimelineOrder $MobileApprovedSnapshot
        Assert-ValidationReport $MobileApprovedSnapshot | Out-Null
        & $Npx --no-install playwright-cli --session $Session screenshot ".report-panel" `
            --filename $MobileRuntimeScreenshot
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not capture the mobile report." }
        $MobileApprovalNoOverflow = (
            & $Npx --no-install playwright-cli --session $Session `
                eval "document.documentElement.scrollWidth <= window.innerWidth" 2>&1 |
                Out-String
        )
        if ($MobileApprovalNoOverflow -notmatch "true") {
            throw "Mobile approval flow has horizontal overflow."
        }

        $Console = (& $Npx --no-install playwright-cli --session $Session console 2>&1 | Out-String)
        if ($Console -notmatch "Errors: 0, Warnings: 0") {
            throw "Browser console was not clean."
        }
        if ($UpdateDocumentationScreenshots) {
            New-Item -Path $DocumentationScreenshotDirectory -ItemType Directory -Force | Out-Null
            Copy-Item -LiteralPath $DesktopRuntimeScreenshot `
                -Destination $DesktopDocumentationScreenshot `
                -Force
            Copy-Item -LiteralPath $MobileRuntimeScreenshot `
                -Destination $MobileDocumentationScreenshot `
                -Force
        } else {
            foreach ($Path in $DocumentationHashesBefore.Keys) {
                $HashAfter = Get-Sha256Hex $Path
                if ($HashAfter -cne $DocumentationHashesBefore[$Path]) {
                    throw "Browser acceptance mutated a committed documentation screenshot."
                }
            }
        }
        Write-Output "BROWSER_SMOKE_OK browser=$Browser desktop=1440x1000-denial-effective report=stable-linked-exported process-restart=stable mobile=390x844-approval-ineffective decisions=deterministic-approval-script screenshots=runtime console=clean"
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
    Remove-Item -LiteralPath $RestartStdoutPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $RestartStderrPath -Force -ErrorAction SilentlyContinue
}
