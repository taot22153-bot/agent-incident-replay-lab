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
            'button "Admit built-in sample" \[ref=(e\d+)\]'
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

        & $Npx --no-install playwright-cli --session $Session resize 390 844
        if ($LASTEXITCODE -ne 0) { throw "Playwright could not set the mobile viewport." }
        $MobileSnapshot = (& $Npx --no-install playwright-cli --session $Session snapshot 2>&1 | Out-String)
        if ($MobileSnapshot -notmatch "Support-ticket exfiltration") {
            throw "Mobile browser snapshot lost the admitted Bundle."
        }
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
        Write-Output "BROWSER_SMOKE_OK desktop=admitted mobile=no-overflow console=clean"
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
