param(
    [string]$DatabasePath = "",
    [switch]$DeleteAllLocalData,
    [string]$ConfirmFullDelete = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$Python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$ConfirmationPhrase = "DELETE ALL AGENT INCIDENT REPLAY LAB DATA"

if (-not (Test-Path -LiteralPath $Python)) {
    throw "Missing .venv. Run scripts\setup.ps1 first."
}
if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    throw "LOCALAPPDATA is required to resolve the guarded runtime directory."
}

$LocalAppDataRoot = [System.IO.Path]::GetFullPath($env:LOCALAPPDATA)
$RuntimeDirectory = [System.IO.Path]::GetFullPath(
    (Join-Path $LocalAppDataRoot "AgentIncidentReplayLab")
)
if (
    -not [string]::Equals(
        (Split-Path -Parent $RuntimeDirectory),
        $LocalAppDataRoot.TrimEnd('\'),
        [System.StringComparison]::OrdinalIgnoreCase
    )
) {
    throw "Resolved runtime directory escaped LOCALAPPDATA."
}

if ($DeleteAllLocalData) {
    if (-not [string]::IsNullOrWhiteSpace($DatabasePath)) {
        throw "Full deletion does not accept a custom DatabasePath."
    }
    if ($ConfirmFullDelete -cne $ConfirmationPhrase) {
        throw "Full deletion requires -ConfirmFullDelete '$ConfirmationPhrase'."
    }
    $VerifiedTarget = [System.IO.Path]::GetFullPath($RuntimeDirectory)
    if (-not [string]::Equals(
        $VerifiedTarget,
        $RuntimeDirectory,
        [System.StringComparison]::OrdinalIgnoreCase
    )) {
        throw "Full deletion target verification failed."
    }
    if (Test-Path -LiteralPath $VerifiedTarget) {
        $RuntimeItem = Get-Item -LiteralPath $VerifiedTarget -Force
        if (
            ($RuntimeItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
        ) {
            throw "Full deletion refuses a runtime-directory reparse point."
        }
        $NestedReparsePoint = Get-ChildItem -LiteralPath $VerifiedTarget -Force -Recurse |
            Where-Object {
                ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
            } |
            Select-Object -First 1
        if ($null -ne $NestedReparsePoint) {
            throw "Full deletion refuses nested reparse points."
        }
        Remove-Item -LiteralPath $VerifiedTarget -Recurse -Force
    }
    Write-Output "FULL_LOCAL_DATA_DELETED target=guarded-runtime-directory"
    exit 0
}

if ([string]::IsNullOrWhiteSpace($DatabasePath)) {
    $DatabasePath = Join-Path $RuntimeDirectory "agent-incident-replay-lab.db"
} else {
    $DatabasePath = [System.IO.Path]::GetFullPath($DatabasePath)
}
$DatabaseDirectory = Split-Path -Parent $DatabasePath
New-Item -Path $DatabaseDirectory -ItemType Directory -Force | Out-Null
$DatabaseUrl = "sqlite:///$($DatabasePath.Replace('\', '/'))"
$env:AIRL_DATABASE_URL = $DatabaseUrl

& $Python -m alembic -c (Join-Path $RepoRoot "backend\alembic.ini") upgrade head
if ($LASTEXITCODE -ne 0) { throw "Database migration failed before demo reset." }

& $Python -m agent_incident_replay_lab.demo_data reset --database-url $DatabaseUrl
if ($LASTEXITCODE -ne 0) { throw "Scoped demo reset failed." }
