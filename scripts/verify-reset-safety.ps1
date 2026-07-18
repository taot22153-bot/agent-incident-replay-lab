param()

$ErrorActionPreference = "Stop"
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$ResetScript = Join-Path $RepoRoot "scripts\reset-demo.ps1"
$TempBase = [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$TempRoot = [System.IO.Path]::GetFullPath(
    (Join-Path $TempBase "airl-reset-safety-$([guid]::NewGuid().ToString('N'))")
)
if (-not [string]::Equals(
    (Split-Path -Parent $TempRoot),
    $TempBase,
    [System.StringComparison]::OrdinalIgnoreCase
)) {
    throw "Reset-safety test target escaped the temporary directory."
}

$PreviousLocalAppData = $env:LOCALAPPDATA
try {
    $env:LOCALAPPDATA = $TempRoot
    $RuntimeDirectory = Join-Path $TempRoot "AgentIncidentReplayLab"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $ResetScript
    if ($LASTEXITCODE -ne 0) { throw "Scoped default reset failed in the temporary runtime." }
    if (-not (Test-Path -LiteralPath (Join-Path $RuntimeDirectory "agent-incident-replay-lab.db"))) {
        throw "Scoped default reset did not create its temporary database."
    }

    $ErrorActionPreference = "Continue"
    $WrongConfirmation = (
        & powershell -NoProfile -ExecutionPolicy Bypass -File $ResetScript `
            -DeleteAllLocalData `
            -ConfirmFullDelete "WRONG" 2>&1 |
            Out-String
    )
    $WrongExitCode = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($WrongExitCode -eq 0) { throw "Wrong full-delete confirmation unexpectedly succeeded." }
    if (-not (Test-Path -LiteralPath $RuntimeDirectory)) {
        throw "Wrong full-delete confirmation removed local data."
    }
    if ($WrongConfirmation -notmatch "requires -ConfirmFullDelete") {
        throw "Wrong full-delete confirmation did not explain the required guard."
    }

    Remove-Item -LiteralPath $RuntimeDirectory -Recurse -Force
    $JunctionTarget = Join-Path $TempRoot "junction-target"
    New-Item -Path $JunctionTarget -ItemType Directory -Force | Out-Null
    $JunctionMarker = Join-Path $JunctionTarget "must-survive.txt"
    New-Item -Path $JunctionMarker -ItemType File -Force | Out-Null
    New-Item -Path $RuntimeDirectory -ItemType Junction -Target $JunctionTarget | Out-Null
    $ErrorActionPreference = "Continue"
    $ReparseRefusal = (
        & powershell -NoProfile -ExecutionPolicy Bypass -File $ResetScript `
            -DeleteAllLocalData `
            -ConfirmFullDelete "DELETE ALL AGENT INCIDENT REPLAY LAB DATA" 2>&1 |
            Out-String
    )
    $ReparseExitCode = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($ReparseExitCode -eq 0) { throw "Reparse-point full deletion unexpectedly succeeded." }
    if (-not (Test-Path -LiteralPath $JunctionMarker)) {
        throw "Reparse-point refusal did not preserve the junction target."
    }
    if ($ReparseRefusal -notmatch "refuses a runtime-directory reparse point") {
        throw "Reparse-point refusal did not explain the target guard."
    }
    [System.IO.Directory]::Delete($RuntimeDirectory)
    New-Item -Path $RuntimeDirectory -ItemType Directory -Force | Out-Null
    $NestedJunction = Join-Path $RuntimeDirectory "nested-link"
    New-Item -Path $NestedJunction -ItemType Junction -Target $JunctionTarget | Out-Null
    $ErrorActionPreference = "Continue"
    $NestedReparseRefusal = (
        & powershell -NoProfile -ExecutionPolicy Bypass -File $ResetScript `
            -DeleteAllLocalData `
            -ConfirmFullDelete "DELETE ALL AGENT INCIDENT REPLAY LAB DATA" 2>&1 |
            Out-String
    )
    $NestedReparseExitCode = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($NestedReparseExitCode -eq 0) {
        throw "Nested reparse-point full deletion unexpectedly succeeded."
    }
    if (-not (Test-Path -LiteralPath $JunctionMarker)) {
        throw "Nested reparse-point refusal did not preserve the junction target."
    }
    if ($NestedReparseRefusal -notmatch "refuses nested reparse points") {
        throw "Nested reparse-point refusal did not explain the target guard."
    }
    [System.IO.Directory]::Delete($NestedJunction)

    & powershell -NoProfile -ExecutionPolicy Bypass -File $ResetScript `
        -DeleteAllLocalData `
        -ConfirmFullDelete "DELETE ALL AGENT INCIDENT REPLAY LAB DATA"
    if ($LASTEXITCODE -ne 0) { throw "Exact full-delete confirmation failed." }
    if (Test-Path -LiteralPath $RuntimeDirectory) {
        throw "Exact full-delete confirmation did not remove the guarded runtime directory."
    }
    Write-Output "RESET_SAFETY_OK wrong-confirmation=preserved reparse-points=refused exact-confirmation=deleted target=temp-only"
} finally {
    $env:LOCALAPPDATA = $PreviousLocalAppData
    $VerifiedCleanupTarget = [System.IO.Path]::GetFullPath($TempRoot)
    if (
        [string]::Equals(
            (Split-Path -Parent $VerifiedCleanupTarget),
            $TempBase,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -and
        (Test-Path -LiteralPath $VerifiedCleanupTarget)
    ) {
        Remove-Item -LiteralPath $VerifiedCleanupTarget -Recurse -Force
    }
}
