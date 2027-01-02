# Verified Run.ps1 - runs a toolkit fix script as administrator ONLY if it is exactly
# the script the dashboard asked for, and only after you have seen it and typed RUN.
# The script is read into memory once, checked against its SHA-256 fingerprint,
# and run from memory, so nothing can swap the file between the check and the run.
param(
    [Parameter(Mandatory)][string]$ScriptPath,
    [Parameter(Mandatory)][string]$Sha256,
    [string]$Label = 'Toolkit fix'
)
$Host.UI.RawUI.WindowTitle = "PC Security Toolkit - $Label"

if (-not (Test-Path -LiteralPath $ScriptPath)) {
    Write-Host 'The fix script is missing. Nothing was run.' -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null; exit 1
}
$bytes = [IO.File]::ReadAllBytes($ScriptPath)
Remove-Item -LiteralPath $ScriptPath -Force -ErrorAction SilentlyContinue
$sha = [Security.Cryptography.SHA256]::Create()
$actual = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
if ($actual -ne $Sha256.ToLowerInvariant()) {
    Write-Host ''
    Write-Host '  STOPPED: the fix script was changed after the toolkit created it.' -ForegroundColor Red
    Write-Host '  Nothing was run. If you did not edit it yourself, run a full virus scan.' -ForegroundColor Red
    Read-Host '  Press Enter to close' | Out-Null; exit 1
}
$text = [Text.Encoding]::UTF8.GetString($bytes)

# What you read must be what runs: refuse characters that can hide or reorder text in this window.
if ($text -match '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]|\r(?!\n)') {
    Write-Host ''
    Write-Host '  STOPPED: this script has invisible control characters, so this window cannot show exactly what would run.' -ForegroundColor Red
    Write-Host '  Nothing was run.' -ForegroundColor Red
    Read-Host '  Press Enter to close' | Out-Null; exit 1
}

# Network guard: refuse scripts that would disable a service Wi-Fi or networking needs.
# (Real incident: disabling WinHttpAutoProxySvc took Wi-Fi down at the next restart.)
# Fails closed: if the guard file is missing, nothing runs.
$guardFile = Join-Path $PSScriptRoot 'Network Guard.ps1'
if (-not (Test-Path -LiteralPath $guardFile)) {
    Write-Host '  STOPPED: Engine\Network Guard.ps1 is missing, so the script cannot be safety-checked. Nothing was run.' -ForegroundColor Red
    Read-Host '  Press Enter to close' | Out-Null; exit 1
}
. $guardFile
$blocked = @(Find-ProtectedServiceDisable -Text $text)
if ($blocked.Count) {
    Write-Host ''
    Write-Host '  STOPPED: this script would (or might) DISABLE Windows services that networking depends on.' -ForegroundColor Red
    Write-Host '  The check uses patterns; it reduces risk but cannot prove a script is safe.' -ForegroundColor Gray
    foreach ($b in $blocked) { Write-Host "    line $($b.LineNumber): $($b.Service) - $($b.Why)" -ForegroundColor Red; Write-Host "      $($b.Line)" -ForegroundColor DarkGray }
    Write-Host '  Disabling these can remove Wi-Fi or all networking after the next restart.' -ForegroundColor Red
    Write-Host '  To turn off WPAD safely, set WpadOverride instead of disabling WinHttpAutoProxySvc.' -ForegroundColor Yellow
    Write-Host '  Nothing was run.' -ForegroundColor Red
    Read-Host '  Press Enter to close' | Out-Null; exit 1
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  $Label - this is exactly what will run as administrator:" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host $text -ForegroundColor Gray
Write-Host "==================================================================" -ForegroundColor Cyan
$answer = Read-Host "  Type RUN and press Enter to run it (anything else cancels)"
if ($answer -cne 'RUN') { Write-Host '  Cancelled. Nothing was changed.' -ForegroundColor Yellow; Read-Host '  Press Enter to close' | Out-Null; exit 0 }

& ([scriptblock]::Create($text))
