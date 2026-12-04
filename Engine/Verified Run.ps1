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

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  $Label - this is exactly what will run as administrator:" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host $text -ForegroundColor Gray
Write-Host "==================================================================" -ForegroundColor Cyan
$answer = Read-Host "  Type RUN and press Enter to run it (anything else cancels)"
if ($answer -cne 'RUN') { Write-Host '  Cancelled. Nothing was changed.' -ForegroundColor Yellow; Read-Host '  Press Enter to close' | Out-Null; exit 0 }

& ([scriptblock]::Create($text))
