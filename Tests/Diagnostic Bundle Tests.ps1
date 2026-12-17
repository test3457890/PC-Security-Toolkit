# Diagnostic Bundle Tests.ps1 - pure tests for Engine\Diagnostic Bundle.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Diagnostic Bundle Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Diagnostic Bundle.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== Redaction ==' -ForegroundColor Cyan
$pairs = @(@('C:\Users\fakeuser', '%USERPROFILE%'), @('FAKE-LAPTOP', 'THIS-PC'), @('fakeuser', 'USER'), @('MyHomeWiFi', 'WIFI-NAME'))
$token = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6'
$raw = @"
12:00:01 [INFO] Started for fakeuser on FAKE-LAPTOP, root C:\Users\fakeuser\AppData\Local\PCSecurityToolkit
12:00:02 [INFO] Request with X-Toolkit-Token: $token
12:00:03 [WARN] Connected to MyHomeWiFi
12:00:04 [ERROR] provider said Bearer abcdefghijklmnop0123456789 was rejected; key sk-ant-api03-ZZZZZZZZZZZZZZZZZZZZ
12:00:05 [INFO] backup password=hunter2 used; api_key: QWERTYUIOP123456
12:00:06 [INFO] mail from someone@example.com to techtipsalwaysoutside@protonmail.com
12:00:07 [INFO] File hash SHA256 9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08
"@
$out = Get-RedactedText $raw $pairs @($token)
Assert ($out -notmatch 'fakeuser') 'user name removed'
Assert ($out -notmatch 'FAKE-LAPTOP' -and $out -match 'THIS-PC') 'PC name replaced'
Assert ($out -match '%USERPROFILE%\\AppData') 'profile path replaced, rest of path kept'
Assert ($out -notmatch [regex]::Escape($token)) 'session token removed'
Assert ($out -notmatch 'MyHomeWiFi') 'Wi-Fi name removed'
Assert ($out -notmatch 'abcdefghijklmnop0123456789' -and $out -notmatch 'ZZZZZZZZZZZZ') 'bearer token and API key removed'
Assert ($out -notmatch 'hunter2' -and $out -notmatch 'QWERTYUIOP') 'password and api_key values removed'
Assert ($out -notmatch 'someone@example\.com' -and $out -match 'techtipsalwaysoutside@protonmail\.com') 'other emails removed, support address kept'
Assert ($out -match '9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08') 'file hashes are kept (needed for diagnosis)'
Assert ($out -match '\[ERROR\] provider said') 'log levels and messages are kept'
Assert ((Get-RedactedText '' $pairs @($token)) -eq '') 'empty text stays empty'
Assert ((Get-RedactedText 'ab cd' @(,@('ab', 'X')) @()) -eq 'ab cd') 'very short names are not replaced (avoids wrecking text)'

Write-Host '== Tail ==' -ForegroundColor Cyan
$long = ('x' * 50) + 'END'
Assert ((Get-TailText $long 10).EndsWith('xxxxxxxEND') -and (Get-TailText $long 10) -match 'older lines cut') 'long text keeps the newest part'
Assert ((Get-TailText 'short' 10) -eq 'short') 'short text unchanged'

Write-Host '== Summary ==' -ForegroundColor Cyan
$s = Get-DiagnosticSummaryText 'Bug Report' 'Fix button crashes' 'Clicked Fix, nothing happened.' ([ordered]@{ Windows = 'Windows 11 Home'; PowerShell = '5.1' }) @('dashboard debug log.txt', 'server log - toolkit 2026-12-16.txt')
Assert ($s -match 'Summary: Fix button crashes' -and $s -match 'Clicked Fix') 'summary has the title and details'
Assert ($s -match 'Windows: Windows 11 Home' -and $s -match 'PowerShell: 5\.1') 'summary lists the environment'
Assert ($s -match '- dashboard debug log\.txt' -and $s -match 'Nothing was sent') 'summary lists files and the privacy note'
Assert ((Get-DiagnosticSummaryText 'Weird<script>' '' '' @{} @()) -match 'Type:    Bug Report') 'unknown type falls back to Bug Report'

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All Diagnostic Bundle tests passed.' -ForegroundColor Green
