# Launch Policy Tests.ps1 - pure tests for Engine\Launch Policy.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Launch Policy Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Launch Policy.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== Port range ==' -ForegroundColor Cyan
Assert ((Get-PortFromRandom 0) -eq 49152) 'lowest random gives 49152'
Assert ((Get-PortFromRandom 16383) -eq 65535) '16383 gives 65535'
Assert ((Get-PortFromRandom 16384) -eq 49152) 'wraps around'
Assert ((Get-PortFromRandom ([uint32]::MaxValue)) -eq 65535) 'max uint32 stays in range'
$rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] 4
$ports = 1..500 | ForEach-Object { $rng.GetBytes($b); Get-PortFromRandom ([BitConverter]::ToUInt32($b, 0)) }
Assert (@($ports | Where-Object { $_ -lt 49152 -or $_ -gt 65535 }).Count -eq 0) '500 crypto picks all in 49152-65535'
Assert (@($ports | Sort-Object -Unique).Count -gt 400) 'crypto picks are spread out (not a fixed number)'
Assert (-not ((Get-Content (Join-Path $root 'Engine\Launch Policy.ps1') -Raw) -match 'Get-Random')) 'does not use the predictable Get-Random'

Write-Host '== Select port ==' -ForegroundColor Cyan
$seq = { param($list) $q = [Collections.Queue]::new([object[]]$list); { [uint32]$q.Dequeue() }.GetNewClosure() }
$next = & $seq @(100, 200, 300)
Assert ((Select-ToolkitPort -Recent @() -NextRandom $next -CanBind { $true }) -eq 49252) 'first free pick used'
$next = & $seq @(100, 200, 300)
Assert ((Select-ToolkitPort -Recent @(49252) -NextRandom $next -CanBind { $true }) -eq 49352) 'skips a recently used port'
$next = & $seq @(100, 200, 300)
Assert ((Select-ToolkitPort -Recent @() -NextRandom $next -CanBind { param($p) $p -ne 49252 }) -eq 49352) 'skips a busy port'
$next = & $seq (@(5) * 30)
Assert ((Select-ToolkitPort -Recent @() -NextRandom $next -CanBind { $false } -MaxTries 30) -eq 0) 'gives 0 when nothing binds'
$count = 0; $counter = { $script:count++; [uint32]7 }
[void](Select-ToolkitPort -Recent @() -NextRandom $counter -CanBind { $false } -MaxTries 10)
Assert ($script:count -eq 10) 'stops after MaxTries'

Write-Host '== Recent ports ==' -ForegroundColor Cyan
$r = Update-RecentPorts -Recent @(50000, 50001) -Port 50002
Assert (($r -join ',') -eq '50002,50000,50001') 'newest first'
$r = Update-RecentPorts -Recent @(50000, 50001) -Port 50001
Assert (($r -join ',') -eq '50001,50000') 'no duplicates'
$r = Update-RecentPorts -Recent (50000..50020) -Port 1 -Keep 8
Assert ($r.Count -eq 8) 'keeps at most 8'
$r = Update-RecentPorts -Recent @(0, 70000, 50000) -Port 50001
Assert (($r -join ',') -eq '50001,50000') 'drops invalid ports'

Write-Host '== Loopback only ==' -ForegroundColor Cyan
Assert (Test-LoopbackOnlyPrefix 'http://127.0.0.1:51234/') 'loopback accepted'
foreach ($bad in 'http://+:51234/', 'http://*:51234/', 'http://0.0.0.0:51234/', 'http://192.168.1.24:51234/', 'http://localhost:51234/', 'https://127.0.0.1:51234/', 'http://127.0.0.1:0/', 'http://127.0.0.1:70000/', 'http://127.0.0.1:51234/x/', 'http://127.0.0.1.evil:51234/') {
    Assert (-not (Test-LoopbackOnlyPrefix $bad)) "refuses $bad"
}

Write-Host '== Session reuse ==' -ForegroundColor Cyan
$alive = { param($procId) $procId -eq 4242 }
Assert (Test-SessionReusable @{ mode = 'owner'; port = 51000; pid = 4242 } 'owner' $alive) 'same mode, running process'
Assert (-not (Test-SessionReusable $null 'owner' $alive)) 'no session'
Assert (-not (Test-SessionReusable @{ mode = 'guest'; port = 51000; pid = 4242 } 'owner' $alive)) 'other mode'
Assert (-not (Test-SessionReusable @{ mode = 'Owner'; port = 51000; pid = 4242 } 'owner' $alive)) 'mode is case-sensitive'
Assert (-not (Test-SessionReusable @{ mode = 'owner'; port = 51000; pid = 99 } 'owner' $alive)) 'process gone'
Assert (-not (Test-SessionReusable @{ mode = 'owner'; port = 'abc'; pid = 4242 } 'owner' $alive)) 'bad port'
Assert (-not (Test-SessionReusable @{ mode = 'owner'; port = 99999; pid = 4242 } 'owner' $alive)) 'port out of range'

Write-Host '== Owner confirmation ==' -ForegroundColor Cyan
$rec = @{ key = (Get-OwnerConfirmKey 'FAKE-PC' 'fakeuser') }
Assert (Test-OwnerConfirmed $rec 'FAKE-PC' 'fakeuser') 'same PC and user'
Assert (Test-OwnerConfirmed $rec 'fake-pc' 'FAKEUSER') 'case-insensitive names'
Assert (-not (Test-OwnerConfirmed $rec 'FRIEND-PC' 'fakeuser')) 'another PC asks again'
Assert (-not (Test-OwnerConfirmed $rec 'FAKE-PC' 'otheruser')) 'another user asks again'
Assert (-not (Test-OwnerConfirmed $null 'FAKE-PC' 'fakeuser')) 'no record asks'
Assert ($rec.key -notmatch 'fake') 'record does not store the names'

Write-Host '== Idle stop (hidden mode) ==' -ForegroundColor Cyan
Assert ((Get-IdleDecision -Now 100 -LastRequest 90) -eq 'run') 'recent request keeps running'
Assert ((Get-IdleDecision -Now 1000 -LastRequest 90) -eq 'idle') '15 min without requests stops'
Assert ((Get-IdleDecision -Now 125 -LastRequest 100 -CloseRequestedAt 100) -eq 'closed') 'page closed 25s ago stops'
Assert ((Get-IdleDecision -Now 110 -LastRequest 100 -CloseRequestedAt 100) -eq 'run') 'waits 20s after close (reload)'
Assert ((Get-IdleDecision -Now 125 -LastRequest 105 -CloseRequestedAt 100) -eq 'run') 'request after close (reload or other tab) keeps running'

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All launch policy tests passed.' -ForegroundColor Green
