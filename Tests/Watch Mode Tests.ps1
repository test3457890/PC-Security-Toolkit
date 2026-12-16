# Watch Mode Tests.ps1 - pure tests for Engine\Watch Library.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Watch Mode Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Watch Library.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== Camera / microphone consent store ==' -ForegroundColor Cyan
$np = ConvertFrom-ConsentKeyName 'C:#Program Files#Zoom#bin#Zoom.exe' $true
Assert ($np.Path -eq 'C:\Program Files\Zoom\bin\Zoom.exe' -and $np.App -eq 'Zoom.exe' -and -not $np.Packaged) 'desktop app path decoded'
$pk = ConvertFrom-ConsentKeyName 'Microsoft.WindowsCamera_8wekyb3d8bbwe' $false
Assert ($pk.App -eq 'Microsoft.WindowsCamera' -and $pk.Packaged) 'Store app name decoded'
$off  = ConvertTo-ConsentEntry 'webcam' 'C:#Tools#spy.exe' $true 1000 2000
$on   = ConvertTo-ConsentEntry 'webcam' 'C:#Tools#spy.exe' $true 3000 0
$on2  = ConvertTo-ConsentEntry 'webcam' 'C:#Tools#spy.exe' $true 3000 0
$done = ConvertTo-ConsentEntry 'webcam' 'C:#Tools#spy.exe' $true 3000 3500
$brief = ConvertTo-ConsentEntry 'webcam' 'C:#Tools#spy.exe' $true 4000 4100
$never = ConvertTo-ConsentEntry 'microphone' 'Microsoft.WindowsCamera_x' $false $null $null
Assert ($on.InUse -and -not $off.InUse -and -not $never.InUse) 'in use = start set and stop is 0'
$e = @(Compare-ConsentState @($off) @($on)); Assert ($e.Count -eq 1 -and $e[0].Kind -eq 'Started') 'camera turning on is reported'
$e = @(Compare-ConsentState @($on) @($on2)); Assert ($e.Count -eq 0) 'still on: no repeat event'
$e = @(Compare-ConsentState @($on) @($done)); Assert ($e.Count -eq 1 -and $e[0].Kind -eq 'Stopped') 'camera turning off is reported'
$e = @(Compare-ConsentState @($done) @($brief)); Assert ($e.Count -eq 1 -and $e[0].Kind -eq 'Brief') 'short use between two looks is caught'
$e = @(Compare-ConsentState @($never) @($never)); Assert ($e.Count -eq 0) 'never used: nothing'

Write-Host '== Camera verdicts ==' -ForegroundColor Cyan
$zoom = ConvertTo-ConsentEntry 'webcam' 'C:#Program Files#Zoom#bin#Zoom.exe' $true 1 0
Assert ((Get-ConsentVerdict $zoom 'signed:Zoom Video Communications, Inc.' $DefaultApprovedApps).Severity -eq 'Info') 'approved signed app: log only'
$tool = ConvertTo-ConsentEntry 'webcam' 'C:#Program Files#Tool#cam.exe' $true 1 0
Assert ((Get-ConsentVerdict $tool 'signed:Some Vendor' $DefaultApprovedApps).Severity -eq 'Medium') 'signed but not approved: notify'
Assert ((Get-ConsentVerdict $tool 'unsigned' $DefaultApprovedApps).Severity -eq 'High') 'unsigned program: high'
Assert ((Get-ConsentVerdict $tool 'gone' $DefaultApprovedApps).Severity -eq 'Medium') 'file gone (app updated): medium, not high'
Assert ((Get-ConsentVerdict $tool 'signed:X' @('cam.exe')).Severity -eq 'Info') 'user-approved by file name'

Write-Host '== Connection verdicts ==' -ForegroundColor Cyan
function C($p, $path, $state, $in, $remote, $local = '0.0.0.0', $port = 443) { [pscustomobject]@{ Process = $p; Path = $path; State = $state; Incoming = $in; RemoteAddress = $remote; LocalAddress = $local; LocalPort = $port } }
Assert ((Get-ConnectionVerdict (C 'chrome' 'C:\Program Files\Google\Chrome\Application\chrome.exe' 'Established' $false '142.250.1.1') 'signed:Google LLC').Severity -eq 'Info') 'signed browser to the internet: info'
Assert ((Get-ConnectionVerdict (C 'svc' 'C:\x\svc.exe' 'Established' $true '203.0.113.9') 'signed:X').Severity -eq 'High') 'incoming connection from the internet: high'
Assert ((Get-ConnectionVerdict (C 'svc' 'C:\x\svc.exe' 'Established' $true '192.168.1.20') 'signed:X').Severity -eq 'Info') 'incoming from the home network: info'
Assert ((Get-ConnectionVerdict (C 'AnyDesk' 'C:\Program Files\AnyDesk\AnyDesk.exe' 'Established' $false '203.0.113.9') 'signed:AnyDesk').Severity -eq 'High') 'remote-control tool connected: high'
Assert ((Get-ConnectionVerdict (C 'x' 'C:\Users\a\AppData\Local\Temp\x.exe' 'Established' $false '203.0.113.9') 'signed:X').Severity -eq 'High') 'program in Temp talking out: high'
Assert ((Get-ConnectionVerdict (C 'x' 'C:\x\x.exe' 'Established' $false '203.0.113.9') 'unsigned').Severity -eq 'High') 'unsigned program talking out: high'
Assert ((Get-ConnectionVerdict (C 'claude' 'C:\old\claude.exe' 'Established' $false '160.79.104.10') 'gone').Severity -eq 'Medium') 'program updated while running: medium'
Assert ((Get-ConnectionVerdict (C 'x' 'C:\x\x.exe' 'Listen' $false '0.0.0.0' '127.0.0.1' 9000) 'unsigned').Reasons.Count -eq 0) 'listening only on this PC: not flagged'
Assert ((Get-ConnectionVerdict (C 'x' 'C:\x\x.exe' 'Listen' $false '0.0.0.0' '0.0.0.0' 9000) 'unsigned').Severity -eq 'High') 'unsigned program opens a port to the network: high'
Assert ((Get-ConnectionVerdict (C 'tvnserver' 'C:\x\tvnserver.exe' 'Listen' $false '0.0.0.0' '0.0.0.0' 5900) 'signed:GlavSoft').Severity -eq 'Low') 'signed program opening a port: low'
Assert (Test-LocalIp '100.101.1.1') 'carrier-grade NAT counts as local'
Assert (-not (Test-LocalIp '8.8.8.8')) 'public address is not local'
Assert (Test-LocalIp '::ffff:192.168.0.5') 'mapped IPv4 local address'

Write-Host '== Offline GeoIP lookup ==' -ForegroundColor Cyan
$t = New-RangeTable @(@('1.0.0.0', '1.0.0.255', 'AU'), @('8.8.8.0', '8.8.8.255', 'US'), @('203.0.113.0', '203.0.113.255', 'ZZ'))
Assert ((Find-RangeValue $t '8.8.8.8') -eq 'US') 'address inside a range'
Assert ((Find-RangeValue $t '1.0.0.0') -eq 'AU') 'first address of a range'
Assert ((Find-RangeValue $t '203.0.113.255') -eq 'ZZ') 'last address of a range'
Assert ($null -eq (Find-RangeValue $t '9.9.9.9')) 'gap between ranges: unknown'
Assert ((Find-RangeValue $t '::ffff:8.8.8.8') -eq 'US') 'IPv4-mapped IPv6'
Assert ($null -eq (Find-RangeValue $t '2001:db8::1')) 'IPv6: unknown, no error'
Assert ($null -eq (Find-RangeValue $null '8.8.8.8')) 'no data: unknown, no error'

Write-Host '== Change watcher ==' -ForegroundColor Cyan
$before = @{ 'Startup:HKCU Run\OneDrive' = 'onedrive.exe'; 'Defender:RealTimeProtection' = 'True'; 'NetSvc:WinHttpAutoProxySvc' = '3'; 'User:me' = 'enabled|admin'; 'Task:\Microsoft\x' = 'True|a' }
$after  = @{ 'Startup:HKCU Run\Updater' = 'C:\Temp\u.exe'; 'Defender:RealTimeProtection' = 'False'; 'NetSvc:WinHttpAutoProxySvc' = '4'; 'User:me' = 'enabled|admin'; 'User:helpdesk' = 'enabled|admin'; 'Task:\Microsoft\x' = 'True|b' }
$ch = @(Compare-Snapshot $before $after)
function V($key) { Get-ChangeVerdict ($ch | Where-Object Key -eq $key | Select-Object -First 1) }
Assert (@($ch | Where-Object { $_.Key -eq 'Startup:HKCU Run\OneDrive' -and $_.Change -eq 'Removed' }).Count -eq 1) 'removed item detected'
Assert ((V 'Startup:HKCU Run\Updater').Severity -eq 'Medium') 'new startup program: medium'
Assert ((V 'Defender:RealTimeProtection').Severity -eq 'High') 'Defender turned off: high'
Assert ((V 'NetSvc:WinHttpAutoProxySvc').Severity -eq 'High') 'network service disabled (the Wi-Fi incident): high'
Assert ((V 'User:helpdesk').Severity -eq 'High') 'new admin account: high'
Assert ((V 'Task:\Microsoft\x').Severity -eq 'Info') 'Microsoft task changed: info'
Assert (@(Compare-Snapshot $before $after @('Task') | Where-Object Category -eq 'Task').Count -eq 0) 'categories can be skipped'
Assert (@(Compare-Snapshot $before $before).Count -eq 0) 'no change: nothing reported'

Write-Host '== Alert rate limit ==' -ForegroundColor Cyan
$st = @{}; $t0 = Get-Date '2026-12-11 10:00'
Assert (Test-AlertAllowed $st 'a' $t0) 'first alert shows'
Assert (-not (Test-AlertAllowed $st 'a' $t0.AddMinutes(10))) 'same alert within an hour is quiet'
Assert (Test-AlertAllowed $st 'b' $t0.AddMinutes(10)) 'a different alert still shows'
Assert (Test-AlertAllowed $st 'a' $t0.AddMinutes(61)) 'same alert again after an hour'

Write-Host ''
if ($script:Failures) { Write-Host "$($script:Failures) test(s) FAILED" -ForegroundColor Red; exit 1 }
# --- camera log debounce
$t0 = Get-Date '2026-01-01 10:00:00'
$camEv = @(
    [pscustomobject]@{ Time = $t0; Device = 'camera' },
    [pscustomobject]@{ Time = $t0.AddSeconds(1); Device = 'camera' },
    [pscustomobject]@{ Time = $t0.AddSeconds(30); Device = 'camera' },
    [pscustomobject]@{ Time = $t0.AddMinutes(5); Device = 'camera' })
Assert (@(Select-NewCameraOpens $camEv $null 60).Count -eq 2) 'camera starts within 60 s are grouped'
Assert (@(Select-NewCameraOpens $camEv $t0.AddSeconds(-10) 60).Count -eq 1) 'camera debounce continues from the last reported start'
Assert (@(Select-NewCameraOpens @() $null 60).Count -eq 0) 'no camera events gives nothing'

# --- microphone session diff
$m1 = @{ 'C:\a\Zoom.exe' = @{ Pid = 1; Process = 'Zoom'; Path = 'C:\a\Zoom.exe' } }
$m2 = @{ 'C:\a\Zoom.exe' = @{ Pid = 1; Process = 'Zoom'; Path = 'C:\a\Zoom.exe' }; 'C:\t\x.exe' = @{ Pid = 2; Process = 'x'; Path = 'C:\t\x.exe' } }
$md = @(Compare-MicUsers $m1 $m2)
Assert ($md.Count -eq 1 -and $md[0].Kind -eq 'Started' -and $md[0].User.Process -eq 'x') 'new microphone user detected'
$md = @(Compare-MicUsers $m2 @{})
Assert ($md.Count -eq 2 -and @($md | Where-Object Kind -eq 'Stopped').Count -eq 2) 'microphone release detected'

# --- Windows' own signed programs are log-only
$sysEntry = [pscustomobject]@{ App = 'svchost.exe'; Path = "$env:SystemRoot\System32\svchost.exe"; Packaged = $false; Device = 'microphone' }
Assert ((Get-ConsentVerdict $sysEntry 'signed:Microsoft Windows Publisher' @()).Severity -eq 'Info') 'signed Windows program is log-only'
Assert ((Get-ConsentVerdict $sysEntry 'unsigned' @()).Severity -eq 'High') 'unsigned file in Windows folder is still High'

# --- an updated Store app is not a Medium alarm; a vanished file elsewhere still is
$storeConn = [pscustomobject]@{ Process = 'claude'; Path = 'C:\Program Files\WindowsApps\Claude_1.0_x64__abc\app\claude.exe'; State = 'Established'; RemoteAddress = '20.1.2.3'; LocalPort = 50000; Incoming = $false }
Assert ((Get-ConnectionVerdict $storeConn 'gone').Severity -eq 'Low') 'updated Store app is Low'
$otherConn = [pscustomobject]@{ Process = 'thing'; Path = 'C:\Users\x\AppData\Local\thing\thing.exe'; State = 'Established'; RemoteAddress = '20.1.2.3'; LocalPort = 50000; Incoming = $false }
Assert ((Get-ConnectionVerdict $otherConn 'gone').Severity -eq 'Medium') 'vanished program outside WindowsApps is Medium'

Write-Host 'All Watch Mode tests passed.' -ForegroundColor Green
