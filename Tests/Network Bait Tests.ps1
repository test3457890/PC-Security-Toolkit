# Network Bait Tests.ps1 - pure tests for Engine\Network Bait Library.ps1. Fake data only; opens no port, changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Network Bait Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Network Bait Library.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function Test-ParsesClean([string]$Code) { $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($Code, [ref]$null, [ref]$e); return (@($e).Count -eq 0) }

Write-Host '== Home only ==' -ForegroundColor Cyan
Assert ((Test-NetworkBaitAllowed 'Home').Ok) 'Home allowed'
foreach ($l in 'School', 'Work', 'Public', '') { Assert (-not (Test-NetworkBaitAllowed $l).Ok) "refused on '$l'" }

Write-Host '== catalog ==' -ForegroundColor Cyan
$ids = @($script:NetworkBaitCatalog | ForEach-Object { $_.id })
foreach ($w in 'printer', 'camera', 'router', 'remote', 'files') { Assert ($ids -contains $w) "bait: $w" }
$ports = @($script:NetworkBaitCatalog | ForEach-Object { $_.port })
Assert (($ports | Sort-Object -Unique).Count -eq $ports.Count) 'every bait has its own port'
Assert (-not ($ports | Where-Object { $_ -in 135, 137, 138, 139, 445, 53, 67, 68, 5353, 1900 })) 'never takes a port Windows networking uses'
$sel = Select-NetworkBait @(3389, 21) @('telnet')
Assert ((@($sel | ForEach-Object id) -join ',') -eq 'printer,camera,router') 'busy ports and turned-off bait are skipped'

Write-Host '== who touched it ==' -ForegroundColor Cyan
$own = @('192.168.1.24', 'fe80::1')
Assert (-not (Get-NetworkBaitVerdict '192.168.1.24' $own '' @()).Alert) 'this PC never alerts'
Assert (-not (Get-NetworkBaitVerdict '::ffff:127.0.0.1' $own '' @()).Alert) 'loopback (IPv4-mapped) never alerts'
$v = Get-NetworkBaitVerdict '::ffff:192.168.1.66' $own 'AA-BB-CC-00-00-66' @()
Assert ($v.Alert -and $v.Ip -eq '192.168.1.66') 'another device alerts (address cleaned)'
Assert (-not (Get-NetworkBaitVerdict '192.168.1.66' $own 'aa:bb:cc:00:00:66' @('AA-BB-CC-00-00-66')).Alert) 'trusted device ("This was me") is quiet'
Assert ((Get-NetworkBaitVerdict '192.168.1.67' $own '' @('AA-BB-CC-00-00-66')).Alert) 'unknown MAC still alerts'

Write-Host '== alert text ==' -ForegroundColor Cyan
$bait = $script:NetworkBaitCatalog[0]
$t1 = Get-NetworkBaitAlertText $bait '192.168.1.66' 'AA:BB:CC:00:00:66' ([pscustomobject]@{ Name = "Kid's laptop"; Maker = 'Dell Inc.' })
Assert ($t1.Title -match "Kid's laptop" -and $t1.Title -match 'printer') 'names the device from Home Network'
$t2 = Get-NetworkBaitAlertText $bait '192.168.1.66' '' ([pscustomobject]@{ Name = ''; Maker = 'Espressif Inc.' })
Assert ($t2.Title -match 'Espressif') 'falls back to the maker'
$t3 = Get-NetworkBaitAlertText $bait '192.168.1.66' '' $null
Assert ($t3.Title -match '^a device at 192\.168\.1\.66' -and $t3.Fix -match 'This was me' -and $t3.Fix -match 'evidence') 'unknown device: plain words and what to do'
Assert ($t3.Fix -notmatch '(?i)hack|attack back|block them') 'never suggests attacking back'

$vm = Get-NetworkBaitAlertText $bait '172.20.223.98' '00-15-5D-A6-1F-E0' $null
Assert ($vm.Severity -eq 'Medium' -and $vm.Title -match 'virtual machine on this PC' -and $vm.Fix -match 'This was me') 'WSL/Docker/Hyper-V virtual machine: named as such, Medium (no go-offline countdown)'
Assert ((Get-NetworkBaitAlertText $bait '192.168.1.66' 'AA-BB-CC-00-00-66' $null).Severity -eq 'High') 'a real device on the network stays High'
Assert ((Test-LocalVirtualMac '00:15:5d:01:02:03') -and -not (Test-LocalVirtualMac '00-15-5E-01-02-03') -and -not (Test-LocalVirtualMac '')) 'virtual-card check matches only 00-15-5D'

Write-Host '== firewall rule ==' -ForegroundColor Cyan
$s = Get-NetworkBaitSetupScript @(9100, 554, 9100, 0, 70000)
Assert ($s -match 'LocalPort 554,9100 ' -and $s -match '-RemoteAddress LocalSubnet' -and $s -match '-Direction Inbound -Action Allow') 'local subnet only, valid ports, no duplicates'
Assert (@($s -split "?
" | Where-Object { $_ -match 'New-NetFirewallRule' -and $_ -notmatch '-RemoteAddress LocalSubnet' }).Count -eq 0) 'never opened to the internet'
Assert (Test-ParsesClean $s) 'setup script parses'
Assert ((Get-NetworkBaitSetupScript @()) -eq '') 'no ports -> no script'
$r = Get-NetworkBaitRemoveScript
Assert ($r -match 'Remove-NetFirewallRule' -and (Test-ParsesClean $r)) 'remove script parses'

Write-Host '== library has no side effects ==' -ForegroundColor Cyan
$src = Get-Content -LiteralPath (Join-Path $root 'Engine\Network Bait Library.ps1') -Raw
$code = (($src -replace '(?s)<#.*?#>', '') -split "`n" | Where-Object { $_ -notmatch '^\s*#|^\s*"' }) -join "`n"
Assert ($code -notmatch '(?i)TcpListener|Socket|New-NetFirewallRule -Display[^"]*\|') 'library opens no port itself'
Assert ($src -notmatch '[^\x00-\x7F]') 'library is ASCII only'

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures Network Bait test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll Network Bait tests passed." -ForegroundColor Green
