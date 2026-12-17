# Control Details Tests.ps1 - pure tests for Engine\Control Details.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Control Details Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Control Details.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function A($desc, $nb, [string[]]$ips) { [pscustomobject]@{ Description = $desc; TcpipNetbiosOptions = $nb; IPAddress = $ips } }

Write-Host '== Adapter kinds ==' -ForegroundColor Cyan
Assert ((Get-AdapterKind 'Intel(R) Wi-Fi 6 AX201 160MHz') -eq 'Wi-Fi') 'Intel Wi-Fi card is Wi-Fi'
Assert ((Get-AdapterKind 'Qualcomm Atheros 802.11ac Wireless') -eq 'Wi-Fi') '802.11 card is Wi-Fi'
Assert ((Get-AdapterKind 'VirtualBox Host-Only Ethernet Adapter') -eq 'Virtual') 'VirtualBox host-only is virtual, not wired'
Assert ((Get-AdapterKind 'Hyper-V Virtual Ethernet Adapter') -eq 'Virtual') 'Hyper-V / WSL is virtual'
Assert ((Get-AdapterKind 'Microsoft Wi-Fi Direct Virtual Adapter') -eq 'Virtual') 'Wi-Fi Direct virtual adapter is not the Wi-Fi card'
Assert ((Get-AdapterKind 'TAP-Windows Adapter V9') -eq 'VPN') 'OpenVPN TAP is VPN'
Assert ((Get-AdapterKind 'Realtek PCIe GbE Family Controller') -eq 'Wired') 'Realtek is wired'

Write-Host '== NetBIOS report ==' -ForegroundColor Cyan
$wifiDefault = A 'Intel(R) Wi-Fi 6 AX201 160MHz' 0 @('192.168.1.24', 'fe80::1')
$vbox = A 'VirtualBox Host-Only Ethernet Adapter' 0 @('192.168.56.1')
$r = Get-NetbiosReport @($wifiDefault, $vbox) @('192.168.1.24', '192.168.56.1')
Assert ($r.status -eq 'exposed') 'Wi-Fi on default -> exposed'
Assert ($r.summary -match 'AX201') 'summary names the Wi-Fi card that is on'
Assert ($r.meaning -match 'Windows default') 'default setting is explained as the Windows default'
Assert (@($r.found | Where-Object { $_ -match 'VirtualBox' -and $_ -match 'only this PC' }).Count -eq 1) 'virtual adapter is listed as reachable only from this PC'
Assert (@($r.found | Where-Object { $_ -match 'AX201' -and $_ -match 'port 139 is open on 192\.168\.1\.24' }).Count -eq 1) 'open port 139 is shown with the Wi-Fi address'
$r = Get-NetbiosReport @((A 'Intel Wi-Fi' 2 @('10.0.0.5')), $vbox) @('192.168.56.1')
Assert ($r.status -eq 'protected') 'Wi-Fi off -> protected even when a virtual adapter still has it on'
$r = Get-NetbiosReport @((A 'Intel Wi-Fi' 1 @('10.0.0.5'))) @()
Assert ($r.status -eq 'exposed' -and $r.meaning -match 'by hand or by a program') 'Wi-Fi forced on is called out as changed'
$r = Get-NetbiosReport @($vbox, (A 'Realtek PCIe GbE' 0 @('192.168.1.9'))) @()
Assert ($r.status -eq 'na') 'no Wi-Fi adapter -> does not apply (not EXPOSED)'
$r = Get-NetbiosReport @((A 'Intel Wi-Fi' $null @('10.0.0.5'))) @()
Assert ($r.status -eq 'unknown') 'unreadable Wi-Fi setting -> unknown'
$r = Get-NetbiosReport @((A 'Intel Wi-Fi' 2 @('10.0.0.5')), (A 'Second USB Wireless' 0 @('10.0.0.6'))) @()
Assert ($r.status -eq 'exposed' -and $r.summary -match 'Second USB Wireless') 'every Wi-Fi adapter counts, not just the first'

Write-Host '== Disk encryption ==' -ForegroundColor Cyan
Assert ((Get-DiskEncryptionReport 1 'Microsoft Windows 11 Pro').status -eq 'protected') 'on -> protected'
Assert ((Get-DiskEncryptionReport 3 'Microsoft Windows 11 Pro').status -eq 'protected') 'encrypting -> protected'
$d = Get-DiskEncryptionReport 2 'Microsoft Windows 11 Home'
Assert ($d.status -eq 'exposed' -and $d.summary -match 'Device encryption' -and $d.meaning -match 'Device encryption') 'Home + off -> exposed, says Device encryption'
Assert ((Get-DiskEncryptionReport 5 'Microsoft Windows 11 Pro').status -eq 'exposed') 'paused -> exposed'
$d = Get-DiskEncryptionReport 0 'Microsoft Windows 11 Home'
Assert ($d.status -eq 'unknown') 'Home + not reported -> unknown, not EXPOSED'
Assert ($d.meaning -match 'VeraCrypt' -and $d.meaning -match 'Pro' -and $d.meaning -match 'not counted') 'Home + not reported explains the choices and the score'
Assert ((Get-DiskEncryptionReport $null 'Microsoft Windows 11 Pro').status -eq 'unknown') 'Pro + nothing -> unknown'

Write-Host '== Firewall ==' -ForegroundColor Cyan
function P($n, $e) { [pscustomobject]@{ Name = $n; Enabled = $e } }
Assert ((Get-FirewallReport @((P 'Domain' 'True'), (P 'Private' 'True'), (P 'Public' 'True'))).status -eq 'protected') 'all on -> protected'
$f = Get-FirewallReport @((P 'Domain' 'True'), (P 'Private' 'False'), (P 'Public' 'True'))
Assert ($f.status -eq 'exposed' -and $f.summary -match 'Private') 'one off -> exposed and named'
Assert ((Get-FirewallReport @((P 'Domain' 'True'))).status -eq 'unknown') 'missing profiles -> unknown'

Write-Host '== Value checks ==' -ForegroundColor Cyan
$v = Get-ValueControlReport 'llmnrOff' $null
Assert ($v.status -eq 'exposed' -and $v.summary -match 'on \(Windows default\)') 'LLMNR unset -> exposed, explains the default'
Assert ((Get-ValueControlReport 'llmnrOff' 0).status -eq 'protected') 'LLMNR 0 -> protected'
$v = Get-ValueControlReport 'ntlmv2Only' 3
Assert ($v.status -eq 'exposed' -and $v.found[0] -match 'level 3') 'NTLM level 3 -> exposed and shows the level'
Assert ((Get-ValueControlReport 'secureBootOn' $null).status -eq 'unknown') 'Secure Boot unreadable -> unknown, not exposed'
Assert ((Get-ValueControlReport 'defenderRealTime' $true).status -eq 'protected') 'Defender real-time true -> protected'
$v = Get-ValueControlReport 'defenderNetProt' 2
Assert ($v.status -eq 'exposed' -and $v.summary -match 'audit') 'network protection audit -> exposed, says audit'
$v = Get-ValueControlReport 'doSvcHttpOnly' $null
Assert ($v.status -eq 'exposed' -and $v.found[0] -match '7680') 'P2P unset explains local sharing and port 7680'
Assert ($null -eq (Get-ValueControlReport 'noSuchControl' 1)) 'unknown key -> nothing'
foreach ($k in $script:ValueControls.Keys) {
    $x = Get-ValueControlReport $k $null
    Assert ($x.status -in @('protected', 'exposed', 'unknown', 'na') -and $x.summary -and $x.meaning) "$k has a status, summary and meaning when unset"
}

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All Control Details tests passed.' -ForegroundColor Green
