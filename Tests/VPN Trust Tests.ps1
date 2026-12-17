# VPN Trust Tests.ps1 - pure tests for Engine\VPN Trust.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\VPN Trust Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\VPN Trust.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function App([string]$n) { @{ name = $n; publisher = '' } }
function Ad([string]$d, [string]$s = 'Up') { @{ description = $d; status = $s } }
function One($apps, $ads) { , @(Get-VpnTrustFindings $apps $ads) }

Write-Host '== Catalog ==' -ForegroundColor Cyan
$cat = @(Get-VpnTrustCatalog)
Assert (@($cat | Where-Object { $_.verdict -notin 'ours', 'ok', 'avoid' }).Count -eq 0) 'every entry has a known verdict'
Assert (@($cat | Where-Object { -not $_.reason -or $_.reason.Length -lt 30 }).Count -eq 0) 'every entry explains itself'
Assert (@($cat | Where-Object { $_.verdict -eq 'ours' } | ForEach-Object { $_.id }) -join ',' -eq 'proton,mullvad,ivpn') 'ours = the three the toolkit offers'
Assert (@($cat | Where-Object { $_.reason -match 'malware|virus|spyware' }).Count -eq 0) 'never calls a VPN malware'
Assert (@($cat | Where-Object { $_.verdict -eq 'avoid' -and $_.reason -notmatch '\d{4}|own terms' }).Count -eq 0) 'every warning says when or where it was reported'
$ids = @($cat | ForEach-Object { $_.id }); Assert ($ids.Count -eq @($ids | Select-Object -Unique).Count) 'ids are unique'

Write-Host '== Matching installed apps ==' -ForegroundColor Cyan
$r = One @((App 'Proton VPN'), (App 'Notepad++')) @()
Assert ($r.Count -eq 1 -and $r[0].id -eq 'proton' -and $r[0].verdict -eq 'ours' -and $r[0].installed -and -not $r[0].active) 'Proton VPN installed, not connected'
$r = One @((App 'NordVPN')) @((Ad 'NordLynx Tunnel'))
Assert ($r.Count -eq 1 -and $r[0].verdict -eq 'ok' -and $r[0].active) 'NordVPN connected is fine to keep'
$r = One @((App 'Hola VPN 1.2')) @()
Assert ($r.Count -eq 1 -and $r[0].verdict -eq 'avoid' -and $r[0].reason -match 'proxy') 'Hola is flagged, with the reason'
$r = One @((App 'Turbo VPN')) @()
Assert ($r.Count -eq 1 -and $r[0].id -eq 'innovative' -and $r[0].verdict -eq 'avoid') 'Turbo VPN is flagged'
$r = One @((App 'VPN Proxy Master'), (App 'Snap VPN')) @()
Assert ($r.Count -eq 1 -and $r[0].programs.Count -eq 2) 'related apps grouped under one finding'
$r = One @((App 'Urban VPN Desktop')) @()
Assert ($r.Count -eq 1 -and $r[0].verdict -eq 'avoid') 'Urban VPN is flagged'
$r = One @((App 'Holagraph Studio'), (App 'Expressive Notes'), (App 'Mullvad Browser Helper Tools')) @()
Assert (@($r | Where-Object { $_.id -in 'hola', 'expressvpn' }).Count -eq 0) 'names that only start alike are not matched (Hola\b, ExpressVPN)'
$r = One @((App 'Thunderbird'), (App 'Turbo Tax 2025'), (App 'Snapchat')) @()
Assert ($r.Count -eq 0) 'Thunderbird, TurboTax and Snapchat are not VPNs'

Write-Host '== Adapters ==' -ForegroundColor Cyan
$r = One @() @((Ad 'WAN Miniport (IKEv2)'), (Ad 'WAN Miniport (IP)'), (Ad 'Microsoft Teredo Tunneling Adapter'), (Ad 'Hyper-V Virtual Ethernet Adapter'))
Assert ($r.Count -eq 0) "Windows' own adapters are never reported"
$r = One @() @((Ad 'Wintun Userspace Tunnel'))
Assert ($r.Count -eq 1 -and $r[0].verdict -eq 'unknown' -and $r[0].active) 'unexplained tunnel that is up = unknown'
$r = One @() @((Ad 'TAP-Windows Adapter V9' 'Disconnected'))
Assert ($r.Count -eq 0) 'unexplained tunnel that is down is not reported'
$r = One @((App 'Mullvad VPN')) @((Ad 'Mullvad Wireguard'), (Ad 'Wintun Userspace Tunnel'))
Assert ($r.Count -eq 2 -and $r[0].id -eq 'mullvad' -and $r[0].active -and $r[1].verdict -eq 'unknown') 'known adapter claimed; a second tunnel still shows'
$r = One @() @((Ad 'Intel(R) Wi-Fi 6 AX201 160MHz'), (Ad 'Realtek PCIe GbE Family Controller'))
Assert ($r.Count -eq 0) 'ordinary network cards are not VPNs'
$r = One $null $null
Assert ($r.Count -eq 0) 'no input, no findings'

Write-Host '== Summary ==' -ForegroundColor Cyan
Assert ((Get-VpnTrustSummary @()).level -eq 'none') 'nothing found'
Assert ((Get-VpnTrustSummary (One @((App 'Proton VPN'), (App 'NordVPN')) @())).level -eq 'good') 'trustworthy only = good'
Assert ((Get-VpnTrustSummary (One @() @((Ad 'Wintun Userspace Tunnel')))).level -eq 'info') 'unknown = info'
$s = Get-VpnTrustSummary (One @((App 'Proton VPN'), (App 'Hola VPN')) @())
Assert ($s.level -eq 'warn' -and $s.text -match 'Hola') 'any avoid = warn, and names it'

if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All VPN trust tests passed.' -ForegroundColor Green
