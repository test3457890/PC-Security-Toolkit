# Home Network Tests.ps1 - pure tests for Engine\Home Network Library.ps1. Fake data only; no network, changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Home Network Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Home Network Library.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== only on Home ==' -ForegroundColor Cyan
Assert ((Test-HomeScanAllowed 'Home').Ok) 'Home allowed'
foreach ($l in 'School', 'Work', 'Public', '', 'home ') { Assert (-not (Test-HomeScanAllowed $l).Ok) "refused on '$l'" }
Assert ((Test-HomeScanAllowed 'Public').Why -match 'label it Home first') 'refusal says how to fix it'

Write-Host '== MAC addresses ==' -ForegroundColor Cyan
Assert ((ConvertTo-HomeMacKey 'aa-bb-cc-00-11-22') -eq 'AABBCC001122') 'mac key'
Assert ((Format-HomeMac 'aabbcc001122') -eq 'AA:BB:CC:00:11:22') 'mac format'
Assert (Test-RandomMac 'DA:A1:19:00:00:01') 'random MAC (x2/x6/xA/xE) recognised'
Assert (Test-RandomMac '6e-00-00-00-00-01') 'random MAC lower case'
Assert (-not (Test-RandomMac '00:1A:2B:3C:4D:5E')) 'normal MAC not random'
Assert (-not (Test-UnicastMac 'FF-FF-FF-FF-FF-FF')) 'broadcast skipped'
Assert (-not (Test-UnicastMac '01-00-5E-00-00-FB')) 'IPv4 multicast skipped'
Assert (-not (Test-UnicastMac '33-33-00-00-00-01')) 'IPv6 multicast skipped'
Assert (-not (Test-UnicastMac '00-00-00-00-00-00')) 'empty MAC skipped'
Assert (Test-UnicastMac '3C-22-FB-12-34-56') 'device MAC kept'

Write-Host '== makers (offline) ==' -ForegroundColor Cyan
$oui = ConvertFrom-OuiCsv @('Registry,Assignment,Organization Name,Organization Address',
    'MA-L,3C22FB,Apple Inc.,1 Infinite Loop Cupertino CA US 95014',
    'MA-L,A0636D,"NETGEAR, Inc.",350 East Plumeria Drive San Jose CA US 95134',
    'MA-M,70B3D51,Tiny Maker Ltd,Somewhere',
    'MA-S,70B3D5123,Smaller Maker,Elsewhere')
Assert ($oui.Count -eq 4 -and $oui['A0636D'] -eq 'NETGEAR, Inc.') 'quoted names with commas parsed'
Assert ((Find-MacVendor '3C:22:FB:12:34:56' $oui) -eq 'Apple Inc.') 'hit'
Assert ((Find-MacVendor '00:11:22:33:44:55' $oui) -eq 'Unknown maker') 'miss'
Assert ((Find-MacVendor 'DA:A1:19:00:00:01' $oui) -match 'Private address') 'random MAC is a private address, not an unknown maker'
Assert ((Find-MacVendor '70:B3:D5:12:39:99' $oui) -eq 'Smaller Maker') 'longest match wins (MA-S)'
Assert ((Find-MacVendor '70:B3:D5:1F:00:00' $oui) -eq 'Tiny Maker Ltd') 'MA-M match'
Assert ((Find-MacVendor '3C:22:FB:12:34:56' $null) -eq 'Unknown maker') 'no list downloaded yet'

Write-Host '== device types (a guess, never a decision) ==' -ForegroundColor Cyan
Assert ((Get-DeviceKind '' 'NETGEAR, Inc.' '' $true) -eq 'Router') 'gateway is the router'
Assert ((Get-DeviceKind 'HP-LaserJet-Pro' 'HP Inc.' '' $false) -eq 'Printer') 'printer'
Assert ((Get-DeviceKind 'Moms-iPhone' 'Apple Inc.' '' $false) -eq 'Phone or tablet') 'phone'
Assert ((Get-DeviceKind '' 'Roku, Inc.' '' $false) -eq 'TV or streamer') 'streamer'
Assert ((Get-DeviceKind '' $script:RandomMacText '' $false) -eq 'Phone, tablet or laptop') 'private address'
Assert ((Get-DeviceKind '' 'Unknown maker' '' $false) -eq 'Unknown') 'unknown stays unknown'

Write-Host '== neighbour table ==' -ForegroundColor Cyan
$nb = @(
    [pscustomobject]@{ IPAddress = '192.168.1.1';   LinkLayerAddress = 'A0-63-6D-00-00-01'; State = 'Reachable' },
    [pscustomobject]@{ IPAddress = '192.168.1.20';  LinkLayerAddress = '3C-22-FB-12-34-56'; State = 'Stale' },
    [pscustomobject]@{ IPAddress = '192.168.1.21';  LinkLayerAddress = 'DA-A1-19-00-00-01'; State = 'Reachable' },
    [pscustomobject]@{ IPAddress = '192.168.1.22';  LinkLayerAddress = '00-00-00-00-00-00'; State = 'Unreachable' },
    [pscustomobject]@{ IPAddress = '192.168.1.23';  LinkLayerAddress = 'AA-BB-CC-00-00-23'; State = 'Incomplete' },
    [pscustomobject]@{ IPAddress = '192.168.1.255'; LinkLayerAddress = 'FF-FF-FF-FF-FF-FF'; State = 'Permanent' },
    [pscustomobject]@{ IPAddress = '224.0.0.251';   LinkLayerAddress = '01-00-5E-00-00-FB'; State = 'Permanent' },
    [pscustomobject]@{ IPAddress = '192.168.1.50';  LinkLayerAddress = '10-20-30-40-50-60'; State = 'Reachable' },
    [pscustomobject]@{ IPAddress = '10.0.0.5';      LinkLayerAddress = '10-20-30-40-50-61'; State = 'Reachable' },
    [pscustomobject]@{ IPAddress = 'fe80::1';       LinkLayerAddress = 'A0-63-6D-00-00-01'; State = 'Reachable' },
    [pscustomobject]@{ IPAddress = '192.168.1.60';  LinkLayerAddress = '3C-22-FB-12-34-56'; State = 'Stale' })
$sel = Select-HomeNeighbors $nb '192.168.1.50' 24
$ips = @($sel | ForEach-Object Ip)
Assert ($ips.Count -eq 3 -and $ips -contains '192.168.1.1' -and $ips -contains '192.168.1.20' -and $ips -contains '192.168.1.21') 'keeps real devices only'
Assert (-not ($ips -contains '192.168.1.50')) 'skips this PC'
Assert (-not ($ips -contains '10.0.0.5')) 'skips other subnets'
Assert (-not ($ips -contains '192.168.1.255' -or $ips -contains '224.0.0.251')) 'skips broadcast and multicast'
Assert (-not ($ips -contains '192.168.1.22' -or $ips -contains '192.168.1.23')) 'skips unreachable and incomplete'
Assert (-not ($ips -contains '192.168.1.60')) 'one entry per MAC'
Assert ((Select-HomeNeighbors $nb 'nonsense' 24).Count -eq 0) 'bad own address -> nothing'

Write-Host '== scan size ==' -ForegroundColor Cyan
$s = Get-ScanTargets '192.168.1.50' 24
Assert ($s.Ok -and $s.Targets.Count -eq 253 -and $s.Targets[0] -eq '192.168.1.1' -and $s.Targets[-1] -eq '192.168.1.254' -and -not ($s.Targets -contains '192.168.1.50')) '/24: 253 others, no network/broadcast/self'
Assert (-not (Get-ScanTargets '10.0.5.9' 16).Ok) '/16 refused'
Assert ((Get-ScanTargets '10.0.5.9' 16).Why -match 'too big') 'refusal explains'
Assert (-not (Get-ScanTargets '10.0.0.9' 8).Ok) '/8 refused'
$s28 = Get-ScanTargets '192.168.1.130' 28
Assert ($s28.Ok -and $s28.Targets.Count -eq 13 -and $s28.Targets[0] -eq '192.168.1.129' -and $s28.Targets[-1] -eq '192.168.1.142') '/28 subnet computed right'
Assert (-not (Get-ScanTargets '192.168.1.1' 32).Ok) '/32 nothing to scan'
$s23 = @(Select-HomeNeighbors @([pscustomobject]@{ IPAddress = '172.16.1.200'; LinkLayerAddress = '10-20-30-40-50-62'; State = 'Reachable' }) '172.16.0.10' 23)
Assert ($s23.Count -eq 1) 'passive list still works on bigger home subnets (/23)'

Write-Host '== SSDP replies ==' -ForegroundColor Cyan
$r = ConvertFrom-SsdpReply "HTTP/1.1 200 OK`r`nSERVER: Linux/3.x UPnP/1.0 Roku/9.4`r`nST: upnp:rootdevice`r`nLOCATION: http://192.168.1.30:8060/`r`n"
Assert ($r.Server -match 'Roku' -and $r.Location -match '8060') 'SSDP headers parsed'

Write-Host '== known devices, learning week, new-device alerts ==' -ForegroundColor Cyan
$t0 = [datetime]'2026-12-01T09:00:00'
$st = New-HomeStore
function Obs($ip, $mac, $name, $vendor) { [pscustomobject]@{ Ip = $ip; Mac = Format-HomeMac $mac; MacKey = ConvertTo-HomeMacKey $mac; HostName = $name; Vendor = $vendor; Kind = (Get-DeviceKind $name $vendor '' $false) } }
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.20' '3C22FB123456' 'Moms-iPhone' 'Apple Inc.'), (Obs '192.168.1.30' '102030405060' '' 'Roku, Inc.')) $t0)
Assert ($f.Count -eq 2 -and @($f | Where-Object Severity -ne 'Info').Count -eq 0) 'learning week: recorded quietly (Info only)'
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.40' 'AABBCC000040' 'kid-laptop' 'Dell Inc.')) $t0.AddDays(3))
Assert ($f.Count -eq 1 -and $f[0].Severity -eq 'Info') 'still learning on day 3'
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.20' '3C22FB123456' 'Moms-iPhone' 'Apple Inc.')) $t0.AddDays(8))
Assert ($f.Count -eq 0) 'known device: no finding'
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.66' '001122334466' '' 'Unknown maker')) $t0.AddDays(8))
Assert ($f.Count -eq 1 -and $f[0].Severity -eq 'Medium' -and $f[0].Kind -eq 'NewDevice') 'after learning: new device alerts (Medium)'
Assert ($f[0].Fix -match 'Wi-Fi password') 'alert says what to do'
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.66' '001122334466' '' 'Unknown maker')) $t0.AddDays(9))
Assert ($f.Count -eq 0) 'same new device is reported once'
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.41' 'DA0000000041' 'Moms-iPhone' $script:RandomMacText)) $t0.AddDays(10))
Assert ($f.Count -eq 1 -and $f[0].Severity -eq 'Info' -and $f[0].Kind -eq 'NewPrivateAddress' -and $f[0].SuggestMergeInto -eq '3C:22:FB:12:34:56') 'random MAC with a known name: Info and a merge suggestion'
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.42' 'DA0000000042' 'stranger' $script:RandomMacText)) $t0.AddDays(10))
Assert ($f[0].Severity -eq 'Medium') 'random MAC with an unknown name still alerts'
$f = @(Update-HomeDevices $st 'Other|BB' @((Obs '10.0.0.2' '3C22FB123456' 'Moms-iPhone' 'Apple Inc.')) $t0.AddDays(10))
Assert ($f[0].Severity -eq 'Info') 'each home network has its own learning week'

Write-Host '== names and merges ==' -ForegroundColor Cyan
Assert ((Set-HomeDeviceName $st 'Home|AA' '00:11:22:33:44:66' "Neighbour's tablet").Ok) 'name a device'
Assert (-not (Set-HomeDeviceName $st 'Home|AA' '00:11:22:33:44:99' 'x').Ok) 'unknown device refused'
Assert (-not (Set-HomeDeviceName $st 'Home|AA' '00:11:22:33:44:66' ('x' * 61)).Ok) 'too-long name refused'
Assert ((Merge-HomeDevice $st 'Home|AA' 'DA:00:00:00:00:41' '3C:22:FB:12:34:56').Ok) 'merge new private address into the phone'
Assert (-not (Merge-HomeDevice $st 'Home|AA' 'DA:00:00:00:00:41' '3C:22:FB:12:34:56').Ok) 'merging twice refused'
Assert (-not (Merge-HomeDevice $st 'Home|AA' 'DA:00:00:00:00:99' '3C:22:FB:12:34:56').Ok) 'merge with unknown device refused'
Assert ((Set-HomeDeviceName $st 'Home|AA' 'DA:00:00:00:00:41' 'Mom').Ok -and $st.Networks['Home|AA'].Devices['3C22FB123456'].Name -eq 'Mom') 'naming a merged address names the device'
$f = @(Update-HomeDevices $st 'Home|AA' @((Obs '192.168.1.43' 'DA0000000041' 'Moms-iPhone' $script:RandomMacText)) $t0.AddDays(12))
Assert ($f.Count -eq 0 -and $st.Networks['Home|AA'].Devices['3C22FB123456'].Ip -eq '192.168.1.43') 'merged address updates the phone, no alert'
$list = Get-HomeDeviceList $st 'Home|AA'
$mom = @($list | Where-Object Name -eq 'Mom')
Assert ($mom.Count -eq 1 -and $mom[0].AlsoKnownAs -contains 'DA:00:00:00:00:41') 'list folds merged entries into one device'
Assert (-not (@($list | ForEach-Object Mac) -contains 'DA:00:00:00:00:41')) 'merged address not listed twice'
$sum = Get-HomeSummary $st 'Home|AA' 'HomeNet' $t0.AddDays(12)
Assert ($sum.Devices -eq $list.Count -and -not $sum.LearningWeek -and $sum.List.Count -eq $list.Count) 'summary for AI helpers'
Assert ((($sum | ConvertTo-Json -Depth 4).Length) -lt 4000) 'summary is small'

Write-Host '== store round trip ==' -ForegroundColor Cyan
$json = $st | ConvertTo-Json -Depth 8
$back = ConvertTo-HomeHashtable ($json | ConvertFrom-Json)
Assert ($back.Networks['Home|AA'].Devices['3C22FB123456'].Name -eq 'Mom') 'saved and read back'
$f = @(Update-HomeDevices $back 'Home|AA' @((Obs '192.168.1.66' '001122334466' '' 'Unknown maker')) $t0.AddDays(13))
Assert ($f.Count -eq 0) 'read-back store still knows the devices'

Write-Host '== library has no side effects ==' -ForegroundColor Cyan
$src = Get-Content -LiteralPath (Join-Path $root 'Engine\Home Network Library.ps1') -Raw
$code = (($src -replace '(?s)<#.*?#>', '') -split "
" | Where-Object { $_ -notmatch '^\s*#' }) -join "
"
Assert ($code -notmatch '(?i)Get-NetNeighbor|\bPing\b|SendAsync|Socket|Invoke-WebRequest|Set-Content|Out-File|WriteAll') 'no network or file access in the library'
Assert ($src -notmatch '[^\x00-\x7F]') 'library is ASCII only'

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures Home Network test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll Home Network tests passed." -ForegroundColor Green
