# Spy Check Tests.ps1 - pure tests for Engine\Spy Check Library.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Spy Check Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Spy Check Library.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function Kinds($f) { @($f | ForEach-Object { $_.Kind }) }

Write-Host '== netsh parsers ==' -ForegroundColor Cyan
$prof = ConvertFrom-NetshProfile @(
    '    Connection mode    : Connect automatically', '    SSID name              : "HomeNet"',
    '    Authentication         : WPA3-Personal', '    Authentication         : WPA2-Personal')
Assert ($prof.Ssid -eq 'HomeNet' -and $prof.Auto -and -not $prof.Open -and $prof.Auths.Count -eq 2) 'secured saved profile'
$open = ConvertFrom-NetshProfile @('    Connection mode    : Connect automatically', '    SSID name              : "Cafe WiFi"', '    Authentication         : Open')
Assert ($open.Open -and $open.Auto) 'open auto-join profile'
$manual = ConvertFrom-NetshProfile @('    Connection mode    : Connect manually', '    SSID name              : "Hotel"', '    Authentication         : Open')
Assert ($manual.Open -and -not $manual.Auto) 'open manual profile'

$scanLines = @(
    'Interface name : Wi-Fi', 'There are 2 networks currently visible.', '',
    'SSID 1 : HomeNet', '    Network type            : Infrastructure', '    Authentication          : WPA2-Personal', '    Encryption              : CCMP',
    '    BSSID 1                 : AA:BB:CC:00:00:01', '         Signal             : 90%',
    '    BSSID 2                 : aa:bb:cc:00:00:02', '         Signal             : 40%',
    'SSID 2 : HomeNet', '    Network type            : Infrastructure', '    Authentication          : Open', '    Encryption              : None',
    '    BSSID 1                 : 02:13:37:00:00:99')
$scan = ConvertFrom-NetshScan $scanLines
Assert ($scan.Status -eq 'OK' -and $scan.Networks.Count -eq 3) 'scan parsed: 3 access points'
Assert ($scan.Networks[0].Bssid -eq 'aa:bb:cc:00:00:01' -and $scan.Networks[2].Auth -eq 'Open') 'BSSIDs lower-cased, auth kept per SSID block'
$loc = ConvertFrom-NetshScan @('Network shell commands need location permission to access WLAN information.')
Assert ($loc.Status -eq 'NeedsLocation') 'location permission missing is reported, not an error'
$other = ConvertFrom-NetshScan @('Schnittstellenname : WLAN', 'Es sind 2 Netzwerke sichtbar.')
Assert ($other.Status -eq 'Unsupported') 'non-English output is Unsupported, not misread'
$if = ConvertFrom-NetshInterface @('    State                  : connected', '    SSID                   : HomeNet', '    AP BSSID               : AA:BB:CC:00:00:01', '    Authentication         : WPA2-Personal')
Assert ($if.Connected -and $if.Ssid -eq 'HomeNet' -and $if.Bssid -eq 'aa:bb:cc:00:00:01') 'interface parsed'
$ifBssid = ConvertFrom-NetshInterface @('    SSID                   : HomeNet', '    BSSID                  : AA:BB:CC:00:00:01')
Assert ($ifBssid.Ssid -eq 'HomeNet') 'SSID line is not confused with BSSID line'

Write-Host '== Evil twin ==' -ForegroundColor Cyan
$known = @{ 'HomeNet' = @{ Auth = 'WPA2-Personal'; Bssids = @('aa:bb:cc:00:00:01') } }
$f = @(Find-EvilTwin $scan.Networks $if $known @($prof))
Assert ((Kinds $f) -contains 'EvilTwinOpen') 'open copy of a secured home network: High'
Assert (@($f | Where-Object Kind -eq 'EvilTwinOpen')[0].Strong) 'open twin is strong on its own'
Assert ((Kinds $f) -contains 'NewAccessPoint') 'unknown second access point: Low (mesh)'
$mesh = @([pscustomobject]@{ Ssid = 'HomeNet'; Bssid = 'aa:bb:cc:00:00:02'; Auth = 'WPA3-Personal' })
$f = @(Find-EvilTwin $mesh $if $known @())
Assert ((Kinds $f) -notcontains 'EvilTwinWeaker' -and (Kinds $f) -contains 'NewAccessPoint') 'WPA2/WPA3 mix is not a downgrade'
$ent = @([pscustomobject]@{ Ssid = 'HomeNet'; Bssid = 'aa:bb:cc:00:00:03'; Auth = 'WEP' })
Assert ((Kinds (Find-EvilTwin $ent $if $known @())) -contains 'EvilTwinWeaker') 'weaker security copy: Medium'
$f = @(Find-EvilTwin @($known.Keys | ForEach-Object { [pscustomobject]@{ Ssid = 'HomeNet'; Bssid = 'aa:bb:cc:00:00:01'; Auth = 'WPA2-Personal' } }) $if $known @())
Assert ($f.Count -eq 0) 'the known access point: nothing'
$joined = [pscustomobject]@{ Connected = $true; Ssid = 'HomeNet'; Bssid = '02:13:37:00:00:99'; Auth = 'Open' }
Assert ((Kinds (Find-EvilTwin @() $joined $known @())) -contains 'ConnectedToOpenTwin') 'connected to an open copy: High'
$cafeCopy = @([pscustomobject]@{ Ssid = 'SchoolNet'; Bssid = '02:00:00:00:00:01'; Auth = 'Open' })
$schoolSaved = ConvertFrom-NetshProfile @('    SSID name              : "SchoolNet"', '    Authentication         : WPA2-Enterprise')
Assert ((Kinds (Find-EvilTwin $cafeCopy $null @{} @($schoolSaved))) -contains 'OpenCopyOfSaved') 'open network using a saved secured name: Medium'
Assert ((Find-EvilTwin @() $null @{} @()).Count -eq 0) 'nothing seen: nothing'

Write-Host '== Risky saved networks ==' -ForegroundColor Cyan
$r = @(Find-RiskySavedNetworks @($prof, $open, $manual))
Assert ($r.Count -eq 1 -and $r[0].Data.Ssid -eq 'Cafe WiFi') 'only open AND auto-join is risky'

Write-Host '== ARP spoofing ==' -ForegroundColor Cyan
$nb = @([pscustomobject]@{ Ip = '192.168.1.1'; Mac = 'aa-bb-cc-00-00-01' }, [pscustomobject]@{ Ip = '192.168.1.20'; Mac = '11-22-33-44-55-66' })
Assert ((Find-GatewaySpoof $nb '192.168.1.1' @('AABBCC000001')).Count -eq 0) 'normal network: nothing'
Assert ((Find-GatewaySpoof $nb '192.168.1.1' @()).Count -eq 0) 'first look (no baseline): nothing'
$spoof = $nb + @([pscustomobject]@{ Ip = '192.168.1.66'; Mac = 'AA-BB-CC-00-00-01' })
$f = @(Find-GatewaySpoof $spoof '192.168.1.1' @('AABBCC000001'))
Assert ((Kinds $f) -contains 'ArpDuplicate' -and $f[0].Strong) 'another device claims the router address: High'
$f = @(Find-GatewaySpoof @([pscustomobject]@{ Ip = '192.168.1.1'; Mac = '98-88-77-66-55-44' }) '192.168.1.1' @('AABBCC000001'))
Assert ((Kinds $f) -contains 'GatewayMacChanged' -and -not $f[0].Strong) 'router address changed: Medium, not strong (new router?)'
$bc = $nb + @([pscustomobject]@{ Ip = '192.168.1.255'; Mac = 'ff-ff-ff-ff-ff-ff' }, [pscustomobject]@{ Ip = '224.0.0.22'; Mac = '01-00-5e-00-00-16' })
Assert ((Find-GatewaySpoof $bc '192.168.1.1' @('AABBCC000001')).Count -eq 0) 'broadcast and multicast entries ignored'

Write-Host '== Root certificates ==' -ForegroundColor Cyan
function Cert($t, $s, $pol = $false, $ms = $false) { [pscustomobject]@{ Thumbprint = $t; Subject = $s; ByPolicy = $pol; ByMicrosoft = $ms } }
$base = @('T1', 'T2')
$certs = @((Cert 'T1' 'CN=Microsoft Root'), (Cert 'T2' 'CN=DigiCert'))
Assert ((Find-RootCertChanges $certs $base $false).Count -eq 0) 'no new roots: nothing'
Assert ((Find-RootCertChanges ($certs + (Cert 'T9' 'CN=Unknown CA')) @() $true).Count -eq 0) 'first look only records'
Assert ((Kinds (Find-RootCertChanges ($certs + (Cert 'T9' 'CN=Superfish, Inc.')) @() $true)) -contains 'RootKnownBad') 'known-bad root flagged even on first look'
Assert ((Kinds (Find-RootCertChanges ($certs + (Cert 'T3' 'CN=Evil Corp CA')) $base $false)) -contains 'RootNew') 'unknown new root: Medium'
Assert ((Kinds (Find-RootCertChanges ($certs + (Cert 'T4' 'CN=DO_NOT_TRUST_FiddlerRoot')) $base $false)) -contains 'RootInterceptTool') 'Fiddler root: interception tool'
Assert ((Kinds (Find-RootCertChanges ($certs + (Cert 'T5' 'CN=Avast Web/Mail Shield Root')) $base $false)) -contains 'RootSecurityProduct') 'antivirus root: Low'
Assert ((Kinds (Find-RootCertChanges ($certs + (Cert 'T6' 'CN=School District Filter' $true)) $base $false)) -contains 'RootByPolicy') 'policy root: organisation'
Assert ((Find-RootCertChanges ($certs + (Cert 'T7' 'CN=New Public CA' $false $true)) $base $false).Count -eq 0) 'Windows root update: nothing'

Write-Host '== DNS and adapters ==' -ForegroundColor Cyan
Assert ((Find-DnsChange @('192.168.1.1') @('192.168.1.1') $false).Count -eq 0) 'same DNS: nothing'
Assert ((Find-DnsChange @('192.168.1.1') @() $false).Count -eq 0) 'first look: nothing'
$d = @(Find-DnsChange @('45.9.9.9') @('192.168.1.1') $false)
Assert ($d.Count -eq 1 -and $d[0].Severity -eq 'Medium') 'DNS changed: Medium'
Assert ((Find-DnsChange @('10.2.0.1') @('192.168.1.1') $true)[0].Severity -eq 'Info') 'DNS changed with VPN up: Info'
$ad = @([pscustomobject]@{ Name = 'Wi-Fi'; Description = 'Intel Wi-Fi'; Virtual = $false; Up = $true })
Assert ((Find-NewAdapters $ad @() $true).Count -eq 0) 'first look only records adapters'
$ad2 = $ad + @([pscustomobject]@{ Name = 'ProtonVPN'; Description = 'Wintun Userspace Tunnel'; Virtual = $true; Up = $true })
Assert ((Kinds (Find-NewAdapters $ad2 @('Wi-Fi') $false)) -contains 'NewVpnAdapter') 'new VPN adapter: Low'
$ad3 = $ad + @([pscustomobject]@{ Name = 'Ethernet 9'; Description = 'Strange Tunnel Driver'; Virtual = $true; Up = $true })
Assert ((Kinds (Find-NewAdapters $ad3 @('Wi-Fi') $false)) -contains 'NewVirtualAdapter') 'unknown virtual adapter: Medium'
$ad4 = $ad + @([pscustomobject]@{ Name = 'vEthernet (WSL)'; Description = 'Hyper-V Virtual Ethernet Adapter'; Virtual = $true; Up = $true })
Assert ((Find-NewAdapters $ad4 @('Wi-Fi') $false).Count -eq 0) 'Hyper-V/WSL adapter: nothing'
Assert (Test-VpnUp $ad2) 'VPN detected as up'

Write-Host '== Weak signals add up, learning week ==' -ForegroundColor Cyan
$m1 = New-SpyFinding 'DnsChanged' 'Medium' $false @{}
$m2 = New-SpyFinding 'GatewayMacChanged' 'Medium' $false @{}
$m = @(Merge-SpyFindings @($m1) $false)
Assert ($m.Count -eq 1 -and $m[0].Severity -eq 'Medium') 'one weak sign stays Medium'
$m = @(Merge-SpyFindings @($m1, $m2) $false)
Assert ((Kinds $m) -contains 'SignsTogether' -and @($m | Where-Object Kind -eq 'SignsTogether')[0].Severity -eq 'High') 'two weak signs together: High'
$m = @(Merge-SpyFindings @($m1, $m1) $false)
Assert ((Kinds $m) -notcontains 'SignsTogether') 'the same sign twice is not two signs'
$m = @(Merge-SpyFindings @($m1, $m2) $true)
Assert ((Kinds $m) -notcontains 'SignsTogether' -and -not @($m | Where-Object Severity -ne 'Info').Count) 'learning week: weak signs logged as Info only'
$m = @(Merge-SpyFindings @((New-SpyFinding 'ArpDuplicate' 'High' $true @{})) $true)
Assert ($m[0].Severity -eq 'High') 'learning week never hides strong signs'
$now = [datetime]'2026-12-11T12:00:00'
Assert (Test-SpyLearning $null $now) 'new network is in learning week'
Assert (Test-SpyLearning @{ FirstSeen = '2026-12-08T12:00:00' } $now) 'day 3: still learning'
Assert (-not (Test-SpyLearning @{ FirstSeen = '2026-12-01T12:00:00' } $now)) 'day 10: alerts on'

Write-Host '== Plain words ==' -ForegroundColor Cyan
$t = Get-SpyFindingText ([pscustomobject]@{ Kind = 'RootNew'; Data = @{ Subject = 'CN=X' }; Learning = $false }) 'School'
Assert ($t.Why -cmatch '\bIT\b') 'school network explains IT certificates'
$t = Get-SpyFindingText ([pscustomobject]@{ Kind = 'RootNew'; Data = @{ Subject = 'CN=X' }; Learning = $false }) 'Home'
Assert ($t.Why -cnotmatch '\bIT\b') 'home network has no school note'
$t = Get-SpyFindingText ([pscustomobject]@{ Kind = 'EvilTwinOpen'; Data = @{ Ssid = 'HomeNet'; Bssid = 'x'; Expected = 'WPA2' }; Learning = $false }) 'Public'
Assert ($t.Title -and $t.Why -and $t.Fix) 'every finding has title, why and fix'
$t = Get-SpyFindingText ([pscustomobject]@{ Kind = 'DnsChanged'; Data = @{ Now = @('1.1.1.1'); Before = @('192.168.1.1'); VpnUp = $false }; Learning = $true }) 'Home'
Assert ($t.Title -match 'learning week') 'learning findings say so'

Write-Host '== Baseline ==' -ForegroundColor Cyan
$b = New-SpyBaseline
$obs = @{ GatewayMac = 'aa-bb-cc-00-00-01'; ArpDuplicate = $false; Dns = @('192.168.1.1'); VpnUp = $false; Connected = $if; Scan = $scan.Networks
          Roots = @((Cert 'T1' 'CN=A'), (Cert 'TX' 'CN=Superfish')); Adapters = $ad }
[void](Update-SpyBaseline $b 'HomeNet|192.168.1.1' $obs $now)
Assert ($b.Networks['HomeNet|192.168.1.1'].GatewayMacs -contains 'AABBCC000001') 'gateway MAC learned'
Assert ($b.Wifi['HomeNet'].Bssids -contains 'aa:bb:cc:00:00:02' -and $b.Wifi['HomeNet'].Bssids -notcontains '02:13:37:00:00:99') 'secured access points learned, open twin is not'
Assert ($b.Roots -contains 'T1' -and $b.Roots -notcontains 'TX') 'known-bad root is never accepted'
$obs.ArpDuplicate = $true; $obs.GatewayMac = '66-66-66-66-66-66'
[void](Update-SpyBaseline $b 'HomeNet|192.168.1.1' $obs $now)
Assert ($b.Networks['HomeNet|192.168.1.1'].GatewayMacs -notcontains '666666666666') 'spoofed gateway MAC is never accepted'
$obs.ArpDuplicate = $false; $obs.VpnUp = $true; $obs.Dns = @('10.2.0.1')
[void](Update-SpyBaseline $b 'HomeNet|192.168.1.1' $obs $now)
Assert ($b.Networks['HomeNet|192.168.1.1'].Dns -notcontains '10.2.0.1') 'VPN DNS is not learned as normal'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("spy-baseline-test-{0}.json" -f [guid]::NewGuid())
try {
    Save-SpyBaseline $b $tmp
    $b2 = Import-SpyBaseline $tmp
    Assert ($b2.Networks['HomeNet|192.168.1.1'].GatewayMacs -contains 'AABBCC000001' -and $b2.Wifi['HomeNet'].Bssids.Count -eq 2 -and $b2.Roots -contains 'T1') 'baseline saved and read back'
    $known2 = $b2.Wifi
    Assert ((Kinds (Find-EvilTwin $scan.Networks $if $known2 @())) -contains 'EvilTwinOpen') 'baseline read back still catches the open twin'
} finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures Spy Check test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll Spy Check tests passed." -ForegroundColor Green
