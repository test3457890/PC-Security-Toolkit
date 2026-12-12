<#
  Spy Check Library.ps1 - "Is someone watching my traffic?" Read-only. Dot-source it; it changes nothing
  except its own baseline file in %LOCALAPPDATA%\PC Security Toolkit.

  Looks for:
    - Evil twin / Pineapple: a copy of your Wi-Fi name with weaker or no security, or open networks
      that copy the name of a secured network you saved
    - Risky saved networks: open networks Windows joins by itself
    - ARP spoofing: the router's hardware (MAC) address changes, or another device claims it
    - Traffic interception: new trusted root certificates (with known-bad and known-tool names)
    - DNS changes and new virtual network adapters (VPNs, tunnels)

  Rules from Docs\Master Build Plan.md: learning week, weak signals add up, report a change once and
  then accept it, plain words, and School/Work explanations (IT often installs certificates and proxies).

  Pure (tested in Tests\Spy Check Tests.ps1):
    ConvertFrom-NetshProfile, ConvertFrom-NetshScan, ConvertFrom-NetshInterface, Test-MacUsable,
    Find-EvilTwin, Find-RiskySavedNetworks, Find-GatewaySpoof, Find-RootCertChanges, Find-DnsChange,
    Find-NewAdapters, Merge-SpyFindings, Get-SpyFindingText, New-SpyBaseline, Update-SpyBaseline,
    Test-SpyLearning
  Readers (read-only): Get-WifiInterface, Get-WifiScan, Get-WifiProfiles, Get-GatewayNeighbors,
    Get-RootCertificates, Get-DnsServers, Get-AdapterList
  Store: Get-SpyBaselinePath, Import-SpyBaseline, Save-SpyBaseline
#>

$SpyLibDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$labelLib = Join-Path $SpyLibDir 'Network Label Library.ps1'
if (Test-Path -LiteralPath $labelLib) { . $labelLib }

$SpyLearningDays = 7

# Roots that let someone read HTTPS. Known-bad: shipped by adware/OEMs with a shared private key.
$KnownBadRootPattern   = '(?i)Superfish|eDellRoot|DSDTestProvider|PrivDog|Komodia|WebBlocker'
# Debugging proxies: fine if you installed them on purpose, spyware-like if not.
$InterceptToolPattern  = '(?i)Fiddler|DO_NOT_TRUST|mitmproxy|Charles Proxy|PortSwigger|Burp|Proxyman|HTTP Toolkit|Telerik'
# Antivirus and parental-control products that scan HTTPS. Normal if you installed that product.
$SecurityScanPattern   = '(?i)Avast|AVG|Kaspersky|ESET|Bitdefender|Norton|Sophos|Zscaler|Netskope|Cisco Umbrella|Forcepoint|Lightspeed|GoGuardian|Securly|iboss|Fortinet|FortiGate|Palo Alto|Blue Coat|Qustodio|Net Nanny|Netfree'
$VpnAdapterPattern     = '(?i)WireGuard|Wintun|TAP-Windows|OpenVPN|Proton|NordLynx|Nord|Mullvad|Tailscale|ZeroTier|Cloudflare WARP|ExpressVPN|Surfshark|PANGP|GlobalProtect|AnyConnect|Fortinet|Juniper|Pulse Secure|Private Internet Access'
$KnownVirtualPattern   = '(?i)Hyper-V|VirtualBox|VMware|WSL|Docker|Bluetooth|Microsoft Wi-Fi Direct|Microsoft KM-TEST|Loopback'

# ------------------------------------------------------------------------------
# Parsers for netsh output (English Windows; other languages return Status 'Unsupported')
# ------------------------------------------------------------------------------
function Get-NetshValue([string]$Line) { if ($Line -match '^\s*[^:]+?\s*:\s*(.*)$') { return $Matches[1].Trim() } return '' }

function ConvertFrom-NetshProfile([string[]]$Lines) {
    $p = @{ Ssid = ''; ConnectionMode = ''; Auths = @(); Open = $false; Auto = $false }
    foreach ($l in @($Lines)) {
        if ($l -match '^\s*SSID name\s*:') { $p.Ssid = (Get-NetshValue $l).Trim('"') }
        elseif ($l -match '^\s*Connection mode\s*:') { $p.ConnectionMode = Get-NetshValue $l }
        elseif ($l -match '^\s*Authentication\s*:') { $a = Get-NetshValue $l; if ($p.Auths -notcontains $a) { $p.Auths += $a } }
    }
    $p.Open = ($p.Auths.Count -gt 0 -and -not @($p.Auths | Where-Object { $_ -ne 'Open' }).Count)
    $p.Auto = ($p.ConnectionMode -match '(?i)automatic')
    return [pscustomobject]$p
}

function ConvertFrom-NetshScan([string[]]$Lines) {
    $text = ($Lines -join "`n")
    if ($text -match '(?i)location permission|ms-settings:privacy-location') { return [pscustomobject]@{ Status = 'NeedsLocation'; Networks = @() } }
    if ($text -match '(?i)wireless autoconfig service.*not running|There is no wireless interface') { return [pscustomobject]@{ Status = 'NoWifi'; Networks = @() } }
    if ($text -notmatch '(?m)^SSID \d+ :' -and $text -notmatch '(?i)There are \d+ networks currently visible') { return [pscustomobject]@{ Status = 'Unsupported'; Networks = @() } }
    $nets = @(); $ssid = ''; $auth = ''
    foreach ($l in @($Lines)) {
        if ($l -match '^SSID \d+ :\s*(.*)$') { $ssid = $Matches[1].Trim(); $auth = '' }
        elseif ($l -match '^\s*Authentication\s*:') { $auth = Get-NetshValue $l }
        elseif ($l -match '^\s*BSSID \d+\s*:\s*([0-9A-Fa-f:]{17})') { $nets += [pscustomobject]@{ Ssid = $ssid; Bssid = $Matches[1].ToLowerInvariant(); Auth = $auth } }
    }
    return [pscustomobject]@{ Status = 'OK'; Networks = $nets }
}

function ConvertFrom-NetshInterface([string[]]$Lines) {
    $text = ($Lines -join "`n")
    if ($text -match '(?i)location permission') { return [pscustomobject]@{ Status = 'NeedsLocation'; Ssid = ''; Bssid = ''; Auth = ''; Connected = $false } }
    $i = @{ Status = 'OK'; Ssid = ''; Bssid = ''; Auth = ''; Connected = $false }
    foreach ($l in @($Lines)) {
        if ($l -match '^\s*State\s*:') { $i.Connected = ((Get-NetshValue $l) -match '(?i)^connected') }
        elseif ($l -match '^\s*SSID\s*:') { $i.Ssid = Get-NetshValue $l }
        elseif ($l -match '^\s*AP BSSID\s*:\s*([0-9A-Fa-f:]{17})') { $i.Bssid = $Matches[1].ToLowerInvariant() }
        elseif ($l -match '^\s*Authentication\s*:') { $i.Auth = Get-NetshValue $l }
    }
    return [pscustomobject]$i
}

function Test-MacUsable([string]$Mac) {
    $m = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($m.Length -ne 12 -or $m -eq '000000000000' -or $m -eq 'FFFFFFFFFFFF') { return $false }
    if (([Convert]::ToInt32($m.Substring(0, 2), 16) -band 1) -eq 1) { return $false }   # multicast
    return $true
}

function ConvertTo-MacKey([string]$Mac) { return ($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() }

function New-SpyFinding([string]$Kind, [string]$Severity, [bool]$Strong, $Data) {
    return [pscustomobject]@{ Kind = $Kind; Severity = $Severity; Strong = $Strong; Data = $Data }
}

# ------------------------------------------------------------------------------
# Evil twin / Pineapple
#   $Scan: networks from ConvertFrom-NetshScan.  $Connected: ConvertFrom-NetshInterface.
#   $Known: hashtable SSID -> @{ Auth = '...'; Bssids = @(...) } for networks you have been on.
#   $Saved: profiles from ConvertFrom-NetshProfile (to catch open copies of saved secured networks).
# ------------------------------------------------------------------------------
function Find-EvilTwin([object[]]$Scan, $Connected, [hashtable]$Known, [object[]]$Saved) {
    $out = @()
    $securedSaved = @{}
    foreach ($s in @($Saved)) { if ($s -and $s.Ssid -and -not $s.Open) { $securedSaved[$s.Ssid] = $s } }
    foreach ($n in @($Scan)) {
        if (-not $n -or -not $n.Ssid) { continue }
        $k = if ($Known) { $Known[$n.Ssid] } else { $null }
        $isOpen = ($n.Auth -eq 'Open')
        if ($k -and $k.Auth -and $k.Auth -ne 'Open') {
            if ($isOpen) { $out += New-SpyFinding 'EvilTwinOpen' 'High' $true @{ Ssid = $n.Ssid; Bssid = $n.Bssid; Expected = $k.Auth; Seen = $n.Auth } ; continue }
            if ($n.Auth -and $n.Auth -ne $k.Auth -and -not (Test-SameAuthFamily $n.Auth $k.Auth)) { $out += New-SpyFinding 'EvilTwinWeaker' 'Medium' $false @{ Ssid = $n.Ssid; Bssid = $n.Bssid; Expected = $k.Auth; Seen = $n.Auth }; continue }
            if ($n.Bssid -and @($k.Bssids) -notcontains $n.Bssid) { $out += New-SpyFinding 'NewAccessPoint' 'Low' $false @{ Ssid = $n.Ssid; Bssid = $n.Bssid; Auth = $n.Auth } }
        } elseif ($isOpen -and $securedSaved.ContainsKey($n.Ssid)) {
            $out += New-SpyFinding 'OpenCopyOfSaved' 'Medium' $false @{ Ssid = $n.Ssid; Bssid = $n.Bssid; Expected = ($securedSaved[$n.Ssid].Auths -join '/') }
        }
    }
    if ($Connected -and $Connected.Connected -and $Connected.Ssid -and $Known -and $Known[$Connected.Ssid]) {
        $k = $Known[$Connected.Ssid]
        if ($k.Auth -and $k.Auth -ne 'Open' -and $Connected.Auth -eq 'Open') {
            $out += New-SpyFinding 'ConnectedToOpenTwin' 'High' $true @{ Ssid = $Connected.Ssid; Bssid = $Connected.Bssid; Expected = $k.Auth }
        }
    }
    return $out
}

# WPA2/WPA3 transition networks show either; not a downgrade worth flagging.
function Test-SameAuthFamily([string]$A, [string]$B) {
    $fa = if ($A -match '(?i)WPA[23]-Personal|WPA2-PSK|WPA3-SAE') { 'personal' } elseif ($A -match '(?i)Enterprise|802\.1X') { 'enterprise' } else { $A }
    $fb = if ($B -match '(?i)WPA[23]-Personal|WPA2-PSK|WPA3-SAE') { 'personal' } elseif ($B -match '(?i)Enterprise|802\.1X') { 'enterprise' } else { $B }
    return ($fa -eq $fb)
}

function Find-RiskySavedNetworks([object[]]$Profiles) {
    $out = @()
    foreach ($p in @($Profiles)) { if ($p -and $p.Open -and $p.Auto) { $out += New-SpyFinding 'RiskySavedOpen' 'Low' $true @{ Ssid = $p.Ssid } } }   # advice, true from day one
    return $out
}

# ------------------------------------------------------------------------------
# ARP spoofing.  $Neighbors: @{ Ip; Mac } on the active interface.  $KnownMacs: gateway MACs seen before.
# ------------------------------------------------------------------------------
function Find-GatewaySpoof([object[]]$Neighbors, [string]$GatewayIp, [string[]]$KnownMacs) {
    $out = @()
    $gw = @($Neighbors | Where-Object { $_ -and $_.Ip -eq $GatewayIp }) | Select-Object -First 1
    if (-not $gw -or -not (Test-MacUsable $gw.Mac)) { return $out }
    $gwMac = ConvertTo-MacKey $gw.Mac
    $twins = @($Neighbors | Where-Object { $_ -and $_.Ip -ne $GatewayIp -and $_.Ip -notmatch '\.255$' -and (Test-MacUsable $_.Mac) -and (ConvertTo-MacKey $_.Mac) -eq $gwMac } | ForEach-Object { $_.Ip })
    if ($twins.Count) { $out += New-SpyFinding 'ArpDuplicate' 'High' $true @{ GatewayIp = $GatewayIp; Mac = $gwMac; AlsoClaimedBy = $twins } }
    $known = @($KnownMacs | Where-Object { $_ } | ForEach-Object { ConvertTo-MacKey $_ })
    if ($known.Count -and $known -notcontains $gwMac) { $out += New-SpyFinding 'GatewayMacChanged' 'Medium' $false @{ GatewayIp = $GatewayIp; Mac = $gwMac; Before = $known } }
    return $out
}

# ------------------------------------------------------------------------------
# Root certificates.  $Certs: @{ Thumbprint; Subject; ByPolicy; ByMicrosoft }.  $KnownThumbprints: baseline.
# ------------------------------------------------------------------------------
function Find-RootCertChanges([object[]]$Certs, [string[]]$KnownThumbprints, [bool]$FirstLook) {
    $out = @()
    foreach ($c in @($Certs)) {
        if (-not $c) { continue }
        $isNew = (-not $FirstLook) -and (@($KnownThumbprints) -notcontains $c.Thumbprint)
        $d = @{ Subject = $c.Subject; Thumbprint = $c.Thumbprint }
        if ($c.Subject -match $KnownBadRootPattern) { $out += New-SpyFinding 'RootKnownBad' 'High' $true $d; continue }
        if (-not $isNew) { continue }
        if ($c.ByMicrosoft) { continue }                                    # Windows root update
        if ($c.ByPolicy) { $out += New-SpyFinding 'RootByPolicy' 'Low' $false $d; continue }
        if ($c.Subject -match $InterceptToolPattern) { $out += New-SpyFinding 'RootInterceptTool' 'Medium' $false $d; continue }
        if ($c.Subject -match $SecurityScanPattern) { $out += New-SpyFinding 'RootSecurityProduct' 'Low' $false $d; continue }
        $out += New-SpyFinding 'RootNew' 'Medium' $false $d
    }
    return $out
}

# ------------------------------------------------------------------------------
# DNS and adapters
# ------------------------------------------------------------------------------
function Find-DnsChange([string[]]$Current, [string[]]$Known, [bool]$VpnUp) {
    $cur = @($Current | Where-Object { $_ } | Sort-Object -Unique)
    $kn = @($Known | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $kn.Count -or -not $cur.Count) { return @() }
    $new = @($cur | Where-Object { $kn -notcontains $_ })
    if (-not $new.Count) { return @() }
    $sev = if ($VpnUp) { 'Info' } else { 'Medium' }
    return @(New-SpyFinding 'DnsChanged' $sev $false @{ Now = $cur; Before = $kn; VpnUp = $VpnUp })
}

function Find-NewAdapters([object[]]$Adapters, [string[]]$KnownNames, [bool]$FirstLook) {
    $out = @()
    if ($FirstLook) { return $out }
    foreach ($a in @($Adapters)) {
        if (-not $a -or @($KnownNames) -contains $a.Name) { continue }
        $desc = "$($a.Name) $($a.Description)"
        if ($desc -match $VpnAdapterPattern) { $out += New-SpyFinding 'NewVpnAdapter' 'Low' $false @{ Name = $a.Name; Description = $a.Description } }
        elseif ($desc -match $KnownVirtualPattern) { continue }
        elseif ($a.Virtual) { $out += New-SpyFinding 'NewVirtualAdapter' 'Medium' $false @{ Name = $a.Name; Description = $a.Description } }
    }
    return $out
}

function Test-VpnUp([object[]]$Adapters) {
    return [bool](@($Adapters | Where-Object { $_ -and $_.Up -and "$($_.Name) $($_.Description)" -match $VpnAdapterPattern }).Count)
}

# ------------------------------------------------------------------------------
# Weak signals add up; learning week quiets everything that is not strong on its own.
# ------------------------------------------------------------------------------
function Merge-SpyFindings([object[]]$Findings, [bool]$Learning) {
    $f = @($Findings | Where-Object { $_ })
    $out = @()
    foreach ($x in $f) {
        if ($Learning -and -not $x.Strong -and $x.Severity -ne 'Info') {
            $out += [pscustomobject]@{ Kind = $x.Kind; Severity = 'Info'; Strong = $false; Data = $x.Data; Learning = $true }
        } else {
            $out += [pscustomobject]@{ Kind = $x.Kind; Severity = $x.Severity; Strong = $x.Strong; Data = $x.Data; Learning = $false }
        }
    }
    $medium = @($out | Where-Object { $_.Severity -eq 'Medium' -and -not $_.Learning } | ForEach-Object { $_.Kind } | Sort-Object -Unique)
    if ($medium.Count -ge 2) {
        $out += [pscustomobject]@{ Kind = 'SignsTogether'; Severity = 'High'; Strong = $true; Data = @{ Kinds = $medium }; Learning = $false }
    }
    return $out
}

function Test-SpyLearning($NetworkBaseline, [datetime]$Now) {
    if (-not $NetworkBaseline -or -not $NetworkBaseline.FirstSeen) { return $true }
    return (($Now - [datetime]$NetworkBaseline.FirstSeen).TotalDays -lt $SpyLearningDays)
}

# ------------------------------------------------------------------------------
# Plain words.  $Label: Home / School / Work / Public.
# ------------------------------------------------------------------------------
function Get-SpyFindingText($F, [string]$Label) {
    $d = $F.Data
    $orgNote = if ($Label -eq 'School' -or $Label -eq 'Work') { " On a $($Label.ToLower()) network or device this is often set up on purpose by IT, so they can see web traffic. That is normal there; just do not use this device or network for private things." } else { '' }
    $t = switch ($F.Kind) {
        'EvilTwinOpen'        { @{ Title = "Fake copy of your Wi-Fi nearby: '$($d.Ssid)' with NO password"; Why = "Your '$($d.Ssid)' uses $($d.Expected), but a network with the same name and no security is nearby ($($d.Bssid)). This is how 'evil twin' devices like the WiFi Pineapple trick PCs into joining."; Fix = "Do not join it. If this PC is on it now, disconnect. Make sure '$($d.Ssid)' is not set to join open networks." } }
        'ConnectedToOpenTwin' { @{ Title = "This PC joined an OPEN copy of '$($d.Ssid)'"; Why = "Your '$($d.Ssid)' normally uses $($d.Expected). The one you are on now has no security, so someone may be in the middle."; Fix = 'Disconnect now (airplane mode), then reconnect only when the network shows its normal security.' } }
        'EvilTwinWeaker'      { @{ Title = "A copy of '$($d.Ssid)' with weaker security is nearby"; Why = "Expected $($d.Expected), saw $($d.Seen) from $($d.Bssid)."; Fix = 'Check your router did not change. If it did not, avoid that access point.' } }
        'OpenCopyOfSaved'     { @{ Title = "An open network is using the name of your saved network '$($d.Ssid)'"; Why = "You saved '$($d.Ssid)' with a password ($($d.Expected)). An open network with the same name is a common trap."; Fix = 'Do not join it.' } }
        'NewAccessPoint'      { @{ Title = "New access point for '$($d.Ssid)'"; Why = 'Usually a mesh node, extender or new router. Only a worry together with other signs.'; Fix = 'Nothing, unless other warnings appear.' } }
        'RiskySavedOpen'      { @{ Title = "Saved open network '$($d.Ssid)' joins automatically"; Why = 'Anyone can create a network with this name, and this PC will join it by itself.'; Fix = "Settings > Network & internet > Wi-Fi > Manage known networks > '$($d.Ssid)' > turn off 'Connect automatically', or Forget it." } }
        'ArpDuplicate'        { @{ Title = 'Another device is pretending to be your router'; Why = "The router ($($d.GatewayIp)) and $($d.AlsoClaimedBy -join ', ') share one hardware address. This is how 'ARP spoofing' puts someone in the middle of your traffic."; Fix = 'Disconnect (airplane mode). On a home network, restart the router and check its device list for strangers.' } }
        'GatewayMacChanged'   { @{ Title = "Your router's hardware address changed"; Why = "The router at $($d.GatewayIp) now has a different address than before. Normal if you got a new router or the provider swapped it."; Fix = 'If you did not change your router, disconnect and restart it, then check again.' } }
        'RootKnownBad'        { @{ Title = "Dangerous certificate installed: $($d.Subject)"; Why = 'This certificate is known to let others read and fake secure (HTTPS) websites.'; Fix = 'Remove it: run certmgr.msc (and certlm.msc as admin) > Trusted Root Certification Authorities, delete it, and uninstall the software that added it.' } }
        'RootInterceptTool'   { @{ Title = "Traffic-inspection certificate installed: $($d.Subject)"; Why = "Lets a debugging proxy read secure (HTTPS) traffic. Fine if you installed that tool on purpose.$orgNote"; Fix = 'If you did not install it, remove it in certmgr.msc and run "Was I hacked?".' } }
        'RootSecurityProduct' { @{ Title = "Security product can read secure traffic: $($d.Subject)"; Why = "Antivirus, parental-control and school filters do this to scan web pages.$orgNote"; Fix = 'Normal if you use that product.' } }
        'RootByPolicy'        { @{ Title = "Certificate added by your organisation's policy: $($d.Subject)"; Why = "Your school or company can add these.$orgNote"; Fix = 'Normal on managed devices.' } }
        'RootNew'             { @{ Title = "New trusted certificate: $($d.Subject)"; Why = "A trusted root certificate can let whoever owns it read secure (HTTPS) traffic.$orgNote"; Fix = 'If you did not just install software that needs it, check it in certmgr.msc and run "Was I hacked?".' } }
        'DnsChanged'          { @{ Title = 'Your DNS servers changed'; Why = $(if ($d.VpnUp) { 'A VPN is connected, which normally changes DNS.' } else { "DNS turns website names into addresses. Now: $($d.Now -join ', '); before: $($d.Before -join ', '). Whoever runs DNS can see and redirect the sites you visit.$orgNote" }); Fix = 'If you did not change this, run NETWORK RESCUE Windows.bat > Fix, which resets DNS.' } }
        'NewVpnAdapter'       { @{ Title = "VPN adapter added: $($d.Name)"; Why = "$($d.Description). Normal when you install a VPN."; Fix = 'If you did not install a VPN, check Settings > Apps.' } }
        'NewVirtualAdapter'   { @{ Title = "New virtual network adapter: $($d.Name)"; Why = "$($d.Description). Virtual adapters can route your traffic somewhere else."; Fix = 'If you did not install VPN, virtual-machine or tunnel software, check Settings > Apps and run "Was I hacked?".' } }
        'SignsTogether'       { @{ Title = 'Several signs of someone in the middle at once'; Why = "Seen together: $($d.Kinds -join ', '). One alone is often harmless; together they are a real warning."; Fix = 'Disconnect (airplane mode) and check from another device or network.' } }
        default               { @{ Title = $F.Kind; Why = ''; Fix = '' } }
    }
    if ($F.Learning) { $t.Title = "$($t.Title) (learning week, not alerted)" }
    return $t
}

# ------------------------------------------------------------------------------
# Baseline: what is normal. Per network (profile name + gateway IP) and for the PC.
# ------------------------------------------------------------------------------
function New-SpyBaseline { return @{ Version = 1; Networks = @{}; Wifi = @{}; Roots = @(); Adapters = @(); FirstSeen = $null } }

function Get-SpyNetworkKey([string]$ProfileName, [string]$GatewayIp) { if (-not $ProfileName -or -not $GatewayIp) { return $null }; return "$ProfileName|$GatewayIp" }

# Accepts what was seen into the baseline. Strong findings are never accepted, so they keep showing while present.
function Update-SpyBaseline([hashtable]$B, [string]$NetKey, $Obs, [datetime]$Now) {
    if (-not $B.FirstSeen) { $B.FirstSeen = $Now.ToString('s') }
    if ($NetKey) {
        if (-not $B.Networks.ContainsKey($NetKey)) { $B.Networks[$NetKey] = @{ FirstSeen = $Now.ToString('s'); GatewayMacs = @(); Dns = @() } }
        $n = $B.Networks[$NetKey]
        if ($Obs.GatewayMac -and (Test-MacUsable $Obs.GatewayMac) -and -not $Obs.ArpDuplicate) { $m = ConvertTo-MacKey $Obs.GatewayMac; if (@($n.GatewayMacs) -notcontains $m) { $n.GatewayMacs = @($n.GatewayMacs) + $m } }
        foreach ($s in @($Obs.Dns)) { if ($s -and @($n.Dns) -notcontains $s -and -not $Obs.VpnUp) { $n.Dns = @($n.Dns) + $s } }
    }
    if ($Obs.Connected -and $Obs.Connected.Connected -and $Obs.Connected.Ssid -and $Obs.Connected.Auth -ne 'Open') {
        $ssid = $Obs.Connected.Ssid
        if (-not $B.Wifi.ContainsKey($ssid)) { $B.Wifi[$ssid] = @{ Auth = $Obs.Connected.Auth; Bssids = @() } }
        $w = $B.Wifi[$ssid]
        foreach ($n2 in @($Obs.Scan)) { if ($n2 -and $n2.Ssid -eq $ssid -and $n2.Auth -ne 'Open' -and (Test-SameAuthFamily $n2.Auth $w.Auth) -and @($w.Bssids) -notcontains $n2.Bssid) { $w.Bssids = @($w.Bssids) + $n2.Bssid } }
        if ($Obs.Connected.Bssid -and @($w.Bssids) -notcontains $Obs.Connected.Bssid) { $w.Bssids = @($w.Bssids) + $Obs.Connected.Bssid }
    }
    foreach ($c in @($Obs.Roots)) { if ($c -and $c.Subject -notmatch $KnownBadRootPattern -and @($B.Roots) -notcontains $c.Thumbprint) { $B.Roots = @($B.Roots) + $c.Thumbprint } }
    foreach ($a in @($Obs.Adapters)) { if ($a -and @($B.Adapters) -notcontains $a.Name) { $B.Adapters = @($B.Adapters) + $a.Name } }
    return $B
}

function Get-SpyBaselinePath { Join-Path $env:LOCALAPPDATA 'PC Security Toolkit\spy-baseline.json' }

function ConvertTo-Hashtable($o) {
    if ($null -eq $o) { return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) { $h = @{}; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-Hashtable $p.Value }; return $h }
    if ($o -is [array]) { return @($o | ForEach-Object { ConvertTo-Hashtable $_ }) }
    return $o
}

function Import-SpyBaseline([string]$Path = (Get-SpyBaselinePath)) {
    $b = New-SpyBaseline
    if (Test-Path -LiteralPath $Path) {
        try {
            $h = ConvertTo-Hashtable (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json)
            foreach ($k in 'Networks', 'Wifi') { if ($h[$k] -is [hashtable]) { $b[$k] = $h[$k] } }
            foreach ($k in 'Roots', 'Adapters') { if ($h[$k]) { $b[$k] = @($h[$k]) } }
            if ($h.FirstSeen) { $b.FirstSeen = $h.FirstSeen }
            foreach ($n in $b.Networks.Values) { $n.GatewayMacs = @($n.GatewayMacs); $n.Dns = @($n.Dns) }
            foreach ($w in $b.Wifi.Values) { $w.Bssids = @($w.Bssids) }
        } catch { }
    }
    return $b
}

function Save-SpyBaseline([hashtable]$B, [string]$Path = (Get-SpyBaselinePath)) {
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $B | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
}

# ------------------------------------------------------------------------------
# Readers (read-only, no admin)
# ------------------------------------------------------------------------------
function Get-WifiInterface { ConvertFrom-NetshInterface @(netsh wlan show interfaces 2>$null) }
function Get-WifiScan { ConvertFrom-NetshScan @(netsh wlan show networks mode=bssid 2>$null) }

function Get-WifiProfiles {
    $names = @(netsh wlan show profiles 2>$null | ForEach-Object { if ($_ -match 'All User Profile\s*:\s*(.+)$') { $Matches[1].Trim() } })
    $out = @()
    foreach ($n in $names) {
        $p = ConvertFrom-NetshProfile @(netsh wlan show profile name="$n" 2>$null)
        if (-not $p.Ssid) { $p.Ssid = $n }
        $out += $p
    }
    return $out
}

function Get-GatewayNeighbors([int]$InterfaceIndex) {
    @(Get-NetNeighbor -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { [string]$_.State -notin @('Unreachable', 'Incomplete') } |
        ForEach-Object { [pscustomobject]@{ Ip = [string]$_.IPAddress; Mac = [string]$_.LinkLayerAddress } })
}

function Get-RootCertificates {
    $policy = @{}
    foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates', 'HKCU:\SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates',
                   'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates') {
        foreach ($c in @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue)) { $policy[$c.PSChildName.ToUpperInvariant()] = $true }
    }
    $ms = @{}
    foreach ($c in @(Get-ChildItem Cert:\LocalMachine\AuthRoot -ErrorAction SilentlyContinue)) { $ms[$c.Thumbprint] = $true }
    $seen = @{}; $out = @()
    foreach ($store in 'Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root') {
        foreach ($c in @(Get-ChildItem $store -ErrorAction SilentlyContinue)) {
            if ($seen.ContainsKey($c.Thumbprint)) { continue }
            $seen[$c.Thumbprint] = $true
            $out += [pscustomobject]@{ Thumbprint = $c.Thumbprint; Subject = $c.Subject; ByPolicy = $policy.ContainsKey($c.Thumbprint); ByMicrosoft = $ms.ContainsKey($c.Thumbprint) }
        }
    }
    return $out
}

function Get-DnsServers([int]$InterfaceIndex) {
    @((Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ })
}

function Get-AdapterList {
    @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Description = $_.InterfaceDescription; Virtual = [bool]$_.Virtual; Up = ([string]$_.Status -eq 'Up') } })
}

# ------------------------------------------------------------------------------
# One full look. Returns @{ Label; WifiStatus; Findings = @( @{ Kind Severity Title Why Fix Data Learning } ) }
# and saves the updated baseline. -SkipProfiles skips the slower saved-network check.
# ------------------------------------------------------------------------------
function Invoke-SpyCheck([hashtable]$Baseline, [switch]$SkipProfiles, [string]$BaselinePath = (Get-SpyBaselinePath)) {
    $now = Get-Date
    $firstLook = -not $Baseline.FirstSeen
    $id = Get-CurrentNetworkIdentity
    $label = 'Public'
    if ($id -and (Get-Command Resolve-NetworkLabel -ErrorAction SilentlyContinue)) { $label = Resolve-NetworkLabel $id.Key (Import-NetworkLabels) $id.Category }
    $netKey = if ($id) { Get-SpyNetworkKey $id.ProfileName $id.GatewayIp } else { $null }
    $netBase = if ($netKey -and $Baseline.Networks.ContainsKey($netKey)) { $Baseline.Networks[$netKey] } else { $null }
    $learning = Test-SpyLearning $netBase $now

    $wifi = Get-WifiInterface
    $scan = Get-WifiScan
    $profiles = if ($SkipProfiles) { @() } else { @(Get-WifiProfiles) }
    $neighbors = if ($id) { @(Get-GatewayNeighbors $id.InterfaceIndex) } else { @() }
    $roots = @(Get-RootCertificates)
    $dns = if ($id) { @(Get-DnsServers $id.InterfaceIndex) } else { @() }
    $adapters = @(Get-AdapterList)
    $vpn = Test-VpnUp $adapters

    $raw = @()
    $raw += Find-EvilTwin $scan.Networks $wifi $Baseline.Wifi $profiles
    $raw += Find-RiskySavedNetworks $profiles
    if ($id) {
        $knownMacs = if ($netBase) { @($netBase.GatewayMacs) } else { @() }
        $raw += Find-GatewaySpoof $neighbors $id.GatewayIp $knownMacs
        $knownDns = if ($netBase) { @($netBase.Dns) } else { @() }
        $raw += Find-DnsChange $dns $knownDns $vpn
    }
    $raw += Find-RootCertChanges $roots @($Baseline.Roots) $firstLook
    $raw += Find-NewAdapters $adapters @($Baseline.Adapters) $firstLook
    $merged = @(Merge-SpyFindings $raw $learning)

    $gwMac = if ($id) { $id.GatewayMac } else { $null }
    $obs = @{ GatewayMac = $gwMac; ArpDuplicate = [bool](@($raw | Where-Object Kind -eq 'ArpDuplicate').Count); Dns = $dns; VpnUp = $vpn
              Connected = $wifi; Scan = $scan.Networks; Roots = $roots; Adapters = $adapters }
    [void](Update-SpyBaseline $Baseline $netKey $obs $now)
    try { Save-SpyBaseline $Baseline $BaselinePath } catch { }

    $findings = @(foreach ($f in $merged) {
        $t = Get-SpyFindingText $f $label
        [pscustomobject]@{ Kind = $f.Kind; Severity = $f.Severity; Title = $t.Title; Why = $t.Why; Fix = $t.Fix; Data = $f.Data; Learning = $f.Learning }
    })
    return [pscustomobject]@{ Label = $label; Network = $(if ($id) { $id.ProfileName } else { $null }); Learning = $learning; WifiStatus = $scan.Status; VpnUp = $vpn; Findings = $findings }
}
