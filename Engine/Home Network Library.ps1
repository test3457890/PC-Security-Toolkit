<#
  Home Network Library.ps1 - pure logic for Home Network (Master Build Plan, Phase 3).
  No side effects: no network, no files. Engine\Home Network.ps1 does the reading.

  Home Network shows the devices on a network the user labelled Home and notices new ones.
  It never runs on School, Work or Public networks, never scans ports, never tries
  passwords and never sends anything to a device beyond one light "are you there?" pass
  when the user presses Scan.
#>

$script:HomeLearningDays = 7
$script:RandomMacText = 'Private address (phone or tablet with privacy on)'

# ------------------------------------------------------------------------------ MAC addresses
function ConvertTo-HomeMacKey([string]$Mac) { return ([string]$Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() }

function Format-HomeMac([string]$Mac) {
    $k = ConvertTo-HomeMacKey $Mac
    if ($k.Length -ne 12) { return $Mac }
    return (($k -split '(..)' | Where-Object { $_ }) -join ':')
}

# Locally administered (bit 2 of the first byte): phones, tablets and Windows use these for privacy.
function Test-RandomMac([string]$Mac) {
    $k = ConvertTo-HomeMacKey $Mac
    if ($k.Length -ne 12) { return $false }
    return ($k[1] -in '2', '6', 'A', 'E')
}

function Test-UnicastMac([string]$Mac) {
    $k = ConvertTo-HomeMacKey $Mac
    if ($k.Length -ne 12) { return $false }
    if ($k -eq '000000000000' -or $k -eq 'FFFFFFFFFFFF') { return $false }
    if ($k.StartsWith('01005E') -or $k.StartsWith('3333')) { return $false }           # IPv4 / IPv6 multicast
    return (([Convert]::ToInt32($k.Substring(0, 2), 16) -band 1) -eq 0)                 # group bit
}

# ------------------------------------------------------------------------------ makers (offline IEEE list)
# Lines of the IEEE oui.csv: Registry,Assignment,Organization Name,Organization Address
function ConvertFrom-OuiCsv([string[]]$Lines) {
    $t = @{}
    foreach ($l in @($Lines)) {
        if ($l -notmatch '^(MA-L|MA-M|MA-S),([0-9A-Fa-f]{6,9}),("([^"]*)"|([^,]*))') { continue }
        $name = if ($Matches[4]) { $Matches[4] } else { $Matches[5] }
        $name = ($name -replace '\s+', ' ').Trim()
        if ($name) { $t[$Matches[2].ToUpperInvariant()] = $name }
    }
    return $t
}

# Longest match first: MA-S (9 hex), MA-M (7 hex), MA-L (6 hex).
function Find-MacVendor([string]$Mac, [hashtable]$Table) {
    if (Test-RandomMac $Mac) { return $script:RandomMacText }
    $k = ConvertTo-HomeMacKey $Mac
    if ($Table -and $k.Length -eq 12) { foreach ($n in 9, 7, 6) { $p = $k.Substring(0, $n); if ($Table.ContainsKey($p)) { return $Table[$p] } } }
    return 'Unknown maker'
}

# A rough, honest guess from what the device itself says. Never used to make a decision.
function Get-DeviceKind([string]$Name, [string]$Vendor, [string]$Ssdp, [bool]$IsGateway) {
    if ($IsGateway) { return 'Router' }
    if ($Vendor -eq $script:RandomMacText -and -not $Name -and -not $Ssdp) { return 'Phone, tablet or laptop' }
    $all = "$Name $Vendor $Ssdp"
    switch -Regex ($all) {
        '(?i)printer|laserjet|officejet|deskjet|envy|epson|brother|canon|lexmark|xerox|kyocera' { return 'Printer' }
        '(?i)camera|ipcam|wyze|arlo|reolink|hikvision|dahua|ring|blink|nest ?cam' { return 'Camera' }
        '(?i)iphone|android|pixel|galaxy|phone|ipad|tablet' { return 'Phone or tablet' }
        '(?i)roku|chromecast|fire ?tv|apple ?tv|smart ?tv|bravia|vizio|webos|tizen|mediarenderer|dial|tv\b' { return 'TV or streamer' }
        '(?i)xbox|playstation|nintendo|switch' { return 'Game console' }
        '(?i)echo|alexa|google ?home|nest|sonos|homepod|speaker' { return 'Speaker or assistant' }
        '(?i)desktop|laptop|macbook|imac|pc\b|-pc|windows|workstation' { return 'Computer' }
        '(?i)netgear|tp-?link|linksys|asus|eero|ubiquiti|orbi|deco|mesh|extender|router|access point|gateway' { return 'Network equipment' }
    }
    if ($Vendor -eq $script:RandomMacText) { return 'Phone, tablet or laptop' }
    return 'Unknown'
}

# ------------------------------------------------------------------------------ neighbour table and subnet
function ConvertTo-IPv4Number([string]$Ip) { $p = $Ip.Split('.'); return ([uint32]$p[0] -shl 24) + ([uint32]$p[1] -shl 16) + ([uint32]$p[2] -shl 8) + [uint32]$p[3] }
function ConvertFrom-IPv4Number([uint32]$N) { return '{0}.{1}.{2}.{3}' -f (($N -shr 24) -band 255), (($N -shr 16) -band 255), (($N -shr 8) -band 255), ($N -band 255) }
# Network and broadcast numbers of OwnIp/PrefixLength (plain arithmetic: PowerShell 5.1 reads 0xFFFFFFFF as -1).
function Get-IPv4Range([string]$OwnIp, [int]$PrefixLength) {
    $size = [uint64][Math]::Pow(2, 32 - $PrefixLength)
    $n = [uint64](ConvertTo-IPv4Number $OwnIp)
    $net = $n - ($n % $size)
    return @{ Network = $net; Broadcast = $net + $size - 1 }
}

function Test-IPv4([string]$Ip) { return ($Ip -match '^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$') }

# $Neighbors: @{ IPAddress; LinkLayerAddress; State } (Get-NetNeighbor shape).
# Keeps real devices on this subnet: IPv4, unicast MAC, not this PC, not broadcast/multicast.
function Select-HomeNeighbors([object[]]$Neighbors, [string]$OwnIp, [int]$PrefixLength) {
    $out = @(); $seen = @{}
    if (-not (Test-IPv4 $OwnIp) -or $PrefixLength -lt 1 -or $PrefixLength -gt 30) { return $out }
    $r = Get-IPv4Range $OwnIp $PrefixLength; $net = $r.Network; $bcast = $r.Broadcast

    foreach ($n in @($Neighbors)) {
        if (-not $n) { continue }
        $ip = [string]$n.IPAddress
        if (-not (Test-IPv4 $ip) -or $ip -eq $OwnIp) { continue }
        if ([string]$n.State -notin 'Reachable', 'Stale', 'Delay', 'Probe', 'Permanent') { continue }
        if (-not (Test-UnicastMac $n.LinkLayerAddress)) { continue }
        $num = ConvertTo-IPv4Number $ip
        if ($num -le $net -or $num -ge $bcast) { continue }
        $k = ConvertTo-HomeMacKey $n.LinkLayerAddress
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $out += [pscustomobject]@{ Ip = $ip; Mac = Format-HomeMac $n.LinkLayerAddress; MacKey = $k; State = [string]$n.State }
    }
    return $out
}

# The Scan button: one light pass over the home subnet. Only /24 or smaller.
function Get-ScanTargets([string]$OwnIp, [int]$PrefixLength) {
    if (-not (Test-IPv4 $OwnIp)) { return @{ Ok = $false; Why = 'This PC has no home network address.'; Targets = @() } }
    if ($PrefixLength -lt 24) { return @{ Ok = $false; Why = "This network is too big to scan (/$PrefixLength; only /24 or smaller). Home networks are usually /24."; Targets = @() } }
    if ($PrefixLength -gt 30) { return @{ Ok = $false; Why = 'This network has no other devices to find.'; Targets = @() } }
    $r = Get-IPv4Range $OwnIp $PrefixLength; $net = $r.Network; $bcast = $r.Broadcast

    $own = ConvertTo-IPv4Number $OwnIp
    $t = @(for ($n = $net + 1; $n -lt $bcast; $n++) { if ($n -ne $own) { ConvertFrom-IPv4Number ([uint32]$n) } })
    return @{ Ok = $true; Why = ''; Targets = $t }
}

# Every scan must pass this. The refusal is here, in the code, not only in a menu.
function Test-HomeScanAllowed([string]$Label) {
    if ($Label -eq 'Home') { return @{ Ok = $true; Why = '' } }
    $l = if ($Label) { $Label } else { 'Public' }
    return @{ Ok = $false; Why = "This network is labelled $l. Home Network only looks at other devices on a network you labelled Home. On school, work and public networks other people's devices are not yours to look at. If this is your home, label it Home first (WATCH MODE Windows.bat, option 7, or the shield icon > This network is...)." }
}

# ------------------------------------------------------------------------------ SSDP replies
# One M-SEARCH reply (HTTP-like headers) -> what the device says about itself.
function ConvertFrom-SsdpReply([string]$Text) {
    $h = @{}
    foreach ($l in ($Text -split "`r?`n")) { if ($l -match '^([A-Za-z0-9-]+):\s*(.*)$') { $h[$Matches[1].ToUpperInvariant()] = $Matches[2].Trim() } }
    return [pscustomobject]@{ Server = [string]$h['SERVER']; St = [string]$h['ST']; Location = [string]$h['LOCATION'] }
}

# ------------------------------------------------------------------------------ known devices store
function New-HomeStore { return @{ Version = 1; Networks = @{} } }

function Get-HomeNetwork([hashtable]$Store, [string]$NetKey, [datetime]$Now) {
    if (-not $Store.Networks.ContainsKey($NetKey)) { $Store.Networks[$NetKey] = @{ FirstSeen = $Now.ToString('s'); Devices = @{} } }
    return $Store.Networks[$NetKey]
}

function Test-HomeLearning($Network, [datetime]$Now) {
    try { $first = [datetime]$Network.FirstSeen } catch { return $true }
    return (($Now - $first).TotalDays -lt $script:HomeLearningDays)
}

# The device a MAC belongs to (following merges).
function Resolve-HomeDeviceKey([hashtable]$Devices, [string]$MacKey) {
    $k = $MacKey; $hops = 0
    while ($Devices.ContainsKey($k) -and $Devices[$k].MergedInto -and $hops -lt 10) { $k = $Devices[$k].MergedInto; $hops++ }
    return $k
}

# $Observed: @{ Ip; Mac; MacKey; HostName; Vendor; Kind }. Returns findings for new devices.
function Update-HomeDevices([hashtable]$Store, [string]$NetKey, [object[]]$Observed, [datetime]$Now) {
    $net = Get-HomeNetwork $Store $NetKey $Now
    $learning = Test-HomeLearning $net $Now
    $findings = @()
    foreach ($o in @($Observed)) {
        if (-not $o -or -not $o.MacKey) { continue }
        $key = Resolve-HomeDeviceKey $net.Devices $o.MacKey
        if ($net.Devices.ContainsKey($key)) {
            $d = $net.Devices[$key]
            $d.LastSeen = $Now.ToString('s'); $d.Ip = $o.Ip
            if ($o.HostName) { $d.HostName = $o.HostName }
            if ($o.Kind -and $o.Kind -ne 'Unknown') { $d.Kind = $o.Kind }
            continue
        }
        $sameName = $null
        if ($o.HostName -and (Test-RandomMac $o.Mac)) {
            $sameName = @($net.Devices.Values | Where-Object { -not $_.MergedInto -and ($_.HostName -eq $o.HostName -or $_.Name -eq $o.HostName) } | Select-Object -First 1)[0]
        }
        $net.Devices[$o.MacKey] = @{ Mac = $o.Mac; Ip = $o.Ip; HostName = $o.HostName; Vendor = $o.Vendor; Kind = $o.Kind; Name = ''
                                     FirstSeen = $Now.ToString('s'); LastSeen = $Now.ToString('s'); MergedInto = '' }
        $label = if ($o.HostName) { $o.HostName } else { "$($o.Vendor) device" }
        if ($sameName) {
            $who = if ($sameName.Name) { $sameName.Name } else { $sameName.HostName }
            $findings += [pscustomobject]@{ Kind = 'NewPrivateAddress'; Severity = 'Info'; Mac = $o.Mac; Ip = $o.Ip; SuggestMergeInto = $sameName.Mac
                                            Title = "'$who' is back with a new private address"; Why = 'Phones change their private address now and then. You can merge the two entries.'; Fix = '' }
        } elseif ($learning) {
            $findings += [pscustomobject]@{ Kind = 'LearnedDevice'; Severity = 'Info'; Mac = $o.Mac; Ip = $o.Ip; SuggestMergeInto = ''
                                            Title = "Learning your home: $label ($($o.Ip))"; Why = 'During the first week every device is recorded quietly.'; Fix = '' }
        } else {
            $findings += [pscustomobject]@{ Kind = 'NewDevice'; Severity = 'Medium'; Mac = $o.Mac; Ip = $o.Ip; SuggestMergeInto = ''
                                            Title = "New device joined your home network: $label ($($o.Ip))"
                                            Why = "Maker: $($o.Vendor). Type: $($o.Kind). It has not been seen on this network before."
                                            Fix = 'If you know it (a guest, a new gadget), give it a name. If not, change your Wi-Fi password and check your router''s device list.' }
        }
    }
    return $findings
}

function Set-HomeDeviceName([hashtable]$Store, [string]$NetKey, [string]$Mac, [string]$Name) {
    if (-not $Store.Networks.ContainsKey($NetKey)) { return @{ Ok = $false; Why = 'This network has no devices yet.' } }
    $devs = $Store.Networks[$NetKey].Devices
    $k = Resolve-HomeDeviceKey $devs (ConvertTo-HomeMacKey $Mac)
    if (-not $devs.ContainsKey($k)) { return @{ Ok = $false; Why = 'No device with that address.' } }
    $n = ([string]$Name).Trim()
    if ($n.Length -gt 60 -or $n -match '[\x00-\x1F]') { return @{ Ok = $false; Why = 'Use a short name (60 letters at most).' } }
    $devs[$k].Name = $n
    return @{ Ok = $true; Why = '' }
}

# "Same phone, new private address": From's later sightings count as Into.
function Merge-HomeDevice([hashtable]$Store, [string]$NetKey, [string]$FromMac, [string]$IntoMac) {
    if (-not $Store.Networks.ContainsKey($NetKey)) { return @{ Ok = $false; Why = 'This network has no devices yet.' } }
    $devs = $Store.Networks[$NetKey].Devices
    $f = ConvertTo-HomeMacKey $FromMac
    $i = Resolve-HomeDeviceKey $devs (ConvertTo-HomeMacKey $IntoMac)
    if (-not $devs.ContainsKey($f) -or -not $devs.ContainsKey($i)) { return @{ Ok = $false; Why = 'Both devices must be in the list.' } }
    if ((Resolve-HomeDeviceKey $devs $f) -eq $i) { return @{ Ok = $false; Why = 'Those are already the same device.' } }
    $devs[$f].MergedInto = $i
    if ([datetime]$devs[$f].LastSeen -gt [datetime]$devs[$i].LastSeen) { $devs[$i].LastSeen = $devs[$f].LastSeen; $devs[$i].Ip = $devs[$f].Ip }
    return @{ Ok = $true; Why = '' }
}

# The list a person (or an AI helper) reads: merged entries folded in, newest first.
function Get-HomeDeviceList([hashtable]$Store, [string]$NetKey) {
    if (-not $Store.Networks.ContainsKey($NetKey)) { return @() }
    $devs = $Store.Networks[$NetKey].Devices
    return @($devs.Keys | Where-Object { -not $devs[$_].MergedInto } | ForEach-Object {
        $d = $devs[$_]
        [pscustomobject]@{
            Name = $(if ($d.Name) { $d.Name } elseif ($d.HostName) { $d.HostName } else { '' })
            Ip = $d.Ip; Mac = $d.Mac; Maker = $d.Vendor; Type = $d.Kind
            FirstSeen = $d.FirstSeen; LastSeen = $d.LastSeen
            AlsoKnownAs = @($devs.Keys | Where-Object { $devs[$_].MergedInto -and (Resolve-HomeDeviceKey $devs $_) -eq (Resolve-HomeDeviceKey $devs (ConvertTo-HomeMacKey $d.Mac)) } | ForEach-Object { $devs[$_].Mac })
        } } | Sort-Object LastSeen -Descending)
}

function Get-HomeSummary([hashtable]$Store, [string]$NetKey, [string]$Network, [datetime]$Now) {
    $list = @(Get-HomeDeviceList $Store $NetKey)
    $net = if ($Store.Networks.ContainsKey($NetKey)) { $Store.Networks[$NetKey] } else { $null }
    return [ordered]@{
        Network = $Network; Devices = $list.Count
        LearningWeek = $(if ($net) { Test-HomeLearning $net $Now } else { $true })
        SeenToday = @($list | Where-Object { $_.LastSeen -and ([datetime]$_.LastSeen).Date -eq $Now.Date }).Count
        List = @($list | ForEach-Object { "$(if ($_.Name) { $_.Name } else { '(no name)' }) | $($_.Type) | $($_.Maker) | $($_.Ip) | $($_.Mac)" })
    }
}

# Store file helpers (JSON round trip into hashtables).
function ConvertTo-HomeHashtable($o) {
    if ($null -eq $o) { return $null }
    if ($o -is [System.Management.Automation.PSCustomObject]) { $h = @{}; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-HomeHashtable $p.Value }; return $h }
    if ($o -is [System.Collections.IEnumerable] -and $o -isnot [string]) { return @($o | ForEach-Object { ConvertTo-HomeHashtable $_ }) }
    return $o
}
