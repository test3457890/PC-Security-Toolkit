<#
  Home Network Reader.ps1 - the parts of Home Network that read Windows and the home network.
  No parameters, so Watch Mode can dot-source it. Every reader checks the network label first:
  nothing here runs on a School, Work or Public network.
#>
$HnEngine = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $HnEngine 'Home Network Library.ps1')
. (Join-Path $HnEngine 'Network Label Library.ps1')

function Get-HomeStorePath { Join-Path $env:LOCALAPPDATA 'PC Security Toolkit\home-devices.json' }

function Import-HomeStore([string]$Path) {
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        try { $h = ConvertTo-HomeHashtable (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json); if ($h -and $h.Networks) { return $h } } catch { }
    }
    return (New-HomeStore)
}

function Save-HomeStore([hashtable]$Store, [string]$Path) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    $tmp = "$Path.tmp"
    $Store | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $tmp -Encoding utf8
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

$script:HnOui = $null
function Get-HomeOuiTable {
    if ($null -ne $script:HnOui) { return $script:HnOui }
    $script:HnOui = @{}
    $f = Join-Path (Split-Path -Parent $HnEngine) 'Tools\MacVendors\oui.tsv'
    if (Test-Path -LiteralPath $f) {
        foreach ($l in [IO.File]::ReadLines($f)) { $i = $l.IndexOf("`t"); if ($i -gt 0) { $script:HnOui[$l.Substring(0, $i)] = $l.Substring($i + 1) } }
    }
    return $script:HnOui
}

# The current network, its label and this PC's IPv4 address on it.
function Get-HomeContext {
    $id = Get-CurrentNetworkIdentity
    if (-not $id) { return @{ Ok = $false; Why = 'This PC is not connected to a network with a router.' } }
    $label = Resolve-NetworkLabel $id.Key (Import-NetworkLabels) $id.Category
    $allowed = Test-HomeScanAllowed $label
    if (-not $allowed.Ok) { return @{ Ok = $false; Why = $allowed.Why; Label = $label; Id = $id } }
    $addr = Get-NetIPAddress -InterfaceIndex $id.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
    if (-not $addr) { return @{ Ok = $false; Why = 'This PC has no IPv4 address on the home network.'; Label = $label; Id = $id } }
    return @{ Ok = $true; Why = ''; Label = $label; Id = $id; Ip = $addr.IPAddress; Prefix = [int]$addr.PrefixLength; NetKey = $id.Key; Network = $id.ProfileName }
}

# One light pass: ping every address once (500 ms, 16 at a time). Fills Windows' neighbour table.
function Invoke-HomeSweep($Ctx) {
    $t = Get-ScanTargets $Ctx.Ip $Ctx.Prefix
    if (-not $t.Ok) { return $t }
    $targets = @($t.Targets)
    for ($i = 0; $i -lt $targets.Count; $i += 16) {
        $tasks = @(foreach ($ip in $targets[$i..([Math]::Min($i + 15, $targets.Count - 1))]) { (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($ip, 500) })
        try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$tasks, 2000) } catch { }
        Start-Sleep -Milliseconds 100
    }
    return @{ Ok = $true; Why = ''; Count = $targets.Count }
}

# One SSDP question ("who is a UPnP device?") and 2 seconds of listening. Returns ip -> SERVER text.
function Get-HomeSsdp([string]$LocalIp) {
    $out = @{}
    $u = $null
    try {
        $u = New-Object System.Net.Sockets.UdpClient (New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($LocalIp)), 0)
        $u.Client.ReceiveTimeout = 500
        $msg = [Text.Encoding]::ASCII.GetBytes("M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 1`r`nST: upnp:rootdevice`r`n`r`n")
        [void]$u.Send($msg, $msg.Length, '239.255.255.250', 1900)
        $end = (Get-Date).AddSeconds(2)
        while ((Get-Date) -lt $end) {
            try {
                $ep = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any), 0
                $bytes = $u.Receive([ref]$ep)
                $r = ConvertFrom-SsdpReply ([Text.Encoding]::ASCII.GetString($bytes, 0, [Math]::Min($bytes.Length, 2048)))
                if ($r.Server -and -not $out.ContainsKey($ep.Address.ToString())) { $out[$ep.Address.ToString()] = $r.Server }
            } catch { }
        }
    } catch { } finally { if ($u) { $u.Close() } }
    return $out
}

# Read the neighbour table and describe each device. $Known: MAC keys already named (no lookup needed).
function Get-HomeObservations($Ctx, [hashtable]$Known, [hashtable]$Ssdp) {
    $nb = @(Get-NetNeighbor -InterfaceIndex $Ctx.Id.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $sel = @(Select-HomeNeighbors $nb $Ctx.Ip $Ctx.Prefix)
    $oui = Get-HomeOuiTable
    $out = @()
    $sel = @($sel | Select-Object -First 128)
    # Ask for every unknown name at once, then wait at most 2 seconds in total.
    $ask = @{}
    foreach ($d in $sel) { if (-not ($Known -and $Known.ContainsKey($d.MacKey) -and $Known[$d.MacKey])) { try { $ask[$d.Ip] = [System.Net.Dns]::GetHostEntryAsync($d.Ip) } catch { } } }
    if ($ask.Count) { try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($ask.Values), 2000) } catch { } }
    foreach ($d in $sel) {
        $hn = ''
        if ($Known -and $Known.ContainsKey($d.MacKey) -and $Known[$d.MacKey]) { $hn = $Known[$d.MacKey] }
        elseif ($ask.ContainsKey($d.Ip)) { $tk = $ask[$d.Ip]; if ($tk.Status -eq 'RanToCompletion' -and $tk.Result.HostName -and $tk.Result.HostName -ne $d.Ip) { $hn = $tk.Result.HostName -replace '\.(home|lan|local|localdomain)$', '' } }
        $vendor = Find-MacVendor $d.Mac $oui
        $ss = if ($Ssdp -and $Ssdp.ContainsKey($d.Ip)) { $Ssdp[$d.Ip] } else { '' }
        $out += [pscustomobject]@{ Ip = $d.Ip; Mac = $d.Mac; MacKey = $d.MacKey; HostName = $hn; Vendor = $vendor
                                   Kind = (Get-DeviceKind $hn $vendor $ss ($d.Ip -eq $Ctx.Id.GatewayIp)) }
    }
    return $out
}

# Used by Watch Mode once a minute: passive only (no ping, no SSDP), names looked up for new devices only.
function Invoke-HomeWatchPass([string]$Path = (Get-HomeStorePath)) {
    $ctx = Get-HomeContext
    if (-not $ctx.Ok) { return @{ Ok = $false; Why = $ctx.Why; Findings = @() } }
    $store = Import-HomeStore $Path
    $net = Get-HomeNetwork $store $ctx.NetKey (Get-Date)
    $known = @{}; foreach ($k in $net.Devices.Keys) { $known[$k] = [string]$net.Devices[$k].HostName; if (-not $known[$k]) { $known[$k] = ' ' } }
    $obs = @(Get-HomeObservations $ctx $known $null | ForEach-Object { if ($_.HostName -eq ' ') { $_.HostName = '' }; $_ })
    $f = @(Update-HomeDevices $store $ctx.NetKey $obs (Get-Date))
    Save-HomeStore $store $Path
    return @{ Ok = $true; Why = ''; Findings = $f; Network = $ctx.Network; Count = $obs.Count }
}
