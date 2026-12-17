<#
  Network Label Library.ps1 - which kind of network is this PC on: Home, School, Work or Public?
  Shared by every phase in Docs\Master Build Plan.md. Dot-source it.

  The user labels each network once. Anything unlabelled is Public. Features that touch
  other devices (device scan, network bait, router checks) run on Home only, and the code
  that runs them must call Test-NetworkFeatureAllowed itself.

  A network is identified by its Windows profile name (usually the Wi-Fi name) plus the
  gateway's MAC address. If someone copies the Wi-Fi name (evil twin) or the gateway MAC
  changes (spoofing), the key no longer matches, so the network falls back to Public. That
  is the safe direction.

  Pure functions (tested in Tests\Network Label Tests.ps1):
    Get-NetworkKey, Resolve-NetworkLabel, Test-NetworkFeatureAllowed
  Reader (read-only):     Get-CurrentNetworkIdentity
  Store (user file only): Get-NetworkLabelStorePath, Import-NetworkLabels, Set-NetworkLabel
#>

$NetworkLabels = @('Home', 'School', 'Work', 'Public')

# Feature -> labels it may run on.
$NetworkFeatureRules = @{
    'WatchPC'     = @('Home', 'School', 'Work', 'Public')
    'SpyCheck'    = @('Home', 'School', 'Work', 'Public')
    'Defend'      = @('Home', 'School', 'Work', 'Public')
    'DeviceScan'  = @('Home')
    'NetworkBait' = @('Home')
    'RouterCheck' = @('Home')
}

function Get-NetworkKey([string]$ProfileName, [string]$GatewayMac) {
    if (-not $ProfileName -or -not $GatewayMac) { return $null }
    $mac = ($GatewayMac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($mac.Length -ne 12 -or $mac -eq '000000000000' -or $mac -eq 'FFFFFFFFFFFF') { return $null }
    return ('{0}|{1}' -f $ProfileName.Trim(), $mac)
}

# $Labels: hashtable key -> label. $Category: Windows NetworkCategory (Public, Private, DomainAuthenticated).
function Resolve-NetworkLabel([string]$Key, [hashtable]$Labels, [string]$Category) {
    $label = 'Public'
    if ($Key -and $Labels -and $Labels.ContainsKey($Key) -and ($NetworkLabels -contains $Labels[$Key])) { $label = $Labels[$Key] }
    # A company domain network is never Home, whatever the label says.
    if ($Category -eq 'DomainAuthenticated' -and $label -eq 'Home') { $label = 'Work' }
    return $label
}

function Test-NetworkFeatureAllowed([string]$Feature, [string]$Label) {
    if (-not $NetworkFeatureRules.ContainsKey($Feature)) { return $false }
    return ($NetworkFeatureRules[$Feature] -contains $Label)
}

# ------------------------------------------------------------------------------
# Reader: read-only look at the current network
# ------------------------------------------------------------------------------
function Get-CurrentNetworkIdentity {
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    if (-not $route) { return $null }
    $connProfile = Get-NetConnectionProfile -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
    $neighbor = Get-NetNeighbor -InterfaceIndex $route.InterfaceIndex -IPAddress $route.NextHop -ErrorAction SilentlyContinue | Select-Object -First 1
    $mac = if ($neighbor) { $neighbor.LinkLayerAddress } else { $null }
    $name = if ($connProfile) { $connProfile.Name } else { $null }
    [pscustomobject]@{
        ProfileName    = $name
        Category       = if ($connProfile) { [string]$connProfile.NetworkCategory } else { 'Public' }
        InterfaceIndex = $route.InterfaceIndex
        GatewayIp      = $route.NextHop
        GatewayMac     = $mac
        Key            = Get-NetworkKey $name $mac
    }
}

# ------------------------------------------------------------------------------
# Store: the user's own labels file (never Program Files, never uploaded)
# ------------------------------------------------------------------------------
function Get-NetworkLabelStorePath {
    Join-Path $env:LOCALAPPDATA 'PC Security Toolkit\network-labels.json'
}

function Import-NetworkLabels([string]$Path = (Get-NetworkLabelStorePath)) {
    $h = @{}
    if (Test-Path -LiteralPath $Path) {
        try {
            $obj = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            foreach ($p in $obj.PSObject.Properties) { $h[$p.Name] = [string]$p.Value }
        } catch { }
    }
    return $h
}

function Set-NetworkLabel([string]$Key, [string]$Label, [string]$Path = (Get-NetworkLabelStorePath)) {
    if (-not $Key) { throw 'This network cannot be identified (no gateway found), so it stays Public.' }
    if ($NetworkLabels -notcontains $Label) { throw "Label must be one of: $($NetworkLabels -join ', ')" }
    $h = Import-NetworkLabels $Path
    $h[$Key] = $Label
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    ([pscustomobject]$h) | ConvertTo-Json | Set-Content -LiteralPath $Path -Encoding UTF8
}
