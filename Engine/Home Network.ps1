<#
  Home Network.ps1 - which devices are on my home network? (Master Build Plan, Phase 3)

  Runs ONLY on a network you labelled Home. On School, Work and Public networks it refuses.

    (default)        list the devices Windows already knows about (its neighbour table)
    -Scan            one light "are you there?" pass over the home subnet first (ping, /24 or smaller),
                     plus one SSDP question that TVs, printers and routers answer
    -Json            print a short summary for AI helpers
    -Name MAC TEXT   give a device a name ("Mom's iPhone")
    -Merge MAC -Into MAC   same phone, new private address: count them as one device
    -LibraryOnly     load the functions (Watch Mode uses them) and do nothing

  It never scans ports, never tries passwords, never logs in to anything and never uploads.
  Maker names come from the offline IEEE list (Tools\Get MAC Vendor Data.ps1).
#>
param(
    [switch]$Scan,
    [switch]$Json,
    [string]$Name = '',
    [string]$Text = '',
    [string]$Merge = '',
    [string]$Into = '',
    [string]$StorePath = '',
    [switch]$LibraryOnly
)

$HnEngine = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $HnEngine 'Home Network Reader.ps1')

if ($LibraryOnly) { return }   # kept for older callers; Watch Mode dot-sources Home Network Reader.ps1

# ------------------------------------------------------------------------------ command line
if (-not $StorePath) { $StorePath = Get-HomeStorePath }
$ctx = Get-HomeContext
if (-not $ctx.Ok) {
    if ($Json) { @{ Ok = $false; Why = $ctx.Why; Label = $ctx.Label } | ConvertTo-Json; exit 2 }
    Write-Host $ctx.Why -ForegroundColor Yellow; exit 2
}
$store = Import-HomeStore $StorePath

if ($Name) {
    $r = Set-HomeDeviceName $store $ctx.NetKey $Name $Text
    if ($r.Ok) { Save-HomeStore $store $StorePath; Write-Host "Named $Name '$Text'." -ForegroundColor Green } else { Write-Host $r.Why -ForegroundColor Yellow }
    return
}
if ($Merge) {
    $r = Merge-HomeDevice $store $ctx.NetKey $Merge $Into
    if ($r.Ok) { Save-HomeStore $store $StorePath; Write-Host "$Merge now counts as the same device as $Into." -ForegroundColor Green } else { Write-Host $r.Why -ForegroundColor Yellow }
    return
}

$ssdp = $null
if ($Scan) {
    if (-not $Json) { Write-Host "Looking for devices on $($ctx.Network) ($($ctx.Ip)/$($ctx.Prefix))... about 30 seconds." -ForegroundColor Cyan }
    $sw = Invoke-HomeSweep $ctx
    if (-not $sw.Ok) { if (-not $Json) { Write-Host $sw.Why -ForegroundColor Yellow } }
    $ssdp = Get-HomeSsdp $ctx.Ip
}
$net = Get-HomeNetwork $store $ctx.NetKey (Get-Date)
$known = @{}; foreach ($k in $net.Devices.Keys) { if ($net.Devices[$k].HostName) { $known[$k] = [string]$net.Devices[$k].HostName } }
$obs = @(Get-HomeObservations $ctx $known $ssdp)
$findings = @(Update-HomeDevices $store $ctx.NetKey $obs (Get-Date))
Save-HomeStore $store $StorePath

if ($Json) {
    $s = Get-HomeSummary $store $ctx.NetKey $ctx.Network (Get-Date)
    $s.New = @($findings | Where-Object Severity -ne 'Info' | ForEach-Object Title)
    $s | ConvertTo-Json -Depth 4; return
}
$now = @{}; foreach ($o in $obs) { $now[$o.MacKey] = $true }
Write-Host ''
Write-Host "== Devices on $($ctx.Network) (Home) ==" -ForegroundColor Cyan
if (-not (Get-HomeOuiTable).Count) { Write-Host '  (No maker list yet: run Tools\Get MAC Vendor Data.ps1 to see who made each device.)' -ForegroundColor DarkGray }
foreach ($d in Get-HomeDeviceList $store $ctx.NetKey) {
    $here = $now.ContainsKey((ConvertTo-HomeMacKey $d.Mac)) -or @($d.AlsoKnownAs | Where-Object { $now.ContainsKey((ConvertTo-HomeMacKey $_)) }).Count
    $c = if ($here) { 'White' } else { 'DarkGray' }
    Write-Host ("  {0,-24} {1,-22} {2,-15} {3}  {4}" -f $(if ($d.Name) { $d.Name } else { '(no name)' }), $d.Type, $d.Ip, $d.Mac, $d.Maker) -ForegroundColor $c
}
Write-Host '  (grey = not seen right now)' -ForegroundColor DarkGray
if ($findings | Where-Object Severity -ne 'Info') { Write-Host ''; foreach ($f in $findings | Where-Object Severity -ne 'Info') { Write-Host "  [$($f.Severity)] $($f.Title)" -ForegroundColor Yellow; Write-Host "      $($f.Fix)" -ForegroundColor DarkGray } }
if (Test-HomeLearning $net (Get-Date)) { Write-Host "`n  Learning week: new devices are recorded quietly until $(([datetime]$net.FirstSeen).AddDays(7).ToString('d'))." -ForegroundColor DarkGray }
