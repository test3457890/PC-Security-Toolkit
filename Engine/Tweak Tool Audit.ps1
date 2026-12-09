<#
  Tweak Tool Audit.ps1 - finds signs that popular Windows tweak/debloat tools were used, and which
  Windows services were switched off, so a broken PC can be traced back to the change that broke it.

  Covered tools (none are bundled or downloaded by this toolkit):
    Win11Debloat   https://github.com/Raphire/Win11Debloat      (MIT)
    WinUtil        https://github.com/ChrisTitusTech/winutil    (MIT)
    O&O ShutUp10++ https://www.oo-software.com/en/shutup10      (freeware, no redistribution)

  Modes:
    Audit   (default) read-only. Reports tool traces, start-type changes from the System log,
            and network-critical services that are Disabled.
    Launch  -Tool Win11Debloat|WinUtil|ShutUp10. Saves a toolkit recovery snapshot and a Windows
            restore point, then OPENS THE OFFICIAL PAGE in the browser. It never downloads or runs
            the tool. Afterwards run "Network Rescue.ps1 -Mode Check" and restart once to prove
            Wi-Fi still comes back.

  The detection functions live in Network Guard.ps1 so other tools can share them.
#>
param(
    [ValidateSet('Audit','Launch')][string]$Mode = 'Audit',
    [ValidateSet('Win11Debloat','WinUtil','ShutUp10')][string]$Tool,
    [int]$Days = 60,
    [string]$OutDir = ''
)

$TweakEngineDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $TweakEngineDir 'Network Guard.ps1')



# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------
$RootDir = Split-Path -Parent $TweakEngineDir
if (-not $OutDir) { $OutDir = Join-Path $RootDir "Reports\Tweak Tool Audit\$env:COMPUTERNAME" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format 'yyyy-MM-dd HHmmss'

if ($Mode -eq 'Audit') {
    $r = Invoke-TweakAudit $Days
    $json = Join-Path $OutDir "$stamp audit.json"
    $r | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $json -Encoding utf8
    Write-Host "== Tweak tool audit: $env:COMPUTERNAME (last $Days days) ==" -ForegroundColor Cyan
    foreach ($t in $r.ToolTraces) {
        if ($t.Detected) { Write-Host "  FOUND  $($t.Tool)" -ForegroundColor Yellow; $t.Evidence | ForEach-Object { Write-Host "         $_" } }
        else { Write-Host "  none   $($t.Tool)" -ForegroundColor DarkGray }
    }
    Write-Host ''
    if ($r.DisabledCritical.Count) {
        Write-Host '  NETWORK-CRITICAL SERVICES THAT ARE DISABLED (these break Wi-Fi or networking):' -ForegroundColor Red
        $r.DisabledCritical | ForEach-Object { Write-Host "    $($_.Service): Disabled (Windows default: $($_.Default)) - $($_.Why)" -ForegroundColor Red }
        Write-Host '    Fix: run "NETWORK RESCUE Windows.bat" and choose Fix.' -ForegroundColor Red
    } else { Write-Host '  Network-critical services: none disabled.' -ForegroundColor Green }
    Write-Host ''
    Write-Host '  Services switched to Disabled (System log, event 7040):' -ForegroundColor Cyan
    $critical = @($r.DisabledByChange | Where-Object { $NetworkCriticalServices.Keys -contains $_.Service })
    if ($critical.Count) { $critical | ForEach-Object { Write-Host "    NETWORK-CRITICAL  $($_.Time)  $($_.Service)  by $($_.By)" -ForegroundColor Red } }
    $other = @($r.DisabledByChange | Where-Object { $NetworkCriticalServices.Keys -notcontains $_.Service })
    if ($other.Count) {
        # App updaters (browsers, AI apps, game launchers) disable and re-enable their own services all the time.
        $other | Group-Object Service | Sort-Object Count -Descending | ForEach-Object {
            Write-Host ("    {0,-45} {1,3} time(s), last {2}" -f $_.Name, $_.Count, ($_.Group | Sort-Object Time -Descending | Select-Object -First 1).Time)
        }
        Write-Host '    (Full list with times and accounts is in the saved JSON.)' -ForegroundColor DarkGray
    }
    if (-not $r.DisabledByChange.Count) { Write-Host '    none logged' -ForegroundColor DarkGray }
    Write-Host ''
    Write-Host "  $($r.Limitation)" -ForegroundColor DarkGray
    Write-Host "  Saved: $json" -ForegroundColor DarkGray
    return
}

# Launch
if (-not $Tool) { Write-Host 'Choose a tool with -Tool Win11Debloat, WinUtil or ShutUp10.' -ForegroundColor Red; exit 1 }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host 'Run this as administrator so the recovery snapshot and restore point can be saved.' -ForegroundColor Red; exit 1 }
$t = $TweakTools[$Tool]
Write-Host "== Before you run $Tool ==" -ForegroundColor Cyan
$recovery = Join-Path $TweakEngineDir 'Recovery.ps1'
if (Test-Path -LiteralPath $recovery) {
    & $recovery -Mode Snapshot -Label "Before $Tool" -Quiet | Out-Null
    Write-Host '  Saved a toolkit recovery snapshot (Recovery Mode can put tracked settings back).' -ForegroundColor Green
}
try { Checkpoint-Computer -Description "PC Security Toolkit: before $Tool" -RestorePointType MODIFY_SETTINGS -ErrorAction Stop; Write-Host '  Created a Windows restore point.' -ForegroundColor Green }
catch { Write-Host "  Restore point not created: $($_.Exception.Message)" -ForegroundColor Yellow }
$before = [ordered]@{}
foreach ($name in $NetworkCriticalServices.Keys) { $i = Get-LiveServiceInfo $name; if ($i) { $before[$name] = $i.Start } }
$before | ConvertTo-Json | Out-File -LiteralPath (Join-Path $OutDir "$stamp before $Tool services.json") -Encoding utf8
Write-Host ''
Write-Host '  DO NOT let any tool disable these services (Wi-Fi or networking stops after the next restart):' -ForegroundColor Yellow
Write-Host "    $(@($NetworkCriticalServices.Keys) -join ', ')" -ForegroundColor Yellow
Write-Host '  To block WPAD safely, use the toolkit''s WPAD setting (WpadOverride). Never disable WinHttpAutoProxySvc.' -ForegroundColor Yellow
Write-Host ''
Write-Host "  Opening the official page: $($t.Page)" -ForegroundColor Cyan
Write-Host '  Download or run the tool ONLY from that page, using the instructions there.'
Start-Process $t.Page
Write-Host ''
Write-Host '  When the tool is finished:' -ForegroundColor Cyan
Write-Host '    1. Run "NETWORK RESCUE Windows.bat" and choose Check.'
Write-Host '    2. Restart the PC once, and check again. A disabled service only breaks things after a restart.'
