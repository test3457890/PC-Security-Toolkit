<#
  Uninstall Steps.ps1 - run by the uninstaller (elevated) before it deletes the program folder.

  1. Runs every install step's Undo, newest first.
  2. Your data in the program folder (Logs, Reports, Config, Backups):
       - kept by default: moved to <KeepTo>\Kept after uninstall <date>
       - deleted only when you ticked "Remove my settings and logs" (-RemoveUserData),
         together with <KeepTo> itself (%LOCALAPPDATA%\PC Security Toolkit).
  3. Removes the Watch Mode start-with-Windows shortcut of the account that uninstalls.
  Protections you switched on (firewall blocks, hosts entries) are left in place on purpose.
  Use Recovery Mode first if you want those undone too.
#>
param([string]$AppDir = '', [string]$KeepTo = '', [switch]$RemoveUserData, [switch]$DefineOnly)

# Dot-sourcing a script with a param() block overwrites same-named variables here, so keep ours.
$own = @{ AppDir = $AppDir; KeepTo = $KeepTo; RemoveUserData = [bool]$RemoveUserData; DefineOnly = [bool]$DefineOnly }
. (Join-Path $PSScriptRoot 'Install Steps.ps1') -DefineOnly
$AppDir = $own.AppDir; $KeepTo = $own.KeepTo; $RemoveUserData = $own.RemoveUserData; $DefineOnly = $own.DefineOnly

# Which data folders hold your own files (download folders are not kept: they can be fetched again).
function Get-UninstallDataPlan([string]$Dir, [string]$Keep, [bool]$Remove, [string]$Stamp) {
    $own = @('Logs', 'Reports', 'Config', 'Backups')
    $plan = @()
    foreach ($rel in $own) {
        $src = [IO.Path]::Combine($Dir, $rel)
        if ($Remove -or -not $Keep) { $plan += [ordered]@{ Action = 'delete'; Path = $src } }
        else { $plan += [ordered]@{ Action = 'move'; Path = $src; To = [IO.Path]::Combine($Keep, "Kept after uninstall $Stamp", $rel) } }
    }
    if ($Remove -and $Keep) { $plan += [ordered]@{ Action = 'delete'; Path = $Keep } }
    return $plan
}

if ($DefineOnly) { return }
if (-not $AppDir -or -not (Test-Path -LiteralPath $AppDir)) { Write-Host 'Uninstall Steps: -AppDir is missing.'; exit 0 }

$steps = @(Get-InstallSteps $AppDir '0.0.0' $false)
[array]::Reverse($steps)
foreach ($s in $steps) { try { & $s.Undo; Write-Host "  undone  $($s.Name)" } catch { Write-Host "  could not undo $($s.Name): $($_.Exception.Message)" } }

foreach ($p in Get-UninstallDataPlan $AppDir $KeepTo ([bool]$RemoveUserData) (Get-Date -Format 'yyyy-MM-dd HHmm')) {
    if (-not (Test-Path -LiteralPath $p.Path)) { continue }
    if ($p.Action -eq 'delete') { Remove-Item -LiteralPath $p.Path -Recurse -Force -ErrorAction SilentlyContinue; continue }
    if (-not @(Get-ChildItem -LiteralPath $p.Path -Recurse -File -ErrorAction SilentlyContinue).Count) { Remove-Item -LiteralPath $p.Path -Recurse -Force -ErrorAction SilentlyContinue; continue }
    New-Item -ItemType Directory -Path (Split-Path -Parent $p.To) -Force | Out-Null
    Move-Item -LiteralPath $p.Path -Destination $p.To -Force
    Write-Host "  kept    $($p.To)"
}

$startup = [IO.Path]::Combine([Environment]::GetFolderPath('Startup'), 'PC Security Toolkit Watch Mode.lnk')
Remove-Item -LiteralPath $startup -Force -ErrorAction SilentlyContinue
exit 0
