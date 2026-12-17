<#
  Install Steps.ps1 - the one-time admin setup the installer runs at the end (Master Build Plan, Phase 0).

  A clear list of named steps. Each has Do and Undo. Later phases add their steps to
  Get-InstallSteps; Uninstall Steps.ps1 runs every Undo in reverse order.

  Run by the installer (elevated):
    powershell -NoProfile -ExecutionPolicy Bypass -File "Installer\Install Steps.ps1" -AppDir "<folder>" -Version 1.0.0
  Tests load the definitions only with -DefineOnly (nothing runs, nothing changes).
#>
param([string]$AppDir = '', [string]$Version = '0.0.0', [switch]$Signed, [switch]$DefineOnly)

# Folders the toolkit writes your reports, settings and downloads into. Program Files is
# read-only for normal accounts, so these (and only these) are made writable for Users.
# The program itself (Engine, launchers, Installer) stays admin-only, so malware running
# as you cannot change it.
function Get-InstallDataFolders {
    return @('Logs', 'Reports', 'Config', 'Backups',
             'Tools\Offline Voice', 'Tools\GeoIP', 'Tools\MacVendors', 'Tools\adb', 'Tools\androidqf')
}

function Get-InstallRecordPath([string]$Dir) { return [IO.Path]::Combine($Dir, 'Installer', 'install.json') }

function Get-InstallSteps([string]$Dir, [string]$Ver, [bool]$IsSigned) {
    # Work out paths here: a closure cannot always see this script's functions.
    $rec = Get-InstallRecordPath $Dir
    $folders = @(Get-InstallDataFolders | ForEach-Object { [IO.Path]::Combine($Dir, $_) })
    return @(
        [ordered]@{
            Name = 'Write the install record'
            Do   = {
                $r = [ordered]@{ version = $Ver; installedAt = (Get-Date).ToString('o'); folder = $Dir; signed = $IsSigned }
                $r | ConvertTo-Json | Out-File -LiteralPath $rec -Encoding utf8
            }.GetNewClosure()
            Undo = { Remove-Item -LiteralPath $rec -Force -ErrorAction SilentlyContinue }.GetNewClosure()
        },
        [ordered]@{
            Name = 'Make the data folders writable (program files stay admin-only)'
            Do   = {
                $users = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-545'   # BUILTIN\Users, any language
                foreach ($p in $folders) {
                    New-Item -ItemType Directory -Path $p -Force | Out-Null
                    $acl = Get-Acl -LiteralPath $p
                    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($users, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
                    $acl.AddAccessRule($rule)
                    Set-Acl -LiteralPath $p -AclObject $acl
                }
            }.GetNewClosure()
            Undo = { }   # the folders hold your data; Uninstall Steps.ps1 decides what happens to them
        }
    )
}

function Invoke-InstallSteps($Steps) {
    $done = @()
    foreach ($s in $Steps) {
        try { & $s.Do; $done += $s; Write-Host "  OK    $($s.Name)" }
        catch {
            Write-Host "  FAIL  $($s.Name): $($_.Exception.Message)"
            [array]::Reverse($done)
            foreach ($u in $done) { try { & $u.Undo } catch { } }
            return $false
        }
    }
    return $true
}

if ($DefineOnly) { return }
if (-not $AppDir -or -not (Test-Path -LiteralPath $AppDir)) { Write-Host 'Install Steps: -AppDir is missing.'; exit 2 }
$AppDir = (Resolve-Path -LiteralPath $AppDir).Path
Write-Host "PC Security Toolkit $Version - one-time setup in $AppDir"
if (-not (Invoke-InstallSteps (Get-InstallSteps $AppDir $Version ([bool]$Signed)))) { exit 1 }
exit 0
