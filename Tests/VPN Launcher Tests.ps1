# VPN Launcher Tests.ps1 - pure tests for Engine\VPN Launchers.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\VPN Launcher Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\VPN Launchers.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

$folders = @{ 'ProgramFiles' = 'X:\PF'; 'ProgramFiles(x86)' = 'X:\PF86' }

Write-Host '== Catalog ==' -ForegroundColor Cyan
$cat = @(Get-VpnCatalog)
Assert ($cat.Count -eq 3) 'three VPNs'
Assert ((@($cat | ForEach-Object { $_.id }) -join ',') -eq 'proton,mullvad,ivpn') 'ids in order'
Assert (@($cat | Where-Object { $_.site -notmatch '^https://' }).Count -eq 0) 'every site is https'
Assert (@($cat | Where-Object { -not $_.paths.Count }).Count -eq 0) 'every VPN has install paths'

Write-Host '== Lookup ==' -ForegroundColor Cyan
Assert ((Get-VpnDefinition 'mullvad').name -eq 'Mullvad VPN') 'finds mullvad'
Assert ($null -eq (Get-VpnDefinition 'Mullvad')) 'id is case-sensitive'
Assert ($null -eq (Get-VpnDefinition 'nordvpn')) 'unknown id refused'
Assert ($null -eq (Get-VpnDefinition '')) 'empty id refused'
Assert ($null -eq (Get-VpnDefinition 'proton;calc')) 'injection-looking id refused'

Write-Host '== Paths ==' -ForegroundColor Cyan
Assert ((Resolve-VpnPath '%ProgramFiles%\Mullvad VPN\Mullvad VPN.exe' $folders) -eq 'X:\PF\Mullvad VPN\Mullvad VPN.exe') 'expands ProgramFiles'
Assert ((Resolve-VpnPath '%ProgramFiles(x86)%\a.exe' $folders) -eq 'X:\PF86\a.exe') 'expands ProgramFiles(x86)'
Assert ($null -eq (Resolve-VpnPath '%LocalAppData%\a.exe' $folders)) 'unknown folder gives null'
Assert ($null -eq (Resolve-VpnPath '%ProgramFiles(x86)%\a.exe' @{ 'ProgramFiles' = 'X:\PF'; 'ProgramFiles(x86)' = '' })) 'empty folder gives null'

Write-Host '== Find ==' -ForegroundColor Cyan
$none = { param($p) $false }
$only = { param($p) $p -eq 'X:\PF86\Proton Technologies\ProtonVPN\ProtonVPN.exe' }
$both = { param($p) $p -like 'X:\PF\Proton\VPN\*' -or $p -like 'X:\PF86\Proton Technologies\*' }
Assert ($null -eq (Find-VpnClient (Get-VpnDefinition 'proton') $folders $none)) 'not installed gives null'
Assert ((Find-VpnClient (Get-VpnDefinition 'proton') $folders $only) -eq 'X:\PF86\Proton Technologies\ProtonVPN\ProtonVPN.exe') 'finds older Proton path'
Assert ((Find-VpnClient (Get-VpnDefinition 'proton') $folders $both) -eq 'X:\PF\Proton\VPN\ProtonVPN.Launcher.exe') 'prefers current Proton path'
Assert ((Find-VpnClient (Get-VpnDefinition 'ivpn') $folders { param($p) $p -like '*\ui\IVPN Client.exe' }) -like '*\ui\IVPN Client.exe') 'finds IVPN ui exe'

Write-Host '== Status ==' -ForegroundColor Cyan
$st = @(Get-VpnStatusList $folders { param($p) $p -like '*Mullvad*' })
Assert ($st.Count -eq 3) 'status for all three'
Assert (($st | Where-Object { $_.id -eq 'mullvad' }).installed -eq $true) 'mullvad installed'
Assert (($st | Where-Object { $_.id -eq 'proton' }).installed -eq $false) 'proton not installed'
Assert (-not ($st[0].Keys -contains 'paths')) 'status does not leak install paths'

Write-Host '== Install script ==' -ForegroundColor Cyan
$s = Get-VpnInstallScript (Get-VpnDefinition 'proton')
Assert ($s -match 'winget install --id Proton\.ProtonVPN --exact --source winget') 'exact winget id from winget source'
Assert ($s -notmatch 'accept-package-agreements') 'never accepts the licence for the user'
Assert ($s -notmatch 'accept-source-agreements') 'never accepts source terms for the user'
Assert ($s -notmatch '--silent|-h\b') 'not a silent install'
Assert ($s -match 'protonvpn\.com/download') 'falls back to the official page'
Assert ($null -eq (Get-VpnInstallScript $null)) 'null definition gives null'
$bad = [ordered]@{ name = 'x'; wingetId = 'Evil.Id; Remove-Item C:\'; site = 'https://x' }
Assert ($null -eq (Get-VpnInstallScript $bad)) 'unsafe winget id refused'
foreach ($d in Get-VpnCatalog) {
    $err = $null; [void][Management.Automation.PSParser]::Tokenize((Get-VpnInstallScript $d), [ref]$err)
    Assert (@($err).Count -eq 0) "install script for $($d.id) parses"
}

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All VPN launcher tests passed.' -ForegroundColor Green
