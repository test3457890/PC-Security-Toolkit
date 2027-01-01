<#
  Installer Smoke Test.ps1 - REALLY installs and uninstalls. CI only (a throwaway GitHub runner).
  Never run this on your own PC: it installs to Program Files and changes folder permissions.
  It refuses to run outside GitHub Actions.
#>
param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { Write-Host 'Installer Smoke Test runs only on a throwaway GitHub runner. Nothing was done.'; exit 2 }

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
$app = Join-Path $env:ProgramFiles 'PC Security Toolkit'
$users = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-545'
# Rights that change things (Modify also contains the read bits, so it cannot be the mask). 0x40000000 = GENERIC_WRITE.
$script:WriteBits = [int64](2 -bor 4 -bor 16 -bor 256 -bor 65536 -bor 262144 -bor 524288 -bor 0x40000000)
function Test-UsersCanWrite([string]$Path) {
    foreach ($r in (Get-Acl -LiteralPath $Path).Access) {
        if ($r.AccessControlType -ne 'Allow' -or ($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        try { $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) } catch { continue }
        if (($sid -eq $users -or $sid.Value -in 'S-1-1-0', 'S-1-5-11') -and ([int64]$r.FileSystemRights -band $script:WriteBits)) { return $true }
    }
    return $false
}

Write-Host '== install ==' -ForegroundColor Cyan
$p = Start-Process -FilePath (Resolve-Path $Setup).Path -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/LOG="install.log"' -Wait -PassThru
Assert ($p.ExitCode -eq 0) "installer exit code 0 (got $($p.ExitCode))"
foreach ($f in 'START HERE Windows.bat', 'WATCH MODE Windows.bat', 'NETWORK RESCUE Windows.bat', 'RECOVERY MODE Windows.bat', 'Engine\Toolkit Server.ps1', 'Engine\Watch Mode.ps1', 'Engine\Update Check.ps1', 'Engine\Trusted Publisher.json', 'Installer\Install Steps.ps1', 'Installer\Uninstall Steps.ps1') {
    Assert (Test-Path -LiteralPath (Join-Path $app $f)) "installed: $f"
}
foreach ($f in '.git', '.github', 'Tests', 'Dist', 'Installer\Output') { Assert (-not (Test-Path -LiteralPath (Join-Path $app $f))) "not shipped: $f" }
foreach ($f in 'Reports', 'Logs', 'Config', 'Backups', 'Tools\GeoIP') { Assert (@(Get-ChildItem -LiteralPath (Join-Path $app $f) -Recurse -File -ErrorAction SilentlyContinue).Count -eq 0) "ships no files in $f (setup only creates it empty)" }
$rec = Join-Path $app 'Installer\install.json'
Assert ((Test-Path $rec) -and ((Get-Content $rec -Raw | ConvertFrom-Json).version -match '^0\.0\.\d+$')) 'install record written with the version'
foreach ($d in 'Logs', 'Reports', 'Config', 'Backups', 'Tools\GeoIP') { Assert ((Test-Path (Join-Path $app $d)) -and (Test-UsersCanWrite (Join-Path $app $d))) "normal accounts can write: $d" }
foreach ($d in '', 'Engine', 'Installer', 'Tools') { Assert (-not (Test-UsersCanWrite (Join-Path $app $d))) "normal accounts cannot change: \$d" }
$menu = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\PC Security Toolkit'
foreach ($s in 'Start Here', 'Watch Mode', 'Network Rescue', 'Recovery Mode', 'Check for updates') { Assert (Test-Path (Join-Path $menu "$s.lnk")) "Start menu: $s" }
$un = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' | Where-Object { (Get-ItemProperty $_.PSPath).DisplayName -eq 'PC Security Toolkit' }
Assert ([bool]$un) 'listed in Installed apps (uninstall entry)'

Write-Host '== the installed copy works ==' -ForegroundColor Cyan
$o = powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $app 'Engine\Update Check.ps1') -LibraryOnly 2>&1 | Out-String
Assert ($LASTEXITCODE -eq 0 -and $o -notmatch 'Exception') 'Update Check loads from Program Files'
$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $app 'Engine\Watch Mode.ps1'), [ref]$null, [ref]$e)
Assert (@($e).Count -eq 0) 'Watch Mode parses from Program Files'

Write-Host '== uninstall ==' -ForegroundColor Cyan
'test report' | Out-File (Join-Path $app 'Reports\smoke.txt')
$u = Get-ChildItem $app -Filter 'unins*.exe' | Select-Object -First 1
$p = Start-Process -FilePath $u.FullName -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
Start-Sleep -Seconds 3
Assert ($p.ExitCode -eq 0) "uninstaller exit code 0 (got $($p.ExitCode))"
Assert (-not (Test-Path -LiteralPath $app)) 'program folder is gone'
Assert (-not (Test-Path -LiteralPath $menu)) 'Start menu folder is gone'
$kept = @(Get-ChildItem (Join-Path $env:LOCALAPPDATA 'PC Security Toolkit') -Recurse -Filter 'smoke.txt' -ErrorAction SilentlyContinue)
Assert ($kept.Count -eq 1 -and $kept[0].FullName -match 'Kept after uninstall') 'your reports were kept (not deleted) by default'

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures installer smoke check(s) failed." -ForegroundColor Red; if (Test-Path install.log) { Get-Content install.log -Tail 40 }; exit 1 }
Write-Host "`nInstaller installs, works and uninstalls cleanly." -ForegroundColor Green
