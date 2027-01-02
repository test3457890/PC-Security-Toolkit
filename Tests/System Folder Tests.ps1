# System Folder Tests.ps1 - some toolkit scripts run as SYSTEM from ProgramData\PC Security Toolkit.
# Checks that every feature that puts a script there locks the folder first, and that closing a
# Rescue Link keeps its record until everything is back. Uses temp folders and recorded calls only.
# The last part changes the owner of a temp folder, so it runs only on a disposable test PC
# (PCST_DISPOSABLE_WINDOWS=1, as administrator).
param([string]$EngineDir = '')
if ($env:OS -ne 'Windows_NT') { Write-Host 'SKIP These features are for Windows.'; exit 0 }
if (-not $EngineDir) { $EngineDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Engine' }
$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
. (Join-Path $EngineDir 'Family Schedule.ps1')
. (Join-Path $EngineDir 'Honeypot Policy.ps1')
$lock = @(Get-ScheduleLockLines)
$page = [IO.File]::ReadAllText((Join-Path $EngineDir 'Live Toolkit.html'))
$link = [IO.File]::ReadAllText((Join-Path $EngineDir 'Rescue Link.ps1')) -replace "`r", ''
$work = Join-Path ([IO.Path]::GetTempPath()) ('PCST system folder ' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
try {
    Write-Host '== every feature uses the same lock ==' -ForegroundColor Cyan
    Assert ((@(Get-LockedFolderLines) -join "`n") -ceq ($lock -join "`n")) 'Honeypots'
    Assert ([regex]::Match($page, '(?s)const LOCK_FOLDER_LINES = String\.raw`(.*?)`;').Groups[1].Value -ceq ($lock -join "`n")) 'Bedtime in the Family Plan'
    Assert ([regex]::Match($link, '(?s)    # lock start\n(.*?)\n    # lock end').Groups[1].Value -ceq (($lock | ForEach-Object { "    $_" }) -join "`n")) 'Rescue Link'
    Assert ($page.IndexOf('` + LOCK_FOLDER_LINES + ') -gt 0 -and $page.IndexOf('` + LOCK_FOLDER_LINES + ') -lt $page.IndexOf('Set-Content -LiteralPath $bedScript')) 'the bedtime script is written after the lock'
    Assert ($link.IndexOf('try { Protect-StateFolder') -gt 0 -and $link.IndexOf('try { Protect-StateFolder') -lt $link.IndexOf('Save-Json $state $TargetState')) 'Rescue Link locks before it writes'

    Write-Host '== a prepared link is refused ==' -ForegroundColor Cyan
    $script:aclSet = 0
    $run = [scriptblock]::Create("`$ErrorActionPreference = 'Stop'; `$dir = `$args[0]`n" + (($lock -join "`n") -replace 'Set-Acl -LiteralPath \$dir -AclObject \$lockAcl', '$script:aclSet++' -replace '(?m)^.*icacls\.exe.*$', ''))
    $target = New-Item -ItemType Directory -Path (Join-Path $work 'elsewhere')
    $null = New-Item -ItemType Junction -Path (Join-Path $work 'linked') -Target $target.FullName
    $message = ''; try { & $run (Join-Path $work 'linked') } catch { $message = $_.Exception.Message }
    Assert ($message -match 'link to another place' -and $script:aclSet -eq 0) 'the folder itself is a link: refused before anything changes'
    $plain = New-Item -ItemType Directory -Path (Join-Path $work 'plain')
    & $run $plain.FullName; Assert ($script:aclSet -eq 1) 'an ordinary folder is accepted'
    $null = New-Item -ItemType Junction -Path (Join-Path $plain.FullName 'inside') -Target $target.FullName
    $message = ''; try { & $run $plain.FullName } catch { $message = $_.Exception.Message }
    Assert ($message -match 'link to another place') 'a link inside the folder is refused'

    Write-Host '== closing a Rescue Link ==' -ForegroundColor Cyan
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $EngineDir 'Rescue Link.ps1'), [ref]$null, [ref]$errors)
    Assert (-not @($errors).Count) 'Rescue Link parses'
    foreach ($f in $ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] }) { . ([scriptblock]::Create($f.Extent.Text)) }
    $script:said = @(); $Json = $false; $Quiet = $false; $TaskName = 'x'; $FwGroup = 'x'; $PolicyKey = 'HKCU:\QA none'; $TargetState = Join-Path $work 'target-state.json'
    function Say($t, $c) { $script:said += "$t" }
    function Stop-WithError($msg) { throw $msg }
    foreach ($name in 'Unregister-ScheduledTask', 'Get-NetFirewallRule', 'Remove-NetFirewallRule', 'Set-NetFirewallRule', 'Disable-PSRemoting', 'Stop-Service', 'Set-Service', 'Remove-NetIPAddress', 'Set-NetIPInterface', 'Get-NetIPAddress', 'Get-ScheduledTask', 'Get-ChildItem') { Set-Item "function:script:$name" ([scriptblock]::Create('')) }
    $script:startType = 'Automatic'
    function Get-Service { [pscustomobject]@{ StartType = $script:startType; Status = 'Running' } }
    [IO.File]::WriteAllText($TargetState, '{"Listeners":[],"WinRMRules":[],"TokenPolicySet":false,"RemotingEnabledByUs":false,"WinRM":{"StartType":"Manual","WasRunning":false},"Adapter":{"Name":"qa","Index":1,"Dhcp":"Disabled"},"AddressAdded":false,"TargetIp":"192.168.250.2"}')
    $null = Close-TargetLink
    Assert ((Test-Path -LiteralPath $TargetState) -and ($script:said -match 'NOT fully closed')) 'not closed: says so and keeps the record, so Undo can run again'
    $script:startType = 'Manual'; $script:said = @()
    $null = Close-TargetLink
    Assert (-not (Test-Path -LiteralPath $TargetState) -and ($script:said -match '== Rescue Link closed ==')) 'closed: the record is archived'
    foreach ($name in 'Get-ChildItem', 'Get-Service', 'Set-Service', 'Stop-Service') { Remove-Item "function:$name" -ErrorAction SilentlyContinue }

    Write-Host '== real permissions ==' -ForegroundColor Cyan
    $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($env:PCST_DISPOSABLE_WINDOWS -ne '1' -or -not $admin) { Write-Host '  SKIP  needs a disposable test PC and administrator rights' }
    else {
        $guest = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-546'   # stands in for another person
        $real = (New-Item -ItemType Directory -Path (Join-Path $work 'real')).FullName
        $file = Join-Path $real 'Bedtime.ps1'; [IO.File]::WriteAllText($file, 'planted')
        foreach ($p in $real, $file) {
            $acl = Get-Acl -LiteralPath $p; $acl.SetOwner($guest)
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($guest, 'FullControl', 'Allow'))); Set-Acl -LiteralPath $p -AclObject $acl
        }
        $refused = $false; try { Protect-StateFolder $real } catch { $refused = $_.Exception.Message -match 'another account' }
        Assert $refused 'Rescue Link refuses a folder prepared by another account'
        & ([scriptblock]::Create("`$ErrorActionPreference = 'Stop'; `$dir = `$args[0]`n" + ($lock -join "`n"))) $real
        foreach ($p in $real, $file) {
            $acl = Get-Acl -LiteralPath $p
            $writers = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'WriteData, Delete, ChangePermissions, TakeOwnership' } | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
            Assert (($writers -join ',') -eq 'S-1-5-18,S-1-5-32-544' -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-544') "only Administrators and SYSTEM can change $(Split-Path -Leaf $p)"
        }
        Protect-StateFolder $real; Assert $true 'Rescue Link accepts a folder that is already locked'
    }
} finally {
    foreach ($l in 'linked', 'plain\inside') { $p = Join-Path $work $l; if (Test-Path -LiteralPath $p) { [IO.Directory]::Delete($p) } }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:Failures) { Write-Host "$($script:Failures) system folder check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All system folder checks passed.' -ForegroundColor Green
