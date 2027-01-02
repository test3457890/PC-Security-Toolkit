# Recovery Tests.ps1 - tests for Engine\Recovery.ps1. Changes nothing on this PC.
# Loads only the functions, then replaces every command that could change Windows with one that
# writes down the call. Files are written in a new temp folder; the hosts file is a fake one.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Recovery Tests.ps1"
param([string]$EngineDir = '')
if ($env:OS -ne 'Windows_NT') { Write-Host 'SKIP Recovery is for Windows.'; exit 0 }
$ErrorActionPreference = 'SilentlyContinue'   # as in Recovery.ps1
if (-not $EngineDir) { $EngineDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Engine' }

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $EngineDir 'Recovery.ps1'), [ref]$null, [ref]$errors)
if (@($errors).Count) { Write-Host '  FAIL  Recovery.ps1 does not parse'; exit 1 }
foreach ($part in $ast.EndBlock.Statements) {
    $isFunction = $part -is [System.Management.Automation.Language.FunctionDefinitionAst]
    $isList = $part -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($part.Left)" -in '$Edge', '$Chrome', '$Firefox', '$FamilyBrowserValues', '$Tracked', '$TrackedServices', '$FamilyStart', '$FamilyEnd', '$DefaultHosts', '$FamilyDns', '$TaskPath'
    if ($isFunction -or $isList) { . ([scriptblock]::Create($part.Extent.Text)) }
}
. (Join-Path $EngineDir 'Network Guard.ps1')
$TrackedServices += @($NetworkCriticalServices.Keys)

$work = Join-Path ([IO.Path]::GetTempPath()) ('PCST recovery tests ' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$PcName = 'QA-PC'; $IsAdmin = $false; $Quiet = $false; $DryRun = $false; $Force = $false
$BackupDir = Join-Path $work 'Backups\QA-PC'; $HostsPath = Join-Path $work 'hosts'; $FamilyFile = Join-Path $work 'none.json'; $ProgramDataDir = Join-Path $work 'none'
[IO.File]::WriteAllText($HostsPath, "# old hosts`r`n")

# ------------------------------------------------------------------ nothing below reaches Windows
$script:calls = @(); $script:said = @(); $script:nativeCode = 0; $script:answer = 'N'; $script:adapterFails = $false
function Note([string]$Text) { $script:calls += $Text }
function Write-Host { param([Parameter(Position = 0)]$Object, $ForegroundColor, [switch]$NoNewline) $script:said += "$Object"; if ("$Object" -match '^  (PASS|FAIL)  ') { Microsoft.PowerShell.Utility\Write-Host $Object -ForegroundColor $ForegroundColor } }
function Read-Host { param($Prompt) Note "ask $Prompt"; return $script:answer }
function Set-RegValue([string]$Path, [string]$Name, [string]$Kind, $Value) { Note "registry set $Path\$Name = $Value" }
function Remove-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Name, [switch]$Force) Note "registry remove $LiteralPath\$Name" }
function Set-ServiceStart([string]$Name, [string]$Start) { Note "service $Name $Start" }
function Start-Service { [CmdletBinding()] param([string]$Name) Note "service start $Name" }
function net { Note "net $args"; $global:LASTEXITCODE = $script:nativeCode }
function bcdedit.exe { Note "bcdedit $args"; $global:LASTEXITCODE = $script:nativeCode }
function attrib.exe { }
function ipconfig.exe { }
function Get-NetAdapter { [CmdletBinding()] param([switch]$Physical) [pscustomobject]@{ Name = 'QA'; ifIndex = 1 } }
function Disable-NetAdapter { [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, [bool]$Confirm) process { Note 'adapter off'; if ($script:adapterFails) { Write-Error 'refused' } } }
function Enable-NetAdapter { [CmdletBinding()] param([Parameter(ValueFromPipeline = $true)]$InputObject, [bool]$Confirm) process { Note 'adapter on' } }
foreach ($name in 'Invoke-CimMethod', 'Set-DnsClientServerAddress', 'Remove-NetFirewallRule', 'Set-MpPreference', 'Add-MpPreference', 'Remove-MpPreference', 'Unregister-ScheduledTask', 'Checkpoint-Computer', 'Enable-ComputerRestore', 'New-ItemProperty', 'netsh.exe', 'DISM.exe', 'sfc.exe', 'shutdown.exe', 'sc.exe') {
    Set-Item -Path "function:script:$name" -Value ([scriptblock]::Create("Note '$name'"))
}
# Fake state of the PC.
function Get-CimInstance { }
function Get-MpPreference { }
function Get-LocalUser { }
function Get-ToolkitFirewallRules { return @() }
function Get-ToolkitTasks { return @() }
function Get-AdminMembers { return @('Owner') }
function Get-ValueState([string]$Path, [string]$Name) { return $null }
function Get-ServiceState([string]$Name) { return [ordered]@{ StartMode = 'Manual'; Delayed = $false; Running = $true } }

function Restore-Fake([hashtable]$Parts) {
    $snap = @{ Format = 'PC Security Toolkit snapshot'; Computer = 'QA-PC'; Label = 'qa'; Created = 'now'; Registry = @(); Services = @(); Admins = @(); NetBios = @(); Dns = @(); Firewall = @(); LogonHours = @(); Tasks = @(); HostsBase64 = '' }
    foreach ($k in $Parts.Keys) { $snap[$k] = $Parts[$k] }
    $file = Join-Path $work 'snapshot.json'
    [IO.File]::WriteAllText($file, ($snap | ConvertTo-Json -Depth 8))
    $script:calls = @(); $script:said = @(); $script:Changes = 0
    Restore-Snapshot $file
}
$edgeValue = @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'; Mode = 'values'; Exists = $true; Data = @(@{ Name = 'DODownloadMode'; Exists = $true; Kind = 'DWord'; Value = 1 }) }

try {
    Restore-Fake @{ Registry = @($edgeValue) }
    Assert ($script:calls -contains 'registry set HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode = 1') 'a setting the toolkit changes is restored'
    Assert (@(Get-ChildItem -LiteralPath $BackupDir -Filter '*.json').Count -eq 1) 'the current state is saved before restoring'

    Restore-Fake @{ Registry = @(
            @{ Path = 'HKLM:\SOFTWARE\QA unrelated'; Mode = 'key'; Exists = $true; Data = @(@{ Name = 'x'; Exists = $true; Kind = 'String'; Value = 'y' }) },
            @{ Path = $edgeValue.Path; Mode = 'values'; Exists = $true; Data = @(@{ Name = 'QA other'; Exists = $true; Kind = 'String'; Value = 'y' }) }) }
    Assert (@($script:calls -match '^registry').Count -eq 0) 'paths and names the toolkit does not change are skipped'
    Assert (@($script:said -match 'skip:').Count -eq 2) 'each skipped setting is named'

    Restore-Fake @{ Services = @(@{ Name = 'RemoteRegistry'; Exists = $true; StartMode = 'Disabled' }, @{ Name = 'QaOther'; Exists = $true; StartMode = 'Auto' }, @{ Name = 'Dhcp'; Exists = $true; StartMode = 'Disabled' }) }
    Assert (($script:calls -match '^service') -join ',' -eq 'service RemoteRegistry disabled') 'only tracked services are restored, and networking services are never turned off'

    $script:answer = 'N'; Restore-Fake @{ Admins = @('Owner', 'QA person') }
    Assert (@($script:calls -match '^net ').Count -eq 0 -and @($script:calls -match '^ask .*QA person').Count -eq 1) 'administrator rights are not given back without a yes'
    $script:answer = 'Y'; $script:nativeCode = 2; Restore-Fake @{ Admins = @('QA person') }
    Assert (@($script:said -match 'FAILED: Give admin rights').Count -eq 1) 'a refused change is reported as failed'
    $script:nativeCode = 0; Restore-Fake @{ Admins = @('QA person') }
    Assert (@($script:said -match 'done:  Give admin rights').Count -eq 1) 'an accepted change is reported as done'

    # A file where the backup folder should be: no snapshot can be saved.
    $BackupDir = Join-Path $work 'blocked'; [IO.File]::WriteAllText($BackupDir, 'x')
    Assert (-not (New-Snapshot 'qa')) 'a snapshot that was not saved is not reported as saved'
    Restore-Fake @{ Registry = @($edgeValue) }
    Assert (@($script:calls -match '^registry').Count -eq 0) 'nothing is restored when the current state cannot be saved'
    $script:said = @(); Invoke-Tool 'HostsReset'
    Assert ([IO.File]::ReadAllText($HostsPath) -eq "# old hosts`r`n") 'the hosts file is kept when it cannot be backed up'
    $BackupDir = Join-Path $work 'ok'; $script:said = @(); Invoke-Tool 'HostsReset'
    Assert ([IO.File]::ReadAllText($HostsPath) -match 'sample HOSTS file' -and @(Get-ChildItem -LiteralPath $BackupDir -Filter 'hosts backup*').Count -eq 1) 'the hosts file is reset after a backup'

    $script:nativeCode = 1; $script:said = @(); Invoke-Tool 'SafeOn'
    Assert (@($script:said -match 'will boot into Safe Mode').Count -eq 0) 'Safe Mode is not promised when Windows refused it'
    $script:said = @(); Invoke-Tool 'SafeOff'
    Assert (@($script:said -match 'turned off').Count -eq 0) 'leaving Safe Mode is not claimed when Windows refused it'
    $script:nativeCode = 0; $script:said = @(); Invoke-Tool 'SafeOn'
    Assert (@($script:said -match 'will boot into Safe Mode').Count -eq 1) 'Safe Mode on is confirmed when Windows accepted it'
    $script:adapterFails = $true; $script:said = @(); Invoke-Tool 'NetOff'
    Assert (@($script:said -match 'All network adapters are OFF').Count -eq 0) 'the panic button does not claim the internet is cut when an adapter refused'
    $script:adapterFails = $false; $script:said = @(); Invoke-Tool 'NetOff'
    Assert (@($script:said -match 'All network adapters are OFF').Count -eq 1) 'the panic button confirms when every adapter is off'

    $main = $ast.EndBlock.Statements[-1].Extent.Text + (Get-Command Show-Menu).Definition
    Assert ($main -notmatch 'New-Snapshot ''Before[^'']*'' \| Out-Null') 'every undo stops when its safety snapshot fails'
    Assert (@($Tracked | Where-Object { $_.Path -like '*\Terminal Server' }).Count -eq 1) 'the Remote Desktop switch is part of a snapshot'
} finally { Remove-Item -LiteralPath $work -Recurse -Force }

if ($script:Failures) { Microsoft.PowerShell.Utility\Write-Host "$($script:Failures) recovery check(s) failed." -ForegroundColor Red; exit 1 }
Microsoft.PowerShell.Utility\Write-Host 'All recovery checks passed.' -ForegroundColor Green
