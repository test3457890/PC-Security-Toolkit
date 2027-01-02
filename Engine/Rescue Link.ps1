<#
  Rescue Link.ps1 - fix a PC that cannot get online, from a second PC that can.

  The broken PC is the TARGET. The working PC is the HELPER. Join them with one Ethernet cable
  (or a USB-Ethernet adapter on either side). No router, no internet, no cloud service is involved.

  TARGET roles (run on the broken PC, as administrator, from the toolkit folder or USB):
    -Role Target    Opens the link: gives the cable a private address, lets ONLY the helper's address
                    reach PowerShell Remoting on that cable, records everything first, and schedules
                    an automatic close after -Hours (default 4).
    -Role Undo      Closes the link now and puts every recorded setting back. Verifies each one.
    -Role Collect   No cable needed (USB mode): saves Diagnose, Check and the tweak audit to the
                    toolkit folder, so the USB stick can carry them to the helper or to an AI.
    -Role Status    Shows whether a link is open on this PC.

  HELPER roles (run on the working PC, as administrator):
    -Role Helper    Sets the helper side of the cable, connects, checks the computer name, then offers
                    a menu: Diagnose, Check, Fix, Collect, Send file, Install driver, Run command, Close.
                    With -Action <name> it does one action and prints JSON (for AI assistants).
    -Role HelperUndo  Puts the helper's own settings back (TrustedHosts, cable address, WinRM).
    -Role SaveCredential  Stores the target's login for non-interactive -Action use, encrypted with
                    Windows DPAPI so only this Windows user on this PC can read it. HelperUndo deletes it.

  Safety rules built in:
    - Remoting listens only on the cable address; the firewall rule allows only the helper's address.
    - TrustedHosts gets the one target address, never "*". Basic auth and unencrypted traffic stay off.
    - Every change is recorded in a state file BEFORE it is made. Nothing is overwritten.
    - Read-only actions (Diagnose, Check, Collect, Status) can run unattended. Anything that changes
      the target (Fix, Install driver, Run command) needs a person to type a confirmation word.
    - Nothing restarts either PC.
#>
param(
    [ValidateSet('Target','Undo','Collect','Status','Helper','HelperUndo','SaveCredential')][string]$Role = 'Status',
    [ValidateSet('','Diagnose','Check','Fix','Collect','Status','Close')][string]$Action = '',
    [string]$Network = '',          # e.g. 192.168.250.0 - must be the same on both PCs
    [string]$Adapter = '',          # Ethernet adapter name; asked for if there is more than one
    [string]$ExpectComputer = '',   # helper: refuse to act unless the target reports this name
    [string]$CredentialFile = '',
    [double]$Hours = 4,
    [switch]$AllowAdminToken,       # target: allow full admin rights for local accounts over the cable (needed for Fix)
    [switch]$Json,
    [switch]$Quiet
)

$LinkEngineDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $LinkEngineDir 'Network Guard.ps1')

$StateRoot   = Join-Path $env:ProgramData 'PC Security Toolkit\Rescue Link'
$TargetState = Join-Path $StateRoot 'target-state.json'
$HelperState = Join-Path $StateRoot 'helper-state.json'
$RemoteEngine = Join-Path $StateRoot 'engine'          # same path on the target
$TaskName    = 'PCST Rescue Link auto-close'
$FwGroup     = 'PCST Rescue Link'
$PolicyKey   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$ToolkitRoot = Split-Path -Parent $LinkEngineDir
$DefaultCredFile = Join-Path $env:LOCALAPPDATA 'PC Security Toolkit\rescue-link-credential.xml'

function Say($t, $c = 'Gray') { if (-not $Quiet -and -not $Json) { Write-Host $t -ForegroundColor $c } }
function Test-IsAdmin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Stop-WithError($msg) { if ($Json) { @{ Error = $msg } | ConvertTo-Json } else { Write-Host "  $msg" -ForegroundColor Red }; exit 1 }
function Save-Json($obj, $path) { New-Item -ItemType Directory -Force -Path (Split-Path $path) | Out-Null; $obj | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $path -Encoding utf8 }
# True only for something made by Administrators, SYSTEM or you. Another account could prepare a folder or file here.
function Test-OwnFile([string]$Path) {
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    return ($owner -in 'S-1-5-32-544', 'S-1-5-18', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}
function Read-State($path) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    if (-not (Test-OwnFile $path)) { Stop-WithError "$path was made by another account, so it is not used. Look at it, delete it as administrator, then try again." }
    return (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json)
}
# The engine copy runs as SYSTEM, so only Administrators and SYSTEM may change it.
# Same lines as Get-ScheduleLockLines in "Family Schedule.ps1" (a test keeps them equal).
function Protect-StateFolder([string]$dir) {
    $ErrorActionPreference = 'Stop'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    foreach ($item in @(Get-Item -LiteralPath $dir -Force) + @(Get-ChildItem -LiteralPath $dir -Recurse -Force)) {
        if (-not (Test-OwnFile $item.FullName)) { throw "$($item.FullName) was made by another account. Look at it, delete it as administrator, then try again." }
    }
    # lock start
    function Stop-IfLink($Items) { if (@($Items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw 'The folder for the toolkit''s protected files is, or contains, a link to another place. Nothing was set up. Delete that link, then try again.' } }
    Stop-IfLink (Get-Item -LiteralPath $dir -Force)
    $lockAcl = New-Object Security.AccessControl.DirectorySecurity
    $lockAcl.SetAccessRuleProtection($true, $false)
    foreach ($r in @(@('S-1-5-32-544', 'FullControl'), @('S-1-5-18', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) { $lockAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]), $r[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow'))) }
    $lockAcl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    Set-Acl -LiteralPath $dir -AclObject $lockAcl
    Stop-IfLink (@(Get-Item -LiteralPath $dir -Force) + @(Get-ChildItem -LiteralPath $dir -Recurse -Force))
    icacls.exe $dir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    if (Get-ChildItem -LiteralPath $dir -Force) { icacls.exe (Join-Path $dir '*') /reset /T /C /Q | Out-Null }
    # lock end
}
function Move-ToArchive($path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    $dest = $path -replace '\.json$', (" closed {0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Move-Item -LiteralPath $path -Destination $dest
}

# ------------------------------------------------------------------------------
# Cable adapter and addresses
# ------------------------------------------------------------------------------
function Select-CableAdapter([string]$Name) {
    $wired = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
        $_.PhysicalMediaType -eq '802.3' -or ($_.InterfaceDescription -match 'Ethernet|GbE|LAN|Gigabit|2\.5G|USB.*Network' -and $_.InterfaceDescription -notmatch 'Wi-?Fi|Wireless|802\.11|Bluetooth')
    } | Where-Object { $_.InterfaceDescription -notmatch 'VirtualBox|Hyper-V|VMware|TAP|WireGuard|Virtual' })
    if ($Name) { $wired = @($wired | Where-Object { $_.Name -eq $Name }) }
    if (-not $wired.Count) { return $null }
    $up = @($wired | Where-Object { $_.Status -eq 'Up' })
    if ($up.Count -eq 1) { return $up[0] }
    if ($wired.Count -eq 1) { return $wired[0] }
    if ($Json -or $Quiet) { return ($up + $wired)[0] }
    Say '  More than one wired adapter. Which one has the cable?' 'Cyan'
    for ($i = 0; $i -lt $wired.Count; $i++) { Say ("   {0}. {1}  ({2}, {3})" -f ($i + 1), $wired[$i].Name, $wired[$i].InterfaceDescription, $wired[$i].Status) }
    $pick = Read-Host '  Number'
    $n = 0; if ([int]::TryParse($pick, [ref]$n) -and $n -ge 1 -and $n -le $wired.Count) { return $wired[$n - 1] }
    return $null
}

function Get-LinkPlan([string]$NetworkOverride) {
    $existing = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    if ($NetworkOverride) {
        $c = Select-RescueSubnet -Existing $existing -Candidates @($NetworkOverride)
        if (-not $c) { Stop-WithError "$NetworkOverride/24 overlaps a network this PC already uses. Pick another with -Network." }
        return $c
    }
    $c = Select-RescueSubnet -Existing $existing
    if (-not $c) { Stop-WithError 'Could not find a free private network. Pass one with -Network, for example -Network 10.77.77.0' }
    return $c
}

function Get-AdapterIpState($ad) {
    $ipIf = Get-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    return [ordered]@{
        Name      = $ad.Name
        Index     = $ad.ifIndex
        Dhcp      = [string]$ipIf.Dhcp
        Addresses = @(Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    }
}

function Add-CableAddress($ad, [string]$Ip) {
    if (@(Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq $Ip).Count) { return $false }
    New-NetIPAddress -InterfaceIndex $ad.ifIndex -IPAddress $Ip -PrefixLength 24 -ErrorAction Stop | Out-Null
    return $true
}

function Restore-CableAddress($rec, [string]$Ip, [bool]$Added) {
    $out = @()
    if ($Added) {
        Remove-NetIPAddress -InterfaceIndex $rec.Index -IPAddress $Ip -Confirm:$false -ErrorAction SilentlyContinue
        $out += "Removed $Ip from '$($rec.Name)'"
    }
    if ($rec.Dhcp -eq 'Enabled') {
        Set-NetIPInterface -InterfaceIndex $rec.Index -AddressFamily IPv4 -Dhcp Enabled -ErrorAction SilentlyContinue
        $out += "'$($rec.Name)' set back to automatic (DHCP)"
    }
    return $out
}

# ------------------------------------------------------------------------------
# TARGET
# ------------------------------------------------------------------------------
function Get-ListenerKeys { @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName + '|' + (($_.Keys) -join ';') }) }

function Open-TargetLink {
    if (Test-Path -LiteralPath $TargetState) { Stop-WithError 'A Rescue Link is already open on this PC. Run -Role Undo first.' }
    $ad = Select-CableAdapter $Adapter
    if (-not $ad) { Stop-WithError 'No wired Ethernet adapter found. Plug in the cable or a USB-Ethernet adapter, or use -Role Collect (USB mode).' }
    $plan = Get-LinkPlan $Network
    $winrm = Get-Service WinRM -ErrorAction SilentlyContinue
    $wasRunning = ($winrm.Status -eq 'Running')
    $policy = Get-ItemProperty -LiteralPath $PolicyKey -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue

    Say ''
    Say "== Rescue Link: open on $env:COMPUTERNAME (the PC that needs help) ==" 'Cyan'
    Say "  Cable adapter : $($ad.Name) ($($ad.InterfaceDescription), $($ad.Status))"
    Say "  This PC       : $($plan.TargetIp)/24"
    Say "  Helper PC     : $($plan.HelperIp)  (only this address will be let in)"
    Say "  Auto-close    : after $Hours hour(s), or run -Role Undo"
    if (-not $Quiet) {
        if (-not $AllowAdminToken) {
            Say '  The helper can only READ unless full admin rights are allowed over the cable.' 'Gray'
            Say '  (Windows normally gives local and Microsoft-account logins limited rights over the network.)' 'DarkGray'
            if ((Read-Host '  Allow the helper to make fixes too? Type Y for yes, Enter for read-only') -match '^[yY]') { $script:AllowAdminToken = $true }
        }
    }
    if ($AllowAdminToken) { Say '  Admin token   : full admin rights for local accounts over the cable (needed for Fix). Removed on close.' 'Yellow' }
    if (-not $Quiet) {
        $a = Read-Host '  Type LINK and press Enter to open the link (anything else cancels)'
        if ($a -cne 'LINK') { Say '  Cancelled. Nothing was changed.' 'Yellow'; return }
    }

    try { Protect-StateFolder (Split-Path $StateRoot) } catch { Stop-WithError "$($_.Exception.Message) Nothing was changed." }
    # 1. Record BEFORE changing anything.
    $state = [ordered]@{
        Opened = (Get-Date).ToString('s'); Computer = $env:COMPUTERNAME; ExpiresAt = (Get-Date).AddHours($Hours).ToString('s')
        Network = $plan.Network; TargetIp = $plan.TargetIp; HelperIp = $plan.HelperIp
        Adapter = (Get-AdapterIpState $ad); AddressAdded = $false
        WinRM = [ordered]@{ StartType = [string]$winrm.StartType; WasRunning = $wasRunning }
        Listeners = @(Get-ListenerKeys)
        WinRMRules = @(Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ Name = $_.Name; Enabled = [string]$_.Enabled } })
        TokenPolicy = if ($policy) { [int]$policy.LocalAccountTokenFilterPolicy } else { $null }
        TokenPolicySet = $false; RemotingEnabledByUs = (-not $wasRunning); ListenerAdded = $false
    }
    Save-Json $state $TargetState

    try {
        # 2. Cable address.
        $state.AddressAdded = Add-CableAddress $ad $plan.TargetIp; Save-Json $state $TargetState
        # 3. Remoting, then lock it down to the cable.
        Enable-PSRemoting -SkipNetworkProfileCheck -Force -ErrorAction Stop | Out-Null
        $before = @($state.Listeners)
        foreach ($l in @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue)) {
            $key = $l.PSChildName + '|' + (($l.Keys) -join ';')
            if ($before -notcontains $key) { Remove-Item -LiteralPath $l.PSPath -Recurse -Force }
        }
        New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address "IP:$($plan.TargetIp)" -Force | Out-Null
        $state.ListenerAdded = $true; Save-Json $state $TargetState
        foreach ($r in $state.WinRMRules) { Set-NetFirewallRule -Name $r.Name -Enabled $r.Enabled -ErrorAction SilentlyContinue }
        foreach ($r in @(Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue)) {
            if (-not ($state.WinRMRules | Where-Object Name -eq $r.Name)) { Set-NetFirewallRule -Name $r.Name -Enabled False }
        }
        New-NetFirewallRule -Name 'PCST-RescueLink-WinRM' -Group $FwGroup -DisplayName 'PCST Rescue Link - Remoting from helper' -Direction Inbound -Protocol TCP -LocalPort 5985 `
            -LocalAddress $plan.TargetIp -RemoteAddress $plan.HelperIp -Profile Any -Action Allow | Out-Null
        New-NetFirewallRule -Name 'PCST-RescueLink-Ping' -Group $FwGroup -DisplayName 'PCST Rescue Link - Ping from helper' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 `
            -LocalAddress $plan.TargetIp -RemoteAddress $plan.HelperIp -Profile Any -Action Allow | Out-Null
        # 4. Optional admin token for local accounts.
        if ($AllowAdminToken -and $state.TokenPolicy -ne 1) {
            New-ItemProperty -LiteralPath $PolicyKey -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null
            $state.TokenPolicySet = $true; Save-Json $state $TargetState
        }
        # 5. Engine copy (so the helper and the auto-close task never depend on the USB stick).
        New-Item -ItemType Directory -Force -Path $RemoteEngine | Out-Null
        foreach ($f in 'Network Guard.ps1', 'Network Rescue.ps1', 'Tweak Tool Audit.ps1', 'Rescue Link.ps1') {
            Copy-Item -LiteralPath (Join-Path $LinkEngineDir $f) -Destination $RemoteEngine -Force
        }
        # 6. Auto-close.
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Role Undo -Quiet" -f (Join-Path $RemoteEngine 'Rescue Link.ps1'))
        $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours($Hours)
        Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    } catch {
        Say "  FAILED: $($_.Exception.Message)" 'Red'
        Say '  Undoing what was done so far...' 'Yellow'
        Close-TargetLink
        exit 1
    }

    Say ''
    Say '  Link is open.' 'Green'
    Say '  On the HELPER PC, as administrator, run:' 'Cyan'
    Say "    NETWORK RESCUE Windows.bat  -> Helper"
    Say "    or: powershell -ExecutionPolicy Bypass -File `"Engine\Rescue Link.ps1`" -Role Helper -Network $($plan.Network)"
    Say "  Log in with this PC's account: $env:COMPUTERNAME\$env:USERNAME (or MicrosoftAccount\you@example.com)."
    Say '  Close it with -Role Undo when you are done.'
}

function Close-TargetLink {
    $s = Read-State $TargetState
    if (-not $s) { Say '  No Rescue Link is open on this PC.' 'Yellow'; return @() }
    $done = @(); $fail = @()
    try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop; $done += 'Removed the auto-close task' } catch { }
    foreach ($r in @(Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue)) { Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue }
    $done += "Removed firewall group '$FwGroup'"
    foreach ($l in @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue)) {
        $key = $l.PSChildName + '|' + (($l.Keys) -join ';')
        if (@($s.Listeners) -notcontains $key) { Remove-Item -LiteralPath $l.PSPath -Recurse -Force -ErrorAction SilentlyContinue; $done += "Removed WinRM listener $(($l.Keys) -join ' ')" }
    }
    # Every WINRM rule goes back to how it was; rules that did not exist before are switched off.
    foreach ($r in @(Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue)) {
        $was = @($s.WinRMRules) | Where-Object Name -eq $r.Name | Select-Object -First 1
        $want = if ($was) { $was.Enabled } else { 'False' }
        Set-NetFirewallRule -Name $r.Name -Enabled $want -ErrorAction SilentlyContinue
        $done += "Firewall rule $($r.Name) -> Enabled=$want"
    }
    if ($s.TokenPolicySet) {
        if ($null -eq $s.TokenPolicy) { Remove-ItemProperty -LiteralPath $PolicyKey -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue; $done += 'Removed LocalAccountTokenFilterPolicy' }
        else { Set-ItemProperty -LiteralPath $PolicyKey -Name LocalAccountTokenFilterPolicy -Value $s.TokenPolicy -Type DWord; $done += "LocalAccountTokenFilterPolicy -> $($s.TokenPolicy)" }
    }
    if ($s.RemotingEnabledByUs) { try { Disable-PSRemoting -Force -WarningAction SilentlyContinue -ErrorAction Stop | Out-Null; $done += 'Disable-PSRemoting' } catch { $fail += "Disable-PSRemoting: $($_.Exception.Message)" } }
    try {
        if (-not $s.WinRM.WasRunning) { Stop-Service WinRM -Force -ErrorAction Stop }
        if ($s.WinRM.StartType) { Set-Service WinRM -StartupType $s.WinRM.StartType -ErrorAction Stop }
        $done += "WinRM -> $($s.WinRM.StartType), $(if ($s.WinRM.WasRunning) { 'running' } else { 'stopped' })"
    } catch { $fail += "WinRM: $($_.Exception.Message)" }
    $done += @(Restore-CableAddress $s.Adapter $s.TargetIp ([bool]$s.AddressAdded))

    # Verify.
    $checks = @(
        @{ Test = 'Rescue Link firewall rules gone'; Pass = (@(Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue).Count -eq 0) },
        @{ Test = "No listener on $($s.TargetIp)"; Pass = (@(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | Where-Object { ($_.Keys -join ';') -match [regex]::Escape($s.TargetIp) }).Count -eq 0) },
        @{ Test = "Address $($s.TargetIp) removed"; Pass = (@(Get-NetIPAddress -IPAddress $s.TargetIp -ErrorAction SilentlyContinue).Count -eq 0) },
        @{ Test = 'Auto-close task removed'; Pass = (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) },
        @{ Test = "WinRM start type is $($s.WinRM.StartType)"; Pass = ([string](Get-Service WinRM).StartType -eq [string]$s.WinRM.StartType) }
    )
    # The record is kept until everything is back, so Undo can be run again.
    $closed = -not $fail.Count -and -not @($checks | Where-Object { -not $_.Pass }).Count
    if ($closed) { Move-ToArchive $TargetState }
    Say ''; Say $(if ($closed) { '== Rescue Link closed ==' } else { '== Rescue Link is NOT fully closed ==' }) $(if ($closed) { 'Cyan' } else { 'Red' })
    $done | ForEach-Object { Say "  done:   $_" 'Green' }
    $fail | ForEach-Object { Say "  FAILED: $_" 'Red' }
    foreach ($c in $checks) { Say ("  {0}  {1}" -f $(if ($c.Pass) { 'PASS' } else { 'FAIL' }), $c.Test) $(if ($c.Pass) { 'Green' } else { 'Red' }) }
    if (-not $closed) { Say '  Restart this PC, then run -Role Undo again. Until it says closed, unplug the cable.' 'Yellow' }
    return $checks
}

function Invoke-LocalCollect {
    $stamp = Get-Date -Format 'yyyy-MM-dd HHmmss'
    $dir = Join-Path $ToolkitRoot "Reports\Rescue Link\$env:COMPUTERNAME\$stamp collect"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $rescue = Join-Path $LinkEngineDir 'Network Rescue.ps1'
    & $rescue -Mode Diagnose -Json -OutDir $dir | Out-Null
    & $rescue -Mode Check -Json -OutDir $dir | Out-Null
    & (Join-Path $LinkEngineDir 'Tweak Tool Audit.ps1') -OutDir $dir *>&1 | Out-Null
    ipconfig /all | Out-File (Join-Path $dir 'ipconfig.txt') -Encoding utf8
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2, 3; StartTime = (Get-Date).AddDays(-3) } -MaxEvents 300 -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message | Export-Csv (Join-Path $dir 'system-log-3-days.csv') -NoTypeInformation -Encoding UTF8
    @"
Collected by PC Security Toolkit (Rescue Link, USB mode) on $(Get-Date -Format s).
Read-only: nothing on this PC was changed.
Give this folder to the helper PC or to an AI assistant, with Docs\AI Rescue Guide.md.
The files contain this PC's name, network names and addresses. Do not post them publicly.
"@ | Out-File (Join-Path $dir 'README.txt') -Encoding utf8
    Say "  Saved to: $dir" 'Green'
    if ($Json) { @{ Folder = $dir; Files = @(Get-ChildItem $dir | ForEach-Object Name) } | ConvertTo-Json }
}

# ------------------------------------------------------------------------------
# HELPER
# ------------------------------------------------------------------------------
function Open-HelperSide {
    $s = Read-State $HelperState
    if ($s) { return $s }
    if (-not (Test-IsAdmin)) { Stop-WithError 'The helper side needs administrator rights the first time (cable address and TrustedHosts).' }
    $ad = Select-CableAdapter $Adapter
    if (-not $ad) { Stop-WithError 'No wired Ethernet adapter found on this PC.' }
    $plan = Get-LinkPlan $Network
    $winrm = Get-Service WinRM
    $state = [ordered]@{
        Opened = (Get-Date).ToString('s'); Computer = $env:COMPUTERNAME; Network = $plan.Network; TargetIp = $plan.TargetIp; HelperIp = $plan.HelperIp
        Adapter = (Get-AdapterIpState $ad); AddressAdded = $false
        WinRM = [ordered]@{ StartType = [string]$winrm.StartType; WasRunning = ($winrm.Status -eq 'Running') }
        TrustedHosts = $null; TrustedHostsChanged = $false; CredentialFileCreated = ''
    }
    Save-Json $state $HelperState
    if ($winrm.Status -ne 'Running') { Start-Service WinRM }
    $state.TrustedHosts = [string](Get-Item WSMan:\localhost\Client\TrustedHosts).Value
    Save-Json $state $HelperState
    $list = @($state.TrustedHosts -split ',' | Where-Object { $_ })
    if ($list -notcontains $plan.TargetIp) {
        Set-Item WSMan:\localhost\Client\TrustedHosts -Value (($list + $plan.TargetIp) -join ',') -Force
        $state.TrustedHostsChanged = $true
    }
    $state.AddressAdded = Add-CableAddress $ad $plan.HelperIp
    Save-Json $state $HelperState
    Say "  Helper side ready: $($plan.HelperIp) on '$($ad.Name)', trusting only $($plan.TargetIp)." 'Green'
    return (Read-State $HelperState)
}

function Close-HelperSide {
    $s = Read-State $HelperState
    if (-not $s) { Say '  The helper side is not set up.' 'Yellow'; return }
    $done = @()
    if ($s.TrustedHostsChanged) {
        if ((Get-Service WinRM).Status -ne 'Running') { Start-Service WinRM }
        Set-Item WSMan:\localhost\Client\TrustedHosts -Value ([string]$s.TrustedHosts) -Force
        $done += "TrustedHosts -> '$($s.TrustedHosts)'"
    }
    $done += @(Restore-CableAddress $s.Adapter $s.HelperIp ([bool]$s.AddressAdded))
    if (-not $s.WinRM.WasRunning) { Stop-Service WinRM -Force -ErrorAction SilentlyContinue }
    if ($s.WinRM.StartType) { Set-Service WinRM -StartupType $s.WinRM.StartType -ErrorAction SilentlyContinue }
    $done += "WinRM -> $($s.WinRM.StartType)"
    foreach ($f in @($s.CredentialFileCreated, $DefaultCredFile) | Where-Object { $_ } | Select-Object -Unique) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force; $done += "Deleted the saved credential file $f" }
    }
    Move-ToArchive $HelperState
    Say '== Helper side closed ==' 'Cyan'
    $done | ForEach-Object { Say "  done: $_" 'Green' }
}

function Get-TargetCredential {
    $file = if ($CredentialFile) { $CredentialFile } elseif (Test-Path -LiteralPath $DefaultCredFile) { $DefaultCredFile } else { '' }
    if ($file) { return (Import-Clixml -LiteralPath $file) }
    if ($Json) { Stop-WithError 'No credential. A person must run -Role SaveCredential first (it is encrypted for this Windows user only).' }
    return (Get-Credential -Message 'Login for the PC being rescued (COMPUTER\user, or MicrosoftAccount\you@example.com)')
}

function Connect-Target($s) {
    if (-not (Test-Connection $s.TargetIp -Count 2 -Quiet -ErrorAction SilentlyContinue)) {
        Say "  $($s.TargetIp) does not answer ping. Is the link open on the other PC, and the cable plugged in?" 'Yellow'
    }
    $cred = Get-TargetCredential
    $sess = New-PSSession -ComputerName $s.TargetIp -Credential $cred -ErrorAction Stop
    $name = Invoke-Command -Session $sess { $env:COMPUTERNAME }
    if ($name -eq $env:COMPUTERNAME) { Remove-PSSession $sess; Stop-WithError 'The connection reached THIS computer, not the target. Stopped.' }
    if ($ExpectComputer -and $name -ne $ExpectComputer) { Remove-PSSession $sess; Stop-WithError "Connected to '$name', expected '$ExpectComputer'. Stopped." }
    Say "  Connected to $name." 'Green'
    return @{ Session = $sess; Name = $name }
}

function Write-ActionLog($target, $what) {
    $dir = Join-Path $ToolkitRoot "Reports\Rescue Link\$target"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Add-Content -LiteralPath (Join-Path $dir 'actions.log') -Value ("{0}  {1}  by {2}\{3}" -f (Get-Date -Format s), $what, $env:COMPUTERNAME, $env:USERNAME)
}

function Invoke-Remote($c, [string]$Mode, [switch]$NoPrompt) {
    $engine = $RemoteEngine
    $np = [bool]$NoPrompt
    $text = Invoke-Command -Session $c.Session -ArgumentList $engine, $Mode, $np {
        param($e, $m, $np)
        $outDir = Join-Path (Split-Path $e) 'reports'
        $a = @{ Mode = $m; Json = $true; OutDir = $outDir }; if ($np) { $a.NoPrompt = $true }
        (& (Join-Path $e 'Network Rescue.ps1') @a) -join "`n"
    }
    return $text
}

function Invoke-HelperAction($c, [string]$Name) {
    Write-ActionLog $c.Name $Name
    switch ($Name) {
        'Diagnose' { $t = Invoke-Remote $c 'Diagnose'; if ($Json) { $t } else { Show-Diagnose ($t | ConvertFrom-Json) } }
        'Check'    { $t = Invoke-Remote $c 'Check'; if ($Json) { $t } else { ($t | ConvertFrom-Json).Tests | ForEach-Object { Say ("  {0,-5} {1}  {2}" -f $(if ($_.Pass) { 'PASS' } else { 'FAIL' }), $_.Test, $_.Detail) $(if ($_.Pass) { 'Green' } else { 'Red' }) } } }
        'Status'   { $t = Invoke-Command -Session $c.Session -ArgumentList $TargetState { param($p) Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue }; if ($Json) { $t } else { Say $t } }
        'Collect' {
            Invoke-Remote $c 'Diagnose' | Out-Null; Invoke-Remote $c 'Check' | Out-Null
            $dest = Join-Path $ToolkitRoot ("Reports\Rescue Link\{0}\{1} collect" -f $c.Name, (Get-Date -Format 'yyyy-MM-dd HHmmss'))
            New-Item -ItemType Directory -Force -Path $dest | Out-Null
            Copy-Item -FromSession $c.Session -Path (Join-Path $StateRoot 'reports\*') -Destination $dest -Recurse -Force
            if ($Json) { @{ Folder = $dest; Files = @(Get-ChildItem $dest -Recurse -File | ForEach-Object Name) } | ConvertTo-Json } else { Say "  Copied to $dest" 'Green' }
        }
        'Fix' {
            if ($Json) { Stop-WithError 'Fix changes the target PC, so a person must run it from the menu and type FIX.' }
            $d = Invoke-Remote $c 'Diagnose' | ConvertFrom-Json
            if (-not @($d.DisabledCritical).Count) { Say '  No disabled network services to put back. (Fix only repairs Disabled services and disabled Wi-Fi adapters.)' 'Green' }
            else { Say '  Fix will set these back to their Windows defaults (backups are made first):' 'Cyan'; $d.DisabledCritical | ForEach-Object { Say "    $($_.Service): Disabled -> $($_.Default)" } }
            if ((Read-Host '  Type FIX to repair the target (anything else cancels)') -cne 'FIX') { Say '  Cancelled.' 'Yellow'; return }
            $r = Invoke-Remote $c 'Fix' -NoPrompt | ConvertFrom-Json
            @($r.Done) | ForEach-Object { Say "  done:   $_" 'Green' }; @($r.Failed) | ForEach-Object { Say "  FAILED: $_" 'Red' }
            if ($r.RestartNeeded) { Say '  The target must be restarted once for this to take effect. Restart it yourself when ready, then open the link again and run Check.' 'Yellow' }
            if ($r.Error) { Say "  $($r.Error)" 'Red' }
        }
        'SendFile' {
            $src = Read-Host '  Folder or file on THIS PC to send (for example a Wi-Fi driver folder)'
            if (-not (Test-Path -LiteralPath $src)) { Say '  Not found.' 'Red'; return }
            $inbox = Join-Path $StateRoot 'inbox'
            Invoke-Command -Session $c.Session -ArgumentList $inbox { param($p) New-Item -ItemType Directory -Force -Path $p | Out-Null }
            Copy-Item -ToSession $c.Session -LiteralPath $src -Destination $inbox -Recurse -Force
            Write-ActionLog $c.Name "SendFile $src"
            Say "  Copied to the target: $inbox" 'Green'
        }
        'InstallDriver' {
            $inbox = Join-Path $StateRoot 'inbox'
            $infs = @(Invoke-Command -Session $c.Session -ArgumentList $inbox { param($p) Get-ChildItem -LiteralPath $p -Recurse -Filter *.inf -ErrorAction SilentlyContinue | ForEach-Object FullName })
            if (-not $infs.Count) { Say '  No .inf driver files in the target inbox. Use Send file first (extract the driver package on this PC).' 'Yellow'; return }
            $infs | ForEach-Object { Say "    $_" }
            Say '  Only install drivers downloaded from the PC maker or the chip maker (Dell, HP, Lenovo, Intel, Realtek...).' 'Yellow'
            if ((Read-Host '  Type INSTALL to add and install these drivers on the target') -cne 'INSTALL') { Say '  Cancelled.' 'Yellow'; return }
            Write-ActionLog $c.Name 'InstallDriver'
            $o = Invoke-Command -Session $c.Session -ArgumentList $inbox { param($p) pnputil.exe /add-driver (Join-Path $p '*.inf') /subdirs /install 2>&1 }
            $o | ForEach-Object { Say "  $_" }
        }
        'Command' {
            $cmd = Read-Host '  PowerShell command to run on the target'
            if (-not $cmd) { return }
            $hits = @(Find-ProtectedServiceDisable -Text $cmd)
            if ($hits.Count) { Say "  Refused: this would disable $(($hits.Service) -join ', '), which networking needs." 'Red'; return }
            Say "  On $($c.Name) this will run:  $cmd" 'Cyan'
            if ((Read-Host '  Type RUN to run it') -cne 'RUN') { Say '  Cancelled.' 'Yellow'; return }
            Write-ActionLog $c.Name "Command: $cmd"
            Invoke-Command -Session $c.Session -ArgumentList $cmd { param($x) & ([scriptblock]::Create($x)) 2>&1 | Out-String -Width 200 } | ForEach-Object { Write-Host $_ }
        }
        'Close' {
            Invoke-Command -Session $c.Session -ArgumentList $TaskName { param($t) Start-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue }
            Say '  Asked the target to close its link (it puts its own settings back).' 'Green'
            Remove-PSSession $c.Session -ErrorAction SilentlyContinue
            Close-HelperSide
        }
    }
}

function Show-Diagnose($d) {
    Say "== $($d.Computer): $($d.Model), $($d.OS) ==" 'Cyan'
    if (-not @($d.Findings).Count) { Say '  No problems found.' 'Green' }
    foreach ($f in @($d.Findings)) {
        Say "  [$($f.Severity)] $($f.Title)" $(switch ($f.Severity) { 'Critical' { 'Red' } 'Warning' { 'Yellow' } default { 'Gray' } })
        if ($f.Detail) { Say "      $($f.Detail)" 'DarkGray' }
        if ($f.Fix) { Say "      What to do: $($f.Fix)" }
    }
}

function Start-HelperMenu {
    $s = Open-HelperSide
    $c = Connect-Target $s
    if ($Action) { Invoke-HelperAction $c $Action; if ($Action -ne 'Close') { Remove-PSSession $c.Session -ErrorAction SilentlyContinue }; return }
    $items = @('Diagnose', 'Check', 'Fix', 'Collect', 'SendFile', 'InstallDriver', 'Command', 'Close')
    $help  = @('find out what is wrong (read-only)', 'test Wi-Fi, DNS and HTTPS (read-only)', 'put disabled network services back (type FIX)',
               'copy all reports to this PC (read-only)', 'copy a file or driver folder to the target', 'install drivers from the inbox (type INSTALL)',
               'run one PowerShell command (type RUN)', 'close the link on both PCs and put settings back')
    while ($true) {
        Say ''; Say "== Rescue Link: helping $($c.Name) ==" 'Cyan'
        for ($i = 0; $i -lt $items.Count; $i++) { Say ("  {0}. {1,-14} {2}" -f ($i + 1), $items[$i], $help[$i]) }
        Say '  Q. Quit (leave the link open)'
        $pick = Read-Host '  Choice'
        if ($pick -match '^[qQ]') { Remove-PSSession $c.Session -ErrorAction SilentlyContinue; Say '  The link is still open. It closes by itself, or choose Close next time.' 'Yellow'; return }
        $n = 0
        if ([int]::TryParse($pick, [ref]$n) -and $n -ge 1 -and $n -le $items.Count) {
            try { Invoke-HelperAction $c $items[$n - 1] } catch { Say "  FAILED: $($_.Exception.Message)" 'Red' }
            if ($items[$n - 1] -eq 'Close') { return }
        }
    }
}

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------
$needsAdmin = @('Target', 'Undo', 'HelperUndo')
if ($needsAdmin -contains $Role -and -not (Test-IsAdmin)) { Stop-WithError "-Role $Role needs administrator rights. Right-click PowerShell > Run as administrator." }

switch ($Role) {
    'Target'     { Open-TargetLink }
    'Undo'       { $r = Close-TargetLink; if ($Json) { $r | ConvertTo-Json } }
    'Collect'    { Invoke-LocalCollect }
    'Status'     {
        $t = Read-State $TargetState; $h = Read-State $HelperState
        if ($Json) { @{ Target = $t; Helper = $h } | ConvertTo-Json -Depth 6; break }
        if ($t) { Say "  TARGET link open since $($t.Opened): this PC is $($t.TargetIp), helper $($t.HelperIp). Auto-close at $($t.ExpiresAt)." 'Yellow' }
        if ($h) { Say "  HELPER side set up since $($h.Opened): this PC is $($h.HelperIp), target $($h.TargetIp)." 'Yellow' }
        if (-not $t -and -not $h) { Say '  No Rescue Link is open on this PC.' 'Green' }
    }
    'Helper'     { Start-HelperMenu }
    'HelperUndo' { Close-HelperSide }
    'SaveCredential' {
        $file = if ($CredentialFile) { $CredentialFile } else { $DefaultCredFile }
        New-Item -ItemType Directory -Force -Path (Split-Path $file) | Out-Null
        Get-Credential -Message 'Login for the PC being rescued' | Export-Clixml -LiteralPath $file
        $s = Read-State $HelperState
        if ($s) { try { $s | Add-Member -NotePropertyName CredentialFileCreated -NotePropertyValue $file -Force; Save-Json $s $HelperState } catch { } }
        Say "  Saved (encrypted for $env:USERNAME on $env:COMPUTERNAME only): $file" 'Green'
        Say '  HelperUndo deletes it. Delete it yourself if you never run HelperUndo.' 'Yellow'
    }
}
