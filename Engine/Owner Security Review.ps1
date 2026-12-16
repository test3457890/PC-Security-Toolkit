# Windows Owner Mode only. This script has no HTTP listener and accepts no file paths from the dashboard.
# Do not run on school/work/borrowed computers. Uses Windows APIs with current-user privileges.
param([ValidateSet('Menu','ScheduledReview','ScheduledDefenderReview')][string]$Action = 'Menu')
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 started from a PowerShell 7 window inherits PowerShell 7's module
# path, which breaks built-in modules such as Microsoft.PowerShell.Security (signature checks).
if ($PSVersionTable.PSEdition -eq 'Desktop' -and $env:PSModulePath -match '\\PowerShell\\7|\\Documents\\PowerShell\\') {
    $userModules = [Environment]::GetFolderPath('MyDocuments')
    if ($userModules) { $userModules = Join-Path $userModules 'WindowsPowerShell\Modules' }
    $env:PSModulePath = (@([Environment]::GetEnvironmentVariable('PSModulePath', 'Machine'), $userModules) | Where-Object { $_ }) -join ';'
}
# Files the scheduled review runs. The order and format must match Get-ToolkitInstallIntegrity.
$script:IntegrityFileNames = @('Owner Security Review.ps1', 'Browser Inventory.ps1', 'Guest Policy.ps1', 'Owner Review Policy.ps1', 'Owner Disposal Policy.ps1', 'Vendor Verification.ps1')
$script:SupportingModules = @('Browser Inventory.ps1', 'Guest Policy.ps1', 'Owner Review Policy.ps1', 'Vendor Verification.ps1', 'Owner Disposal Policy.ps1')
# Opens every integrity file read-only and keeps it open with read-only sharing, so nobody
# can write, rename or delete it (or rename its folders) until the caller closes the handles.
# Uses only built-in .NET; no supporting module is loaded yet. Returns the combined hash.
function Open-ToolkitIntegrityLocks {
    $locks = New-Object 'System.Collections.Generic.List[System.IO.FileStream]'
    try {
        $lines = foreach ($n in $script:IntegrityFileNames) {
            $full = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot $n))
            if ($full -notmatch '^[A-Za-z]:\\' -or $full.Substring(2).Contains(':')) { throw "Unsupported path for $n." }
            $current = [IO.Path]::GetPathRoot($full)
            foreach ($part in ($full.Substring($current.Length) -split '\\' | Where-Object { $_ })) {
                $current = Join-Path $current $part
                $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$n is reached through a link or junction." }
            }
            if ($item.PSIsContainer) { throw "$n is not a file." }
            $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            $locks.Add($stream)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $digest = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
            $stream.Position = 0
            "{0}:{1}" -f $n, $digest
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $combined = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
        return @{ hash = $combined; locks = $locks }
    } catch {
        foreach ($l in $locks) { $l.Dispose() }
        throw
    }
}
# Scheduled runs: the hash of the files on disk must equal the hash recorded in the registered
# task BEFORE any supporting module is loaded. The files stay locked from hashing until
# loading has finished, so the bytes that were verified are the bytes that are loaded.
$script:BootstrapLocks = $null
try {
    $bootstrap = $null
    try { $bootstrap = Open-ToolkitIntegrityLocks } catch {
        if ($Action -ne 'Menu') {
            [Console]::Error.WriteLine('The toolkit files could not be verified (' + $_.Exception.Message + '). The scheduled review will not run; no supporting module was loaded.')
            exit 3
        }
        # Interactive menu: keep working from unusual locations; scheduling itself re-checks
        # the installation and refuses links, junctions and broad permissions.
    }
    if ($bootstrap) { $script:BootstrapLocks = $bootstrap.locks }
    if ($Action -ne 'Menu') {
        $recorded = $null
        try {
            $bootTask = Get-ScheduledTask -TaskName ('PCSecurityToolkit-Review-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) -TaskPath '\' -ErrorAction Stop
            $tag = [regex]::Match("$($bootTask.Description)", '\[pcst-integrity sha256=([0-9a-f]{64})\]')
            if ($tag.Success) { $recorded = $tag.Groups[1].Value }
        } catch {}
        if (-not $recorded -or $recorded -cne $bootstrap.hash) {
            [Console]::Error.WriteLine('The toolkit files do not match the integrity hash recorded in the registered task, or no task is registered. The scheduled review will not run; no supporting module was loaded.')
            exit 3
        }
    }
    foreach ($module in $script:SupportingModules) { . (Join-Path $PSScriptRoot $module) }
} finally {
    if ($script:BootstrapLocks) { foreach ($l in $script:BootstrapLocks) { $l.Dispose() } }
    $script:BootstrapLocks = $null
}

function Get-OwnerHealth {
    $mp = $null
    try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch {}
    $fw = $null
    try {
        $profiles = @(Get-NetFirewallProfile -ErrorAction Stop)
        if ($profiles.Count -eq 3 -and @($profiles | Where-Object { "$($_.Enabled)" -notin @('True','False') }).Count -eq 0) {
            $fw = (@($profiles | Where-Object { "$($_.Enabled)" -eq 'False' }).Count -eq 0)
        }
    } catch {}
    $detections = $null
    try { $detections = @(Get-MpThreatDetection -ErrorAction Stop).Count } catch {}
    return @{
        schema = 1; time = (Get-Date).ToUniversalTime().ToString('o')
        defenderRealTime = $(if ($null -ne $mp) { $mp.RealTimeProtectionEnabled } else { $null })
        signatureAgeDays = $(if ($null -ne $mp) { $mp.AntivirusSignatureAge } else { $null })
        firewallProfilesEnabled = $fw; defenderDetectionRecords = $detections
        browserInventory = @(Get-ToolkitBrowserInventory)
        disclaimer = 'Observations only; null means unavailable. Detection record count is historical, not active infections.'
    }
}

function Find-VerifiedDefender {
    $script:defenderLookupNote = 'No MpCmdRun.exe found in the Defender platform or Program Files folders.'
    $paths = @()
    $platform = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
    $root = Get-ToolkitLocalItem $platform
    if ($root -and $root.PSIsContainer) {
        $paths += @(Get-ChildItem -LiteralPath $root.FullName -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+(-\d+)?$' } |
            Sort-Object -Property @{Expression={ [version](($_.Name -split '-')[0]) };Descending=$true} |
            Select-Object -First 10 | ForEach-Object { Join-Path $_.FullName 'MpCmdRun.exe' })
    }
    $paths += Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    foreach ($path in $paths) {
        $file = Get-ToolkitLocalItem $path
        if ($file -and -not $file.PSIsContainer) {
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName -ErrorAction Stop
                if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { return $file.FullName }
                $script:defenderLookupNote = ("{0}: signature status {1}." -f $file.FullName, $sig.Status)
            } catch { $script:defenderLookupNote = ("{0}: signature could not be checked ({1})." -f $file.FullName, $_.Exception.Message) }
        }
    }
    return $null
}

function Invoke-CacheReview {
    $rows = @(Get-ToolkitBrowserInventory -IncludeScanTargets)
    $targets = @($rows | ForEach-Object { $_.targets } | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $targets.Count) { Write-Host 'No supported current-user browser cache folders observed.'; return }
    $exe = Find-VerifiedDefender
    if (-not $exe) { Write-Host ('A verified Microsoft Defender command-line scanner was not found. ' + $script:defenderLookupNote); return }
    for ($i=0; $i -lt $targets.Count; $i++) { Write-Host ("{0}: {1}" -f ($i+1), $targets[$i]) }
    $choice = 0
    if (-not [int]::TryParse((Read-Host 'Select one cache folder number (0 cancels)'), [ref]$choice) -or $choice -lt 1 -or $choice -gt $targets.Count) { return }
    $path = $targets[$choice-1]
    Write-Host 'Custom Defender scan requests DisableRemediation; Defender real-time protection may still act independently. No cache is cleared by the toolkit.'
    Write-Host 'Results can contain private paths. They are printed locally, not retained by this script.'
    if ((Read-Host 'Type SCAN to proceed') -cne 'SCAN') { return }
    if (-not (Get-ToolkitLocalItem $path) -or $path -match '["\r\n]') { throw 'Target is unavailable.' }
    # Use the validated local path only; the native command receives fixed options. MpCmdRun
    # is re-verified and held locked until it has started.
    $launch = Start-VerifiedVendorProcess -Path $exe -Vendor 'Microsoft' -Arguments ('-Scan -ScanType 3 -File "' + $path + '" -DisableRemediation') -PassThru -RedirectStandardOutput
    if (-not $launch.ok) { Write-Host ('Defender could not be started safely: ' + $launch.reason); return }
    Write-Host ('Defender scanner verified: signed by {0}, SHA-256 {1}.' -f $launch.organization, $launch.sha256)
    $process = $launch.process
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit(900000)
        $output = ''
        if (-not $timedOut) { $process.WaitForExit(); $output = $stdout.Result + "`n" + $stderr.Result }
        $outcome = Get-DefenderScanOutcome -TimedOut $timedOut -ExitCode $(if ($timedOut) { $null } else { $process.ExitCode }) -Output $output
        if ($outcome.clean -eq $true) { Write-Host $outcome.message } else { Write-Warning $outcome.message }
        foreach ($t in $outcome.threats) { Write-Host ('  Threat name: ' + $t) }
        foreach ($t in $outcome.possibleThreats) { Write-Host ('  Possible threat name (unconfirmed, output was contradictory): ' + $t) }
        Write-Host ("Result state: {0}" -f $outcome.state)
    } finally { $process.Dispose() }
}

function Get-ReviewTaskName {
    return 'PCSecurityToolkit-Review-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}
function Get-ReviewActionArgs([string]$Mode) {
    return '-NoProfile -NonInteractive -File "' + $PSCommandPath + '" -Action ' + $Mode
}
# Hash of the files the scheduled review runs, recorded in the task when it is registered.
function Get-ToolkitInstallIntegrity {
    $lines = foreach ($n in $script:IntegrityFileNames) {
        $f = Get-ToolkitLocalItem (Join-Path $PSScriptRoot $n)
        if (-not $f -or $f.PSIsContainer) { return $null }
        "{0}:{1}" -f $n, (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}
function Get-ReviewTaskIntegrityTag([string]$Description) {
    $m = [regex]::Match("$Description", '\[pcst-integrity sha256=([0-9a-f]{64})\]')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}
# Anyone but the current user, SYSTEM, Administrators or TrustedInstaller who could modify the
# installation (or any folder above it) makes a scheduled task unsafe. Checked when the task is
# registered and again before every scheduled run. Anything that cannot be read fails closed.
function Get-AclRuleSummary($Acl, [switch]$SkipInheritOnly) {
    return @($Acl.Access | Where-Object { -not ($SkipInheritOnly -and ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) } | ForEach-Object {
        $sid = try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "$($_.IdentityReference)" }
        @{ Sid = $sid; Rights = [int64]$_.FileSystemRights; Type = "$($_.AccessControlType)" } })
}
function Get-AclOwnerSid($Acl) {
    try { return ([Security.Principal.NTAccount]$Acl.Owner).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
    try { return $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { return $null }
}
function Get-InstallAclProblems {
    $problems = @()
    $trusted = Get-InstallTrustedSids @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    $engine = Get-Item -LiteralPath $PSScriptRoot -Force
    $root = $engine.Parent
    $targets = @(Get-ChildItem -LiteralPath $engine.FullName -File -Force) + @($engine, $root)
    foreach ($name in $script:IntegrityFileNames) {
        if (-not (Test-Path -LiteralPath (Join-Path $engine.FullName $name) -PathType Leaf)) { $problems += "$name is missing" }
    }
    foreach ($t in $targets) {
        try {
            $acl = Get-Acl -LiteralPath $t.FullName -ErrorAction Stop
            $bad = @(Test-InstallAclRules -Rules (Get-AclRuleSummary $acl) -TrustedSids $trusted)
            if ($bad.Count) { $problems += ("{0} is writable by {1}" -f $t.Name, ($bad -join ', ')) }
            $owner = Get-AclOwnerSid $acl
            if (-not (Test-InstallOwner $owner $trusted)) { $problems += ("{0} is owned by {1}, who could change its permissions" -f $t.Name, $(if ($owner) { $owner } else { 'an unknown account' })) }
        } catch { $problems += ("{0}: permissions could not be read" -f $t.Name) }
    }
    $parent = $root.Parent
    while ($parent) {
        try {
            $acl = Get-Acl -LiteralPath $parent.FullName -ErrorAction Stop
            # An inherit-only entry grants nothing on this folder itself; the folders and
            # files it reaches are checked on their own.
            $bad = @(Test-InstallAclRules -Rules (Get-AclRuleSummary $acl -SkipInheritOnly) -Ancestor -TrustedSids $trusted)
            if ($bad.Count) { $problems += ("parent folder {0} lets {1} replace its contents" -f $parent.FullName, ($bad -join ', ')) }
            $owner = Get-AclOwnerSid $acl
            if (-not (Test-InstallOwner $owner $trusted)) { $problems += ("parent folder {0} is owned by {1}, who could change its permissions" -f $parent.FullName, $(if ($owner) { $owner } else { 'an unknown account' })) }
        } catch { $problems += ("parent folder {0}: permissions could not be read" -f $parent.FullName) }
        $parent = $parent.Parent
    }
    return $problems
}
# Reads the registered task and compares it with what this installation would register.
function Get-ReviewTaskState {
    $task = Get-ScheduledTask -TaskName (Get-ReviewTaskName) -TaskPath '\' -ErrorAction SilentlyContinue
    if (-not $task) { return $null }
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $actions = @($task.Actions)
    $triggers = @($task.Triggers)
    $observed = @{
        TaskPath = $task.TaskPath; ActionCount = $actions.Count
        Execute = $(if ($actions.Count) { $actions[0].Execute }); Arguments = $(if ($actions.Count) { $actions[0].Arguments })
        WorkingDirectory = $(if ($actions.Count) { $actions[0].WorkingDirectory })
        UserId = $task.Principal.UserId; LogonType = [string]$task.Principal.LogonType; RunLevel = [string]$task.Principal.RunLevel
        TriggerCount = $triggers.Count
        TriggerKind = $(if ($triggers.Count) { $triggers[0].CimClass.CimClassName })
        DaysInterval = $(if ($triggers.Count) { $triggers[0].DaysInterval })
        Integrity = Get-ReviewTaskIntegrityTag $task.Description
    }
    $expected = @{
        Execute = $exe
        Arguments = @((Get-ReviewActionArgs 'ScheduledReview'), (Get-ReviewActionArgs 'ScheduledDefenderReview'))
        UserIds = @($identity.Name, $identity.User.Value, ($identity.Name -split '\\')[-1])
        Integrity = Get-ToolkitInstallIntegrity
    }
    $issues = @(Test-ReviewTaskDefinition -Observed $observed -Expected $expected)
    $ours = ($actions.Count -ge 1 -and "$($observed.Execute)" -ieq $exe -and @($expected.Arguments) -ccontains "$($observed.Arguments)")
    return @{ task = $task; issues = $issues; ours = $ours }
}
# Returns the task only when every field matches; otherwise refuses.
function Get-ReviewTask {
    $state = Get-ReviewTaskState
    if (-not $state) { return $null }
    if (-not $state.ours) { throw 'A task with this name exists but does not match this installation. Review it manually in Task Scheduler.' }
    if ($state.issues.Count) { throw ('The registered task was changed after the toolkit created it (' + ($state.issues -join ', ') + '). It will not run. Remove it with option 5 and register it again if you trust this copy.') }
    return $state.task
}
function Show-ReviewSchedule {
    $state = Get-ReviewTaskState
    if (-not $state) { Write-Host 'No registered schedule for this installation.'; return }
    if (-not $state.ours) { throw 'A task with this name exists but does not match this installation. Review it manually in Task Scheduler.' }
    $task = $state.task
    Write-Host ('Reports are saved locally under ' + (Join-Path $env:LOCALAPPDATA 'PC Security Toolkit Reviews'))
    if ($state.issues.Count) { Write-Warning ('Task definition check FAILED: ' + ($state.issues -join ', ') + '. Scheduled runs will refuse to start.') }
    else { Write-Host 'Task definition check passed: current user, Limited, Interactive, fixed action, daily trigger, unchanged installation.' }
    $info = Get-ScheduledTaskInfo -InputObject $task -ErrorAction Stop
    $task | Select-Object TaskName,State | Format-List | Out-Host
    $info | Select-Object LastRunTime,LastTaskResult,NextRunTime | Format-List | Out-Host
    Write-Host ('Last result: ' + (Get-TaskResultMeaning ([int64]$info.LastTaskResult)).text)
}
function Enable-ReviewSchedule {
    if (Get-ReviewTaskState) { Write-Host 'Remove the existing schedule before changing it.'; return }
    $scriptItem = Get-ToolkitLocalItem $PSCommandPath
    if (-not $scriptItem -or $PSCommandPath -match '["\r\n]') { throw 'Unsupported installation path.' }
    $drive = New-Object -TypeName System.IO.DriveInfo -ArgumentList ([IO.Path]::GetPathRoot($scriptItem.FullName))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Install in a stable local folder, not on a removable drive.' }
    $aclProblems = @(Get-InstallAclProblems)
    if ($aclProblems.Count) {
        foreach ($p in $aclProblems) { Write-Warning $p }
        throw 'Other users could change this copy of the toolkit, so a scheduled task would run code they control. Move the toolkit into a folder only you can write to (for example under your user profile) and try again.'
    }
    $integrity = Get-ToolkitInstallIntegrity
    if (-not $integrity) { throw 'The toolkit files needed by the schedule are incomplete.' }
    $days = 0
    if (-not [int]::TryParse((Read-Host 'Review interval in days (1, 7, 30)'), [ref]$days) -or $days -notin @(1,7,30)) { return }
    $mode = 'ScheduledReview'
    Write-Host 'Default: collect only security status and browser counts. Optional Defender QuickScan follows existing Defender remediation policy.'
    if ((Read-Host 'Type QUICKSCAN for Defender scanning, or press Enter for review only') -ceq 'QUICKSCAN') {
        $mode = 'ScheduledDefenderReview'
        Write-Warning 'Defender can quarantine detected files under its own policy. This toolkit never overrides that policy.'
    }
    if ((Read-Host "Register a visible limited task at noon every $days day(s)? Type ENABLE") -cne 'ENABLE') { return }
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $taskAction = New-ScheduledTaskAction -Execute $exe -Argument (Get-ReviewActionArgs $mode)
    $trigger = New-ScheduledTaskTrigger -Daily -DaysInterval $days -At ([datetime]::Today.AddHours(12))
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
    Register-ScheduledTask -TaskName (Get-ReviewTaskName) -TaskPath '\' -Action $taskAction -Trigger $trigger -Principal $principal -Settings $settings -Description "PC Security Toolkit owner opt-in review; visible, current user only. [pcst-integrity sha256=$integrity]" -ErrorAction Stop | Out-Null
    $state = Get-ReviewTaskState
    if (-not $state -or $state.issues.Count) { throw ('The registered task does not match what was requested: ' + $(if ($state) { $state.issues -join ', ' } else { 'missing' })) }
    Show-ReviewSchedule
}
function Disable-ReviewSchedule {
    # Removal is allowed for a task whose action is this installation even if other fields
    # drifted (removing it can only reduce risk). A foreign task is never touched.
    $state = Get-ReviewTaskState
    if (-not $state) { Write-Host 'No registered schedule.'; return }
    if (-not $state.ours) { throw 'A task with this name exists but does not match this installation. Review it manually in Task Scheduler.' }
    $task = $state.task
    if ($state.issues.Count) { Write-Warning ('The registered task differs from what the toolkit created: ' + ($state.issues -join ', ')) }
    if ($task.State -eq 'Running') { Write-Warning 'A review is running. Wait for it to finish before removing the schedule.'; return }
    if ((Read-Host 'Remove this toolkit schedule? Type REMOVE') -cne 'REMOVE') { return }
    Unregister-ScheduledTask -InputObject $task -Confirm:$false -ErrorAction Stop
    if (Get-ReviewTask) { throw 'Schedule removal not verified.' }
    Write-Host 'Schedule removed. Last review report is retained.'
}
function Get-ReviewReportPath([ValidateSet('review','case','caseevent')][string]$Kind = 'review') {
    $parent = Get-ToolkitLocalItem $env:LOCALAPPDATA
    if (-not $parent -or -not $parent.PSIsContainer) { throw 'Local app data is unavailable.' }
    $folder = Join-Path $parent.FullName 'PC Security Toolkit Reviews'
    if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null }
    $safe = Get-ToolkitLocalItem $folder
    if (-not $safe -or -not $safe.PSIsContainer) { throw 'Unsafe report directory.' }
    # Create a new report with a unique name; never replace a pre-existing file/link.
    return Join-Path $safe.FullName ("{0}-{1}.json" -f $Kind,[guid]::NewGuid().ToString('N'))
}
function Write-OwnerRecord([string]$Path, $Record) {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Record | ConvertTo-Json -Depth 6))
    $stream = [IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush() } finally { $stream.Dispose() }
}
function Invoke-ScheduledReview([bool]$WithDefender) {
    $task = Get-ReviewTask
    if (-not $task) { throw 'No registered owner schedule. No scan was started.' }
    $expected = if ($WithDefender) { 'ScheduledDefenderReview' } else { 'ScheduledReview' }
    if ($task.Actions[0].Arguments -cne (Get-ReviewActionArgs $expected)) { throw 'Registered schedule mode mismatch.' }
    # Permissions can be widened after registration without changing any file, so they are
    # checked again before every run.
    $aclProblems = @(Get-InstallAclProblems)
    if ($aclProblems.Count) {
        foreach ($p in $aclProblems) { [Console]::Error.WriteLine($p) }
        throw 'Other accounts could now change this copy of the toolkit. The scheduled review will not run. Fix the folder permissions, then remove and register the schedule again.'
    }
    $report = Get-OwnerHealth
    $report.defenderQuickScan = 'not_requested'
    if ($WithDefender) {
        try {
            Start-MpScan -ScanType QuickScan -ErrorAction Stop
            $report.defenderQuickScan = 'command_completed_review_defender_history'
        } catch { $report.defenderQuickScan = 'failed_or_unavailable' }
    }
    $path = Get-ReviewReportPath
    Write-OwnerRecord -Path $path -Record $report
    if ($report.defenderQuickScan -eq 'failed_or_unavailable') { exit 1 }
}

function Show-QuarantineReview {
    try {
        $detections = @(Get-MpThreatDetection -ErrorAction Stop)
        Write-Host ("Defender returned {0} historical detection record(s). This does not establish current quarantine state." -f $detections.Count)
        $detections | Select-Object ThreatID,InitialDetectionTime,LastThreatStatusChangeTime,ActionSuccess | Format-Table -AutoSize | Out-Host
    } catch { Write-Host 'Defender detection records unavailable.' }
    $exe = Find-VerifiedDefender
    if ($exe) {
        # Read-only listing of Defender's own quarantine. Usually needs an elevated prompt.
        try {
            $launch = Start-VerifiedVendorProcess -Path $exe -Vendor 'Microsoft' -Arguments '-Restore -ListAll' -PassThru -RedirectStandardOutput
            if (-not $launch.ok) { throw 'unverified' }
            $p = $launch.process
            $text = $p.StandardOutput.ReadToEndAsync()
            $null = $p.StandardError.ReadToEndAsync()
            if (-not $p.WaitForExit(120000)) { try { $p.Kill() } catch {}; throw 'timeout' }
            $listing = @(($text.Result -split "`r?`n") | Select-Object -First 200)
            if ($p.ExitCode -eq 0) { Write-Host 'Defender quarantine (read-only list):'; $listing | Out-Host }
            else { Write-Host 'Defender quarantine list unavailable without administrator rights. Use Windows Security > Protection history.' }
        } catch { Write-Host 'Defender quarantine list unavailable.' }
    }
    Write-Host 'Review, restore or remove quarantined items through Windows Security > Protection history. No file is restored, copied or deleted by this tool.'
    if ((Read-Host 'Open Windows Security? Type OPEN') -ceq 'OPEN') { Start-Process 'windowsdefender:' }
}

function Show-PersistentLabReview {
    try {
        $vms = @(Get-VM -ErrorAction Stop)
        if (-not $vms.Count) { Write-Host 'No accessible Hyper-V VMs.'; return }
        $enhanced = $null
        try { $enhanced = [bool](Get-VMHost -ErrorAction Stop).EnableEnhancedSessionMode } catch {}
        foreach ($vm in $vms) {
            $adapters = @(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
            $connected = @($adapters | Where-Object { $_.SwitchName })
            $switchTypes = @()
            foreach ($a in $connected) {
                try { $switchTypes += [string](Get-VMSwitch -Name $a.SwitchName -ErrorAction Stop | Select-Object -First 1).SwitchType } catch { $switchTypes += 'Unknown' }
            }
            $services = @(Get-VMIntegrationService -VM $vm -ErrorAction Stop)
            $guestFileCopy = @($services | Where-Object { $_.Name -eq 'Guest Service Interface' })
            $guestCopy = if ($guestFileCopy.Count -eq 1) { [bool]$guestFileCopy[0].Enabled } else { $null }
            $checkpoints = $null
            try { $checkpoints = @(Get-VMSnapshot -VM $vm -ErrorAction Stop) } catch {}
            # Host hardware handed to the VM. Each category is recorded as checked only if it was read;
            # anything that cannot be read (including a missing cmdlet) is reported as unknown, never as a pass.
            $shared = @(); $checks = @()
            try { $shared += @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop | Where-Object { $null -ne $_.DiskNumber } | ForEach-Object { 'pass-through disk' }) } catch { $shared += 'disk passthrough unknown' }
            $checks += 'disk'
            try { $shared += @(Get-VMDvdDrive -VM $vm -ErrorAction Stop | Where-Object { $_.DvdMediaType -eq 'PassThrough' } | ForEach-Object { 'host optical drive' }) } catch { $shared += 'optical drive unknown' }
            $checks += 'optical'
            if (Get-Command Get-VMAssignableDevice -ErrorAction SilentlyContinue) {
                try { $shared += @(Get-VMAssignableDevice -VM $vm -ErrorAction Stop | ForEach-Object { 'assigned PCI device' }) } catch { $shared += 'assigned devices unknown' }
            } else { $shared += 'assigned devices unknown' }
            $checks += 'assigned'
            $assessment = Get-LabIsolationAssessment @{
                Name = $vm.Name; ConnectedAdapters = $connected.Count; SwitchTypes = $switchTypes
                GuestServiceInterface = $guestCopy; AutomaticStart = [string]$vm.AutomaticStartAction
                EnhancedSession = $enhanced; SharedDevices = $shared; SharedDeviceChecks = $checks
                CheckpointCount = $(if ($null -ne $checkpoints) { $checkpoints.Count } else { $null })
            }
            Write-Host ''
            Write-Host ("VM: {0}  State: {1}  Preliminary minimum configuration checks passed: {2}" -f $vm.Name, $vm.State, $(if ($assessment.meetsMinimum) { 'yes (preliminary; isolation is NOT verified)' } else { 'no' }))
            foreach ($issue in $assessment.issues) { Write-Host ('  - ' + $issue) }
            foreach ($note in $assessment.notes) { Write-Host ('  note: ' + $note) }
            if ($checkpoints) {
                Write-Host '  Checkpoints (listed only; contents NOT verified clean. Restore in Hyper-V Manager > Checkpoints > Apply):'
                $checkpoints | Sort-Object CreationTime | ForEach-Object { Write-Host ("    {0}  {1}" -f $_.CreationTime, $_.Name) }
            }
        }
    } catch { Write-Host 'Hyper-V inventory is unavailable. Do not infer isolation from this result.' }
    Write-Host 'Review only. Use a dedicated VM, no host credentials/shared folders, no connected adapters, no enhanced session or automatic startup. This tool does not start or modify VMs or import malware.'
    $console = Join-Path $env:SystemRoot 'System32\virtmgmt.msc'
    if ((Test-Path -LiteralPath $console -PathType Leaf) -and (Read-Host 'Open Hyper-V Manager for manual review? Type OPEN') -ceq 'OPEN') {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\mmc.exe') -ArgumentList ('"' + $console + '"')
    }
}
function New-AnalysisCase {
    Write-Host 'Create a persistent local hash-only case for an explicitly selected personal file. No sample is moved, copied, executed, or uploaded.'
    $path = (Read-Host 'Absolute file path in your Desktop, Documents or Downloads (Enter cancels)').Trim('"')
    if (-not $path) { return }
    $syntax = @(Test-DisposalPathSyntax $path)
    if ($syntax.Count) { throw ('Path not accepted (' + ($syntax -join ', ') + ').') }
    $full = [IO.Path]::GetFullPath($path)
    $final = Get-FinalFilesystemPath $full
    if (-not $final -or -not [string]::Equals($final, $full, [StringComparison]::OrdinalIgnoreCase)) { throw 'The path is an alias of another location or could not be resolved.' }
    $allowed = $false
    foreach ($folder in @([Environment]::GetFolderPath('DesktopDirectory'),[Environment]::GetFolderPath('MyDocuments'),(Join-Path $env:USERPROFILE 'Downloads'))) {
        if ($folder) {
            $approvedRoot = [IO.Path]::GetFullPath($folder).TrimEnd('\') + '\'
            if ($full.StartsWith($approvedRoot,[StringComparison]::OrdinalIgnoreCase)) { $allowed = $true }
        }
    }
    if (-not $allowed) { throw 'File is outside approved personal folders.' }
    $file = Get-ToolkitLocalItem $full
    if (-not $file -or $file.PSIsContainer -or $file.Length -gt 100MB) { throw 'Unavailable, linked, unsupported or over 100 MiB.' }
    Write-Host ("Selected {0} ({1} bytes). The case saves only a SHA-256 hash, byte count and timestamp." -f $file.Name,$file.Length)
    if ((Read-Host 'Type HASH to read the file without executing and save a local case record') -cne 'HASH') { return }
    $file = Get-ToolkitLocalItem $full
    if (-not $file -or $file.PSIsContainer -or $file.Length -gt 100MB) { throw 'File changed or unavailable.' }
    $handle = [IO.File]::Open($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        if ($handle.Length -gt 100MB) { throw 'File changed or exceeds the limit.' }
        $size = $handle.Length
        $hash = ([BitConverter]::ToString($sha.ComputeHash($handle))).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose(); $handle.Dispose() }
    $title = (Read-Host 'Short case title (optional, stored locally)')
    if (Test-CaseEventText $title 120) { $title = '' }
    $caseId = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $output = Get-ReviewReportPath 'case'
    Write-OwnerRecord -Path $output -Record @{schema=2;id=$caseId;title=$title;time=(Get-Date).ToUniversalTime().ToString('o');sha256=$hash;sizeBytes=$size;note='Hash-only record; not a malware verdict or quarantine.'}
    Write-Host "Case $caseId saved: $output"
    $lookup = Get-HashLookupUrl $hash
    Write-Host 'Optional: look up this SHA-256 on VirusTotal. Only the hash is sent; the file is never uploaded. Nothing is sent unless you type LOOKUP.'
    if ($lookup -and (Read-Host 'Type LOOKUP to open the hash page, or press Enter to skip') -ceq 'LOOKUP') {
        Add-AnalysisCaseEvent $caseId @{ type = 'lookup_authorized'; service = 'VirusTotal hash page' }
        Start-Process $lookup
    }
}
function Show-AnalysisCases {
    $cases = @(Read-AnalysisCases)
    if (-not $cases.Count) { Write-Host 'No saved cases.'; return }
    foreach ($c in $cases) {
        Write-Host ('[{0}] {1}  {2}  {3}  {4} bytes  {5}' -f $c.status, $c.id, $c.created, $c.sha256, $c.sizeBytes, $c.title)
        foreach ($n in $c.notes) { Write-Host ('    note: ' + $n) }
        foreach ($d in $c.detections) { Write-Host ('    Defender detection: ' + $d) }
        foreach ($t in $c.tools) { Write-Host ('    manual tool: ' + $t) }
        foreach ($l in $c.lookups) { Write-Host ('    hash lookup authorized: ' + $l) }
        if ($c.ignored) { Write-Host ('    {0} unreadable or invalid event record(s) ignored' -f $c.ignored) }
    }
    Write-Host 'Analysis tools (open manually inside your isolated VM, never on this PC): Sysinternals Sigcheck, Autoruns and Process Monitor; Microsoft Defender submission portal for false positives or missed detections.'
}
function Get-CaseFolder {
    $folder = Join-Path $env:LOCALAPPDATA 'PC Security Toolkit Reviews'
    $item = Get-ToolkitLocalItem $folder
    if (-not $item -or -not $item.PSIsContainer) { return $null }
    return $item.FullName
}
function Read-AnalysisCases {
    $folder = Get-CaseFolder
    if (-not $folder) { return @() }
    $events = @(Get-ChildItem -LiteralPath $folder -Filter 'caseevent-*.json' -File -ErrorAction SilentlyContinue | ForEach-Object {
        try { Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null } })
    $cases = @(Get-ChildItem -LiteralPath $folder -Filter 'case-*.json' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 200 | ForEach-Object {
        try {
            $c = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            # Schema 1 records have no id: use the file name so they can still take events.
            if (-not $c.id) { $c | Add-Member -NotePropertyName id -NotePropertyValue ($_.BaseName.Substring(5)) -Force }
            Merge-AnalysisCase -Case $c -Events $events
        } catch { $null } })
    return @($cases | Where-Object { $_ })
}
function Add-AnalysisCaseEvent([string]$CaseId, [hashtable]$Event) {
    $Event.caseId = $CaseId
    $Event.time = (Get-Date).ToUniversalTime().ToString('o')
    $Event.schema = 1
    Write-OwnerRecord -Path (Get-ReviewReportPath 'caseevent') -Record $Event
}
function Update-AnalysisCase {
    $cases = @(Read-AnalysisCases)
    if (-not $cases.Count) { Write-Host 'No saved cases.'; return }
    for ($i = 0; $i -lt $cases.Count; $i++) { Write-Host ('{0}: [{1}] {2} {3}' -f ($i + 1), $cases[$i].status, $cases[$i].id, $cases[$i].sha256) }
    $n = 0
    if (-not [int]::TryParse((Read-Host 'Case number (Enter cancels)'), [ref]$n) -or $n -lt 1 -or $n -gt $cases.Count) { return }
    $case = $cases[$n - 1]
    $choice = Read-Host 'N add note | S set status | D link a Defender detection | T record a manual tool result'
    switch -CaseSensitive ($choice.ToUpperInvariant()) {
        'N' {
            $text = Read-Host 'Note (max 2000 characters; stored locally)'
            $bad = Test-CaseEventText $text
            if ($bad) { Write-Host "Note not saved ($bad)."; return }
            Add-AnalysisCaseEvent $case.id @{ type = 'note'; text = $text }
        }
        'S' {
            $status = (Read-Host ('Status: ' + ((Get-CaseStatusList) -join ', '))).Trim().ToLowerInvariant()
            if (-not ((Get-CaseStatusList) -ccontains $status)) { Write-Host 'Unknown status; nothing saved.'; return }
            Add-AnalysisCaseEvent $case.id @{ type = 'status'; status = $status }
        }
        'D' {
            # Quarantine stays with Defender; this only records which detection relates to the case.
            $threats = @()
            try { $threats = @(Get-MpThreat -ErrorAction Stop | Select-Object -First 50) } catch { Write-Host 'Defender threat records unavailable.'; return }
            if (-not $threats.Count) { Write-Host 'Defender reports no threat records.'; return }
            for ($i = 0; $i -lt $threats.Count; $i++) { Write-Host ('{0}: {1} {2}' -f ($i + 1), $threats[$i].ThreatID, $threats[$i].ThreatName) }
            $t = 0
            if (-not [int]::TryParse((Read-Host 'Detection number'), [ref]$t) -or $t -lt 1 -or $t -gt $threats.Count) { return }
            Add-AnalysisCaseEvent $case.id @{ type = 'detection'; threatId = [string]$threats[$t - 1].ThreatID; threatName = [string]$threats[$t - 1].ThreatName }
        }
        'T' {
            $tool = Read-Host 'Tool you ran yourself inside the isolated VM (for example Sigcheck)'
            $text = Read-Host 'What it showed (max 2000 characters)'
            if ((Test-CaseEventText $tool 100) -or (Test-CaseEventText $text)) { Write-Host 'Not saved (empty, too long or control characters).'; return }
            Add-AnalysisCaseEvent $case.id @{ type = 'tool'; tool = $tool; text = $text }
        }
        default { return }
    }
    Write-Host 'Case updated (append-only record).'
}
function Show-AnalysisVmPlan {
    Write-Host 'Commands to build a dedicated, offline analysis VM. Review them; the toolkit does not run them.'
    Write-Host 'Run them yourself in an elevated PowerShell on a PC with Hyper-V, then use option 7 to check the VM.'
    Get-AnalysisVmPlan | ForEach-Object { Write-Host ('  ' + $_) }
    Write-Host 'Meeting these checks reduces risk; it does not make running malware safe. Never open samples on this PC.'
}
if ($Action -eq 'ScheduledReview') { Invoke-ScheduledReview $false; exit }
if ($Action -eq 'ScheduledDefenderReview') { Invoke-ScheduledReview $true; exit }
if ((Read-Host 'Is this a computer you own and control? Type YES') -cne 'YES') { exit }
while ($true) {
    Write-Host ''
    Write-Host 'PC Security Toolkit - Owner Security Review'
    Write-Host '1 Status and browser inventory | 2 Scan one browser cache with Defender'
    Write-Host '3 Schedule review/Defender QuickScan | 4 Schedule status | 5 Remove schedule'
    Write-Host '6 Defender detection history and quarantine | 7 Persistent VM isolation review | 8 Secure disposal preflight'
    Write-Host '9 Create hash-only analysis case | 10 List analysis cases | 11 Update a case | 12 Analysis VM setup commands | 0 Exit'
    $choice = Read-Host 'Choose an action'
    # End of input (closed console or piped input) exits instead of looping forever.
    if ($null -eq $choice) { exit }
    try {
        switch ($choice) {
            '1' { Get-OwnerHealth | ConvertTo-Json -Depth 6 | Out-Host }
            '2' { Invoke-CacheReview }
            '3' { Enable-ReviewSchedule }
            '4' { Show-ReviewSchedule }
            '5' { Disable-ReviewSchedule }
            '6' { Show-QuarantineReview }
            '7' { Show-PersistentLabReview }
            '8' { Invoke-DisposalPreflight }
            '9' { New-AnalysisCase }
            '10' { Show-AnalysisCases }
            '11' { Update-AnalysisCase }
            '12' { Show-AnalysisVmPlan }
            '0' { exit }
            default { Write-Host 'Choose 0 through 10.' }
        }
    } catch { Write-Warning ('Action failed or is unavailable: ' + $_.Exception.Message) }
}
