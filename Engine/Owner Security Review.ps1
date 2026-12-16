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
. (Join-Path $PSScriptRoot 'Browser Inventory.ps1')
. (Join-Path $PSScriptRoot 'Owner Review Policy.ps1')
. (Join-Path $PSScriptRoot 'Owner Disposal Policy.ps1')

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
    # Use the validated local path only; the native command receives fixed options.
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = '-Scan -ScanType 3 -File "' + $path + '" -DisableRemediation'
    $psi.UseShellExecute = $false
    $process = [Diagnostics.Process]::Start($psi)
    try {
        $timedOut = -not $process.WaitForExit(900000)
        $outcome = Get-DefenderScanOutcome -TimedOut $timedOut -ExitCode $(if ($timedOut) { $null } else { $process.ExitCode })
        if ($outcome.clean -eq $false) { Write-Warning $outcome.message } else { Write-Host $outcome.message }
        Write-Host ("Result state: {0}" -f $outcome.state)
    } finally { $process.Dispose() }
}

function Get-ReviewTaskName {
    return 'PCSecurityToolkit-Review-' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}
function Get-ReviewActionArgs([string]$Mode) {
    return '-NoProfile -NonInteractive -File "' + $PSCommandPath + '" -Action ' + $Mode
}
function Get-ReviewTask {
    $task = Get-ScheduledTask -TaskName (Get-ReviewTaskName) -TaskPath '\' -ErrorAction SilentlyContinue
    if (-not $task) { return $null }
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $actions = @($task.Actions)
    if ($actions.Count -ne 1 -or $actions[0].Execute -ine $exe -or
        $actions[0].Arguments -notin @((Get-ReviewActionArgs 'ScheduledReview'),(Get-ReviewActionArgs 'ScheduledDefenderReview'))) {
        throw 'A task with this name exists but does not match this installation. Review it manually in Task Scheduler.'
    }
    return $task
}
function Show-ReviewSchedule {
    $task = Get-ReviewTask
    if (-not $task) { Write-Host 'No registered schedule for this installation.'; return }
    Write-Host ('Reports are saved locally under ' + (Join-Path $env:LOCALAPPDATA 'PC Security Toolkit Reviews'))
    $info = Get-ScheduledTaskInfo -InputObject $task -ErrorAction Stop
    $task | Select-Object TaskName,State | Format-List | Out-Host
    $info | Select-Object LastRunTime,LastTaskResult,NextRunTime | Format-List | Out-Host
}
function Enable-ReviewSchedule {
    if (Get-ReviewTask) { Write-Host 'Remove the existing schedule before changing it.'; return }
    $scriptItem = Get-ToolkitLocalItem $PSCommandPath
    if (-not $scriptItem -or $PSCommandPath -match '["\r\n]') { throw 'Unsupported installation path.' }
    $drive = New-Object -TypeName System.IO.DriveInfo -ArgumentList ([IO.Path]::GetPathRoot($scriptItem.FullName))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Install in a stable local folder, not on a removable drive.' }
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
    Register-ScheduledTask -TaskName (Get-ReviewTaskName) -TaskPath '\' -Action $taskAction -Trigger $trigger -Principal $principal -Settings $settings -Description 'PC Security Toolkit owner opt-in review; visible, current user only.' -ErrorAction Stop | Out-Null
    Show-ReviewSchedule
}
function Disable-ReviewSchedule {
    $task = Get-ReviewTask
    if (-not $task) { Write-Host 'No registered schedule.'; return }
    if ($task.State -eq 'Running') { Write-Warning 'A review is running. Wait for it to finish before removing the schedule.'; return }
    if ((Read-Host 'Remove this toolkit schedule? Type REMOVE') -cne 'REMOVE') { return }
    Unregister-ScheduledTask -InputObject $task -Confirm:$false -ErrorAction Stop
    if (Get-ReviewTask) { throw 'Schedule removal not verified.' }
    Write-Host 'Schedule removed. Last review report is retained.'
}
function Get-ReviewReportPath([ValidateSet('review','case')][string]$Kind = 'review') {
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
            $listing = @(& $exe -Restore -ListAll 2>&1 | Select-Object -First 200)
            if ($LASTEXITCODE -eq 0) { Write-Host 'Defender quarantine (read-only list):'; $listing | Out-Host }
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
            $assessment = Get-LabIsolationAssessment @{
                Name = $vm.Name; ConnectedAdapters = $connected.Count; SwitchTypes = $switchTypes
                GuestServiceInterface = $guestCopy; AutomaticStart = [string]$vm.AutomaticStartAction
                EnhancedSession = $enhanced; CheckpointCount = $(if ($null -ne $checkpoints) { $checkpoints.Count } else { $null })
            }
            Write-Host ''
            Write-Host ("VM: {0}  State: {1}  Lab-ready: {2}" -f $vm.Name, $vm.State, $(if ($assessment.ready) { 'yes' } else { 'no' }))
            foreach ($issue in $assessment.issues) { Write-Host ('  - ' + $issue) }
            if ($checkpoints) {
                Write-Host '  Checkpoints (restore them in Hyper-V Manager > Checkpoints > Apply):'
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
    if ($path -notmatch '^[A-Za-z]:\\' -or $path.Substring(2).Contains(':')) { throw 'Only local absolute file paths are supported.' }
    $full = [IO.Path]::GetFullPath($path)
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
    $output = Get-ReviewReportPath 'case'
    Write-OwnerRecord -Path $output -Record @{schema=1;time=(Get-Date).ToUniversalTime().ToString('o');sha256=$hash;sizeBytes=$size;note='Hash-only record; not a malware verdict or quarantine.'}
    Write-Host "Case saved: $output"
    $lookup = Get-HashLookupUrl $hash
    Write-Host 'Optional: look up this SHA-256 on VirusTotal. Only the hash is sent; the file is never uploaded.'
    if ($lookup -and (Read-Host 'Type LOOKUP to open the hash page, or press Enter to skip') -ceq 'LOOKUP') { Start-Process $lookup }
}
function Show-AnalysisCases {
    $folder = Join-Path $env:LOCALAPPDATA 'PC Security Toolkit Reviews'
    $item = Get-ToolkitLocalItem $folder
    if (-not $item -or -not $item.PSIsContainer) { Write-Host 'No saved cases.'; return }
    $cases = @(Get-ChildItem -LiteralPath $item.FullName -Filter 'case-*.json' -File -ErrorAction Stop | Sort-Object LastWriteTime | Select-Object -Last 50)
    if (-not $cases.Count) { Write-Host 'No saved cases.'; return }
    foreach ($c in $cases) {
        try { $d = Get-Content -LiteralPath $c.FullName -Raw -Encoding UTF8 | ConvertFrom-Json; Write-Host ("{0}  {1}  {2} bytes" -f $d.time, $d.sha256, $d.sizeBytes) }
        catch { Write-Host ("{0}: unreadable record" -f $c.Name) }
    }
    Write-Host 'Analysis tools (open manually inside your isolated VM, never on this PC): Sysinternals Sigcheck, Autoruns and Process Monitor; Microsoft Defender submission portal for false positives or missed detections.'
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
    Write-Host '9 Create hash-only analysis case | 10 List analysis cases | 0 Exit'
    try {
        switch (Read-Host 'Choose an action') {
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
            '0' { exit }
            default { Write-Host 'Choose 0 through 10.' }
        }
    } catch { Write-Warning ('Action failed or is unavailable: ' + $_.Exception.Message) }
}
