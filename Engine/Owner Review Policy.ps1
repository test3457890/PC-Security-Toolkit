# Pure Owner Security Review decisions. This file must not read or change host state;
# callers pass observations in and receive a decision back, so every branch is testable
# with synthetic data on any platform.

# MpCmdRun.exe -Scan returns 0 when no threats are found and 2 when threats are found, but
# 2 is also returned for some errors. A result is accepted only when the exit code and
# MpCmdRun's own output agree and nothing contradicts them. Otherwise it is:
#   "ambiguous"  - the output contains contradictory signals (for example a detection list
#                  together with an error, "found no threats" or exit code 0). Neither clean
#                  nor a confirmed detection; any threat names are only "possible".
#   "incomplete" - no usable evidence either way (errors, empty output, unknown exit code).
# Neither state is ever clean and neither is ever reported as a confirmed detection.
function Get-DefenderScanOutcome {
    param([bool]$TimedOut, $ExitCode, [string]$Output = '')
    if ($TimedOut) {
        return @{ state = 'timed_out'; clean = $null; threats = @(); possibleThreats = @(); message = 'Timed out waiting for Defender. It may still be scanning; check Windows Security > Protection history. No result is claimed.' }
    }
    $threats = @([regex]::Matches($Output, '(?im)^\s*Threat\s*:\s*(\S[^\r\n]*?)\s*$') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    $foundCount = 0
    $m = [regex]::Match($Output, '(?i)\bfound\s+(\d+)\s+threats?\b')
    if ($m.Success) { $foundCount = [int]$m.Groups[1].Value }
    $noThreats = $Output -match '(?i)\bfound\s+no\s+threats\b'
    # Error markers are matched as MpCmdRun prints them, not anywhere in a path, so a folder
    # named "error" does not turn a result ambiguous.
    $errorText = $Output -match '(?im)(CmdTool:\s*Failed|failed with hr\s*=|\b0x8[0-9a-f]{7}\b|^\s*error\b|^\s*scan(\s+was)?\s+(aborted|cancell?ed|interrupted)\b|access is denied)'
    $listed = $Output -match 'LIST OF DETECTED THREATS'
    $detectionSignal = ($foundCount -gt 0 -or $threats.Count -gt 0 -or $listed)
    # The count line and the list must agree when both are present.
    $countMismatch = ($foundCount -gt 0 -and $threats.Count -gt 0 -and $threats.Count -gt $foundCount)
    $exitKnown = ($ExitCode -is [int] -or $ExitCode -is [long])
    if ($exitKnown -and $ExitCode -eq 0 -and $noThreats -and -not $errorText -and -not $detectionSignal) {
        return @{ state = 'no_detections_reported'; clean = $true; threats = @(); possibleThreats = @(); message = 'Defender reported no detections in the selected folder. This covers known signatures only, at this moment.' }
    }
    if ($exitKnown -and $ExitCode -eq 2 -and $detectionSignal -and $threats.Count -gt 0 -and -not $noThreats -and -not $errorText -and -not $countMismatch) {
        return @{ state = 'detections_reported'; clean = $false; threats = $threats; possibleThreats = @(); message = 'Defender reported one or more detections. Open Windows Security > Protection history to review them. The toolkit did not delete or move anything.' }
    }
    $contradictory = ($detectionSignal -and ($noThreats -or $errorText -or -not $exitKnown -or $ExitCode -ne 2 -or $threats.Count -eq 0 -or $countMismatch)) -or
        ($noThreats -and ($errorText -or ($exitKnown -and $ExitCode -ne 0)))
    if ($contradictory) {
        return @{ state = 'ambiguous'; clean = $null; threats = @(); possibleThreats = $threats; message = ("Defender's output was contradictory (exit code {0}). The result is ambiguous: it is NOT clean and NOT a confirmed detection. Check Windows Security > Protection history and scan again." -f $ExitCode) }
    }
    return @{ state = 'incomplete'; clean = $null; threats = @(); possibleThreats = @(); message = ("Defender did not finish with a usable result (exit code {0}). The scan is incomplete, not clean. Check Windows Security > Protection history." -f $ExitCode) }
}

# What a file-level method can and cannot do on the observed media. "Erase" is never
# enabled here; this only decides what to tell the owner.
function Get-DisposalCapability {
    param([string]$MediaType, [string]$BusType)
    $media = if ($MediaType -in @('HDD','SSD','SCM')) { $MediaType } else { 'Unknown' }
    $removableBus = $BusType -in @('USB','SD','MMC','1394')
    if ($media -eq 'HDD' -and -not $removableBus -and $BusType -in @('SATA','ATA','SAS')) {
        return @{
            media = 'HDD'; fileOverwrite = 'candidate_disabled'
            methods = @('Single-pass overwrite of the file''s allocated clusters, then delete - disabled in this build pending independent review. NIST SP 800-88 Rev. 2 describes Clear, Purge and Destroy for whole media; a single-file overwrite is narrower than any of them and is not a NIST-certified sanitization.',
                        'Microsoft Sysinternals SDelete (vendor tool, run manually).')
            limits = 'Copies in backups, File History, shadow copies, cloud sync, temporary files, application caches or remapped sectors are not reached by any file-level method. The toolkit never claims every copy is unrecoverable; for whole-drive retirement follow NIST SP 800-88 Rev. 2 (Purge or Destroy).'
        }
    }
    if ($media -in @('SSD','SCM')) {
        return @{
            media = $media; fileOverwrite = 'not_effective'
            methods = @('Delete the file normally and let TRIM run (Optimize Drives). This makes recovery unlikely but cannot be verified.',
                        'For certainty, encrypt the whole drive with BitLocker before sensitive data is stored, or use the drive maker''s Secure Erase / crypto-erase for the whole drive.')
            limits = 'SSDs remap writes (wear levelling). Overwriting a file usually writes new cells and leaves the old ones intact. No file-level tool can certify removal on an SSD.'
        }
    }
    return @{
        media = 'Unknown'; fileOverwrite = 'unsupported'
        methods = @('Delete normally. If the data is sensitive, encrypt the drive and treat the media as needing whole-drive sanitisation before disposal.')
        limits = 'The storage type could not be verified (virtual disk, USB bridge, RAID, Storage Spaces or missing driver data). No method is offered on unverified media.'
    }
}

# Raw path text that Windows would silently reinterpret. Any hit blocks the request so the
# path the owner typed is exactly the file that is inspected.
function Test-DisposalPathSyntax {
    param([string]$RawPath)
    $issues = New-Object 'System.Collections.Generic.List[string]'
    if (-not $RawPath) { $issues.Add('empty'); return @($issues.ToArray()) }
    if ($RawPath -match '^[\\/]{2}') { $issues.Add('network_or_device_path') }
    if ($RawPath -notmatch '^[A-Za-z]:[\\/]') { $issues.Add('not_absolute_local') }
    if ($RawPath.Length -gt 2 -and $RawPath.Substring(2).Contains(':')) { $issues.Add('alternate_stream_syntax') }
    $segments = @($RawPath.Substring([Math]::Min(3, $RawPath.Length)) -split '[\\/]' | Where-Object { $_ -ne '' })
    foreach ($seg in $segments) {
        if ($seg -in @('.', '..')) { $issues.Add('relative_segment'); break }
    }
    foreach ($seg in $segments) {
        if ($seg -match '[. ]$') { $issues.Add('trailing_dot_or_space'); break }
    }
    foreach ($seg in $segments) {
        if ($seg -match '~[0-9]') { $issues.Add('possible_short_name'); break }
    }
    if ($RawPath -match '[\x00-\x1f*?"<>|]') { $issues.Add('invalid_characters') }
    return @($issues.ToArray())
}

# Files that must never be offered for disposal, even inside Desktop/Documents/Downloads.
function Test-DisposalProtectedPath {
    param([string]$FullPath, [string]$ToolkitRoot, [string[]]$CloudRoots = @())
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    $normal = $FullPath.Replace('/', '\')
    $leaf = ($normal -split '\\')[-1]
    if ($ToolkitRoot) {
        $tk = $ToolkitRoot.Replace('/', '\').TrimEnd('\') + '\'
        if ($normal.StartsWith($tk, [StringComparison]::OrdinalIgnoreCase)) { $reasons.Add('toolkit_file') }
    }
    if ($leaf -imatch '^(desktop\.ini|thumbs\.db|ntuser\..*|usrclass\.dat.*)$') { $reasons.Add('system_profile_file') }
    if ($normal -imatch '\\\.git(\\|$)') { $reasons.Add('version_control_data') }
    if ($normal -imatch '\\(OneDrive( - [^\\]+)?|Dropbox( \([^\\]+\))?|Google Drive|My Drive|iCloudDrive|iCloud Drive|Box|Box Sync|MEGA|pCloud Drive|Nextcloud|ownCloud|Sync)(\\|$)') { $reasons.Add('cloud_synced_copy_likely') }
    foreach ($cloud in $CloudRoots) {
        if (-not $cloud) { continue }
        $c = $cloud.Replace('/', '\').TrimEnd('\') + '\'
        if ($normal.StartsWith($c, [StringComparison]::OrdinalIgnoreCase)) { if ($reasons -notcontains 'cloud_synced_copy_likely') { $reasons.Add('cloud_synced_copy_likely') } }
    }
    if ($leaf -imatch '\.(pst|ost|vhdx?|vmdk|bak|wbcat|avhdx?|vmcx|vmrs)$') { $reasons.Add('container_or_backup_file') }
    return @{ protected = ($reasons.Count -gt 0); reasons = @($reasons.ToArray()) }
}

# Grades a Hyper-V VM for use as a persistent analysis lab from read-only observations.
# Fail closed: every setting must be positively observed in its isolated state. Unknown
# is unsafe. The result is always PRELIMINARY: "meetsMinimum" means only that these
# configuration checks passed. It never means the VM is isolated or safe, because:
#  - a checkpoint's existence says nothing about what state it captured (it may already
#    contain a sample, credentials or a backdoor), and the toolkit cannot inspect it;
#  - a Private virtual switch is not proof of isolation: other VMs on the same switch,
#    host routing, nested virtualization or a later reconfiguration can connect it, so any
#    connected adapter is reported as an issue;
#  - the guest, the hypervisor and the host can have vulnerabilities this check cannot see.
function Get-LabIsolationLimitations {
    return @(
        'Preliminary configuration check only. It does not prove the VM is isolated or safe.',
        'A checkpoint is listed, not verified: the toolkit cannot tell whether it was taken while the VM was clean. Only use a checkpoint you created yourself right after a fresh install from official media.',
        'Hypervisor or guest vulnerabilities, host-side network routing and changes made after this check are not detected.'
    )
}
function Get-LabIsolationAssessment {
    param($Vm)
    $issues = New-Object 'System.Collections.Generic.List[string]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $adapters = $Vm.ConnectedAdapters
    if ($adapters -isnot [int] -or $adapters -lt 0) { $issues.Add('Network adapter state unknown. Treating as connected.') }
    elseif ($adapters -gt 0) {
        $types = @($Vm.SwitchTypes)
        if ($types.Count -ne $adapters -or @($types | Where-Object { $_ -cne 'Private' }).Count -gt 0) {
            $issues.Add('A network adapter is connected to an External, Internal or unknown switch. Disconnect it before handling samples.')
        } else {
            $issues.Add('A network adapter is connected to a Private switch. A Private switch is not proof of isolation (other VMs on it, host routing or later changes can connect it). Disconnect the adapter before handling samples.')
        }
    }
    if ($Vm.GuestServiceInterface -isnot [bool] -or $Vm.GuestServiceInterface) { $issues.Add('Guest Service Interface (host file copy) is enabled or unknown. Disable it.') }
    if ("$($Vm.AutomaticStart)" -cne 'Nothing') { $issues.Add('Automatic start is on or unknown. Set Automatic Start Action to Nothing.') }
    if ($Vm.EnhancedSession -isnot [bool] -or $Vm.EnhancedSession) { $issues.Add('Enhanced session (clipboard and drive redirection) is allowed or unknown. Disable it on the host and use a basic session.') }
    # Shared host hardware. Missing or unreadable information is unknown, never a pass. The collector
    # reports each category it could not read as '<category> unknown'; all three categories must be read.
    $checked = @(); if ($Vm.ContainsKey('SharedDeviceChecks') -and $null -ne $Vm.SharedDeviceChecks) { $checked = @($Vm.SharedDeviceChecks | ForEach-Object { "$_" }) }
    $missingChecks = @(@('disk', 'optical', 'assigned') | Where-Object { $checked -cnotcontains $_ })
    $sharedKnown = $Vm.ContainsKey('SharedDevices') -and $null -ne $Vm.SharedDevices -and $missingChecks.Count -eq 0
    if (-not $sharedKnown) {
        $issues.Add('Shared-device information is unavailable or incomplete (pass-through disks, host optical drives, assigned devices). Treating host devices as passed through until checked. Check them in Hyper-V Manager > Settings.')
    } else {
        $unknown = @($Vm.SharedDevices | Where-Object { "$_" -like '* unknown' })
        $passed = @($Vm.SharedDevices | Where-Object { "$_" -notlike '* unknown' })
        if ($unknown.Count) { $issues.Add('Shared-device information could not be read (' + ($unknown -join ', ') + '). Treating these as passed through until checked in Hyper-V Manager > Settings.') }
        if ($passed.Count) { $issues.Add('Host devices or folders are passed through (' + ($passed -join ', ') + '). Remove them.') }
    }
    if ($Vm.CheckpointCount -isnot [int] -or $Vm.CheckpointCount -lt 1) { $issues.Add('No checkpoint found (or unknown). Create one in Hyper-V Manager right after a fresh install, before handling samples, so you can restore.') }
    else { $notes.Add(("{0} checkpoint(s) exist. Their contents were not verified; do not assume any of them is clean." -f $Vm.CheckpointCount)) }
    foreach ($l in (Get-LabIsolationLimitations)) { $notes.Add($l) }
    return @{ name = $Vm.Name; assessment = 'preliminary'; meetsMinimum = ($issues.Count -eq 0); verifiedIsolated = $false; checkpointVerified = $false
        issues = @($issues.ToArray()); notes = @($notes.ToArray()) }
}

# Compares an observed scheduled task with exactly what the toolkit registers. Any
# difference is reported; the caller refuses to run or trust a task with issues.
function Test-ReviewTaskDefinition {
    param($Observed, $Expected)
    $issues = New-Object 'System.Collections.Generic.List[string]'
    if ("$($Observed.TaskPath)" -cne '\') { $issues.Add('task_path') }
    if ($Observed.ActionCount -ne 1) { $issues.Add('action_count') }
    if ("$($Observed.Execute)" -ine $Expected.Execute) { $issues.Add('action_executable') }
    if (@($Expected.Arguments) -cnotcontains "$($Observed.Arguments)") { $issues.Add('action_arguments') }
    if ("$($Observed.WorkingDirectory)") { $issues.Add('action_working_directory') }
    if ("$($Observed.UserId)" -inotin @($Expected.UserIds)) { $issues.Add('principal_user') }
    if ("$($Observed.LogonType)" -cne 'Interactive') { $issues.Add('principal_logon_type') }
    if ("$($Observed.RunLevel)" -cne 'Limited') { $issues.Add('principal_run_level') }
    if ($Observed.TriggerCount -ne 1 -or "$($Observed.TriggerKind)" -cne 'MSFT_TaskDailyTrigger') { $issues.Add('trigger') }
    elseif ($Observed.DaysInterval -notin @(1, 7, 30)) { $issues.Add('trigger_interval') }
    if ("$($Observed.Integrity)" -cne "$($Expected.Integrity)" -or -not $Expected.Integrity) { $issues.Add('installation_changed_since_registration') }
    return @($issues.ToArray())
}

# Allow rules that let someone other than a trusted account modify the installation. Data
# only: the caller reads ACLs. Broad groups are always flagged. With -TrustedSids the check
# is an allowlist: any other account (a specific other user, a service, an unresolvable SID)
# that holds a modify right is flagged too.
function Get-InstallTrustedSids([string[]]$CurrentUser) {
    # SYSTEM, Administrators, TrustedInstaller, CREATOR OWNER, OWNER RIGHTS, plus the current
    # user. CREATOR OWNER and OWNER RIGHTS stand for the object's owner, which callers check
    # separately with Test-InstallOwner.
    return @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0', 'S-1-3-4') + @($CurrentUser | Where-Object { $_ })
}
function Test-InstallAclRules {
    param([object[]]$Rules, [switch]$Ancestor, [string[]]$TrustedSids)
    $broad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-7', 'S-1-5-2', 'S-1-5-32-546', 'S-1-5-32-547', 'S-1-15-2-1', 'S-1-15-2-2')
    # WriteData 2, AppendData 4, WriteEA 16, DeleteChild 64, WriteAttributes 256, Delete 65536,
    # ChangePermissions 262144, TakeOwnership 524288, GenericAll 0x10000000, GenericWrite 0x40000000.
    $mask = if ($Ancestor) { 64 -bor 262144 -bor 524288 -bor 0x10000000 } else { 2 -bor 4 -bor 16 -bor 64 -bor 256 -bor 65536 -bor 262144 -bor 524288 -bor 0x10000000 -bor 0x40000000 }
    $bad = @()
    foreach ($r in $Rules) {
        if ("$($r.Type)" -ne 'Allow') { continue }
        if (([int64]$r.Rights -band $mask) -eq 0) { continue }
        $sid = "$($r.Sid)"
        if ($sid -in $broad) { $bad += $sid; continue }
        if ($PSBoundParameters.ContainsKey('TrustedSids') -and $sid -notin $TrustedSids) { $bad += $sid }
    }
    return @($bad | Select-Object -Unique)
}
# The owner of a file or folder can always rewrite its permissions, so it must be trusted.
function Test-InstallOwner {
    param([string]$OwnerSid, [string[]]$TrustedSids)
    return ([bool]$OwnerSid -and $OwnerSid -in $TrustedSids -and $OwnerSid -notin @('S-1-3-0', 'S-1-3-4'))
}

# Meaning of Task Scheduler's LastTaskResult. Only 0 is success.
function Get-TaskResultMeaning {
    param([int64]$Code)
    $u = $Code -band 0xFFFFFFFF
    switch ($u) {
        0 { return @{ ok = $true; text = 'Last run succeeded (0x0).' } }
        0x41301 { return @{ ok = $null; text = 'Running now (0x41301).' } }
        0x41303 { return @{ ok = $null; text = 'Has not run yet (0x41303).' } }
        0x41325 { return @{ ok = $null; text = 'Queued (0x41325).' } }
        0x800710E0 { return @{ ok = $false; text = 'Windows refused to start it (0x800710E0): the user may not be signed in, or policy blocks it.' } }
        default { return @{ ok = $false; text = ('Last run failed (0x{0:X}). No review report was written by that run.' -f $u) } }
    }
}

# Hash lookup links send only the SHA-256 the owner chose to share; never the file.
function Get-HashLookupUrl {
    param([string]$Sha256)
    if ($Sha256 -cnotmatch '^[0-9a-f]{64}$') { return $null }
    return 'https://www.virustotal.com/gui/file/' + $Sha256
}

# ---- Persistent analysis cases (pure helpers) -------------------------------------------
# A case is one immutable hash-only record plus append-only event records. Nothing here
# reads, copies, runs or uploads a sample.
function Test-CaseEventText {
    param([string]$Text, [int]$MaxLength = 2000)
    if ([string]::IsNullOrWhiteSpace($Text)) { return 'empty' }
    if ($Text.Length -gt $MaxLength) { return 'too_long' }
    if ($Text -match '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]') { return 'control_characters' }
    return $null
}

function Get-CaseStatusList { return @('open', 'monitoring', 'closed') }

# Folds a case record and its events (any order) into the current view.
function Merge-AnalysisCase {
    param($Case, [object[]]$Events = @())
    $view = [ordered]@{ id = [string]$Case.id; title = [string]$Case.title; sha256 = [string]$Case.sha256
        sizeBytes = $Case.sizeBytes; created = [string]$Case.time; status = 'open'; notes = @(); detections = @()
        tools = @(); lookups = @(); ignored = 0 }
    $ordered = @($Events | Where-Object { $_ -and [string]$_.caseId -ceq $view.id } | Sort-Object { [string]$_.time })
    $view.ignored = @($Events).Count - $ordered.Count
    foreach ($e in $ordered) {
        switch -CaseSensitive ([string]$e.type) {
            'note' { if (-not (Test-CaseEventText $e.text)) { $view.notes += [string]$e.text } else { $view.ignored++ } }
            'status' { if ((Get-CaseStatusList) -ccontains [string]$e.status) { $view.status = [string]$e.status } else { $view.ignored++ } }
            'detection' { if ([string]$e.threatId -match '^\d{1,20}$') { $view.detections += ('{0} {1}' -f $e.threatId, $e.threatName).Trim() } else { $view.ignored++ } }
            'tool' { if (-not (Test-CaseEventText $e.tool 100) -and -not (Test-CaseEventText $e.text)) { $view.tools += ('{0}: {1}' -f $e.tool, $e.text) } else { $view.ignored++ } }
            'lookup_authorized' { $view.lookups += [string]$e.time }
            default { $view.ignored++ }
        }
    }
    return $view
}

# Commands an owner can review and run themselves to build a dedicated analysis VM that
# passes Get-LabIsolationAssessment. Printed only; the toolkit never runs them.
function Get-AnalysisVmPlan {
    param([string]$Name = 'PCST Analysis Lab', [int]$MemoryGB = 4, [int]$DiskGB = 64)
    if ($Name -notmatch '^[A-Za-z0-9 ._-]{1,60}$') { throw 'VM name may use letters, numbers, spaces, dot, dash and underscore.' }
    $q = "'" + $Name + "'"
    return @(
        "New-VM -Name $q -Generation 2 -MemoryStartupBytes ${MemoryGB}GB -NewVHDPath (Join-Path (Get-VMHost).VirtualHardDiskPath '$Name.vhdx') -NewVHDSizeBytes ${DiskGB}GB -NoVHD:`$false",
        "Get-VMNetworkAdapter -VMName $q | Remove-VMNetworkAdapter          # no network at all",
        "Set-VM -Name $q -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Standard",
        "Disable-VMIntegrationService -VMName $q -Name 'Guest Service Interface'   # no host file copy",
        "Set-VMHost -EnableEnhancedSessionMode `$false   # HOST-WIDE: no clipboard, drive or device redirection in VM windows",
        "Set-VMFirmware -VMName $q -EnableSecureBoot On",
        "# Install Windows in the VM from official media, then, before any sample is copied in:",
        "Checkpoint-VM -Name $q -SnapshotName 'Clean baseline'",
        "# Copy samples in only on removable media you then discard, or by rebuilding the VHD. Revert to 'Clean baseline' after every session."
    )
}

# What applying the plan should produce, in the form Get-LabIsolationAssessment reads.
function Get-AnalysisVmPlanExpectedState([string]$Name = 'PCST Analysis Lab') {
    return @{ Name = $Name; ConnectedAdapters = 0; GuestServiceInterface = $false; AutomaticStart = 'Nothing'
        EnhancedSession = $false; SharedDevices = @(); SharedDeviceChecks = @('disk', 'optical', 'assigned'); CheckpointCount = 1 }
}
