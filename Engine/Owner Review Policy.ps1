# Pure Owner Security Review decisions. This file must not read or change host state;
# callers pass observations in and receive a decision back, so every branch is testable
# with synthetic data on any platform.

# MpCmdRun.exe -Scan documents 0 for "no threats found" and 2 for "threats found" when
# remediation is disabled. Anything else is reported as a failure, never as clean.
function Get-DefenderScanOutcome {
    param([bool]$TimedOut, $ExitCode)
    if ($TimedOut) {
        return @{ state = 'timed_out'; clean = $null; message = 'Timed out waiting for Defender. It may still be scanning; check Windows Security > Protection history. No result is claimed.' }
    }
    switch ($ExitCode) {
        0 { return @{ state = 'no_detections_reported'; clean = $true; message = 'Defender reported no detections in the selected folder. This covers known signatures only, at this moment.' } }
        2 { return @{ state = 'detections_reported'; clean = $false; message = 'Defender reported one or more detections. Open Windows Security > Protection history to review them. The toolkit did not delete or move anything.' } }
        default { return @{ state = 'failed'; clean = $null; message = ("Defender did not complete the scan (exit code {0}). No result is claimed." -f $ExitCode) } }
    }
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
            methods = @('Single-pass overwrite of the file''s allocated clusters, then delete (NIST SP 800-88 "Clear" for magnetic media) - disabled in this build pending disposable-VM verification.',
                        'Microsoft Sysinternals SDelete (vendor tool, run manually).')
            limits = 'Copies in backups, File History, shadow copies, cloud sync, temporary files or remapped sectors are not reached by any file-level method.'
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

# Files that must never be offered for disposal, even inside Desktop/Documents/Downloads.
function Test-DisposalProtectedPath {
    param([string]$FullPath, [string]$ToolkitRoot)
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    $normal = $FullPath.Replace('/', '\')
    $leaf = ($normal -split '\\')[-1]
    if ($ToolkitRoot) {
        $tk = $ToolkitRoot.Replace('/', '\').TrimEnd('\') + '\'
        if ($normal.StartsWith($tk, [StringComparison]::OrdinalIgnoreCase)) { $reasons.Add('toolkit_file') }
    }
    if ($leaf -imatch '^(desktop\.ini|thumbs\.db|ntuser\..*|usrclass\.dat.*)$') { $reasons.Add('system_profile_file') }
    if ($normal -imatch '\\\.git(\\|$)') { $reasons.Add('version_control_data') }
    if ($normal -imatch '\\(OneDrive( - [^\\]+)?|Dropbox|Google Drive|iCloudDrive|Box)(\\|$)') { $reasons.Add('cloud_synced_copy_likely') }
    if ($leaf -imatch '\.(pst|ost|vhdx?|vmdk|bak|wbcat)$') { $reasons.Add('container_or_backup_file') }
    return @{ protected = ($reasons.Count -gt 0); reasons = @($reasons.ToArray()) }
}

# Grades a Hyper-V VM for use as a persistent analysis lab from read-only observations.
function Get-LabIsolationAssessment {
    param($Vm)
    $issues = New-Object 'System.Collections.Generic.List[string]'
    if ($Vm.ConnectedAdapters -isnot [int]) { $issues.Add('Network adapter state unknown.') }
    elseif ($Vm.ConnectedAdapters -gt 0) {
        if ($Vm.SwitchTypes -and @($Vm.SwitchTypes | Where-Object { $_ -ne 'Private' }).Count -eq 0) {
            $issues.Add('Connected only to a Private switch (lab network). Acceptable for controlled lab networking; confirm no other VM on it bridges to your network.')
        } else { $issues.Add('A network adapter is connected to an External or Internal switch. Disconnect it before handling samples.') }
    }
    if ($Vm.GuestServiceInterface -ne $false) { $issues.Add('Guest Service Interface (host file copy) is enabled or unknown. Disable it.') }
    if ($Vm.AutomaticStart -and "$($Vm.AutomaticStart)" -ne 'Nothing') { $issues.Add('VM starts automatically with the host. Set Automatic Start Action to Nothing.') }
    if ($Vm.EnhancedSession -ne $false) { $issues.Add('Enhanced session (clipboard/drive redirection) is allowed or unknown. Use basic session for samples.') }
    if ($Vm.CheckpointCount -isnot [int] -or $Vm.CheckpointCount -lt 1) { $issues.Add('No clean checkpoint found. Create one in Hyper-V Manager before handling samples so you can restore.') }
    $blocking = @($issues | Where-Object { $_ -notmatch '^Connected only to a Private switch' })
    return @{ name = $Vm.Name; ready = ($blocking.Count -eq 0); issues = @($issues.ToArray()) }
}

# Hash lookup links send only the SHA-256 the owner chose to share; never the file.
function Get-HashLookupUrl {
    param([string]$Sha256)
    if ($Sha256 -cnotmatch '^[0-9a-f]{64}$') { return $null }
    return 'https://www.virustotal.com/gui/file/' + $Sha256
}
