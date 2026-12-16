# Pure decision function for owner-selected file disposal preflight.
# No erase action is exposed until Windows VM safety validation is complete.
function Get-DisposalDecision($Evidence) {
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    foreach ($field in @('ownedScope','notProtected','regularFile','localFixed','safePath','singleLink','noAlternateStreams','safeAttributes','exclusiveAccess','ntfs','verifiedHdd')) {
        if ($Evidence[$field] -ne $true) { $reasons.Add($field) }
    }
    return @{ eligibleForHddMethodReview = ($reasons.Count -eq 0); blockedBy = @($reasons.ToArray()); eraseEnabled = $false }
}

function Invoke-DisposalPreflight {
    Write-Host 'Read-only file disposal preflight. No file is overwritten, removed, or opened for writing.'
    Write-Host 'Only an individual file in your own Desktop, Documents or Downloads directory may qualify.'
    $path = (Read-Host 'Enter an absolute file path, or press Enter to cancel').Trim('"')
    if (-not $path) { return }
    $e = @{}
    $mediaType = 'Unknown'; $busType = 'Unknown'
    try {
        if ($path -notmatch '^[A-Za-z]:\\' -or $path.Substring(2).Contains(':')) { throw 'Only local absolute file paths are accepted.' }
        $full = [IO.Path]::GetFullPath($path)
        $approved = @([Environment]::GetFolderPath('DesktopDirectory'), [Environment]::GetFolderPath('MyDocuments'), (Join-Path $env:USERPROFILE 'Downloads'))
        $e.ownedScope = $false
        foreach ($folder in $approved) {
            if ($folder) {
                $approvedRoot = [IO.Path]::GetFullPath($folder).TrimEnd('\') + '\'
                if ($full.StartsWith($approvedRoot, [StringComparison]::OrdinalIgnoreCase)) { $e.ownedScope = $true }
            }
        }
        if (-not $e.ownedScope) { throw 'File is outside approved personal folders.' }
        $protection = Test-DisposalProtectedPath -FullPath $full -ToolkitRoot (Split-Path -Parent $PSScriptRoot)
        $e.notProtected = -not $protection.protected
        if ($protection.protected) { throw ('Protected file: ' + ($protection.reasons -join ', ') + '. It is never offered for disposal.') }
        $file = Get-ToolkitLocalItem $full
        $e.safePath = ($null -ne $file)
        $e.regularFile = ($file -and -not $file.PSIsContainer)
        if (-not $e.regularFile) { throw 'Not an observed regular file, or path crosses a reparse point.' }
        $root = [IO.Path]::GetPathRoot($full)
        $drive = New-Object -TypeName System.IO.DriveInfo -ArgumentList $root
        $e.localFixed = ($drive.DriveType -eq [IO.DriveType]::Fixed)
        $e.ntfs = ($drive.DriveFormat -eq 'NTFS')
        $forbidden = ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::System -bor [IO.FileAttributes]::Hidden -bor
            [IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::Encrypted -bor [IO.FileAttributes]::Compressed -bor
            [IO.FileAttributes]::SparseFile -bor [IO.FileAttributes]::Offline)
        $e.safeAttributes = (($file.Attributes -band $forbidden) -eq 0)
        try {
            $links = @(& (Join-Path $env:SystemRoot 'System32\fsutil.exe') hardlink list $full 2>$null)
            $e.singleLink = ($LASTEXITCODE -eq 0 -and $links.Count -eq 1 -and $links[0] -match '^\\')
        } catch { $e.singleLink = $false }
        try {
            $streams = @(Get-Item -LiteralPath $full -Stream * -ErrorAction Stop)
            $e.noAlternateStreams = ($streams.Count -eq 1 -and $streams[0].Stream -eq ':$DATA')
        } catch { $e.noAlternateStreams = $false }
        # Exclusive read-only handle is a check at this instant, not an erase-time lock.
        try {
            $handle = [IO.File]::Open($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
            try { $e.exclusiveAccess = $true } finally { $handle.Dispose() }
        } catch { $e.exclusiveAccess = $false }
        try {
            $partition = @(Get-Partition -DriveLetter $root.Substring(0,1) -ErrorAction Stop)
            if ($partition.Count -eq 1) {
                $disk = Get-Disk -Number $partition[0].DiskNumber -ErrorAction Stop
                $physical = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.UniqueId -and $disk.UniqueId -and $_.UniqueId -eq $disk.UniqueId })
                # A missing or ambiguous relationship is not treated as an HDD.
                if ($physical.Count -eq 1) { $mediaType = [string]$physical[0].MediaType }
                $busType = [string]$disk.BusType
                $e.verifiedHdd = ($physical.Count -eq 1 -and $mediaType -eq 'HDD' -and $busType -in @('SATA','ATA','SAS'))
            }
        } catch { $e.verifiedHdd = $false }
        Write-Host ("Selected file: {0} ({1} bytes)" -f $file.Name,$file.Length)
    } catch { Write-Warning $_.Exception.Message }
    $decision = Get-DisposalDecision $e
    $decision | ConvertTo-Json -Depth 4 | Out-Host
    $capability = Get-DisposalCapability -MediaType $mediaType -BusType $busType
    Write-Host ("Storage observed: {0} (bus {1}). File-level overwrite: {2}." -f $capability.media, $busType, $capability.fileOverwrite)
    Write-Host 'Supported options for this storage:'
    foreach ($m in $capability.methods) { Write-Host ('  - ' + $m) }
    Write-Host ('Recovery limits: ' + $capability.limits)
    Write-Host 'Erase is intentionally disabled pending disposable Windows VM verification. SSDs, uncertain media, other copies, backups and snapshots cannot be certified by a file-level method.'
    if ((Read-Host 'Open Microsoft SDelete documentation? Type OPEN') -ceq 'OPEN') {
        Start-Process 'https://learn.microsoft.com/en-us/sysinternals/downloads/sdelete'
    }
}
