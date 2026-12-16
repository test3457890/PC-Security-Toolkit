# Pure decision function for owner-selected file disposal preflight.
# No erase action is exposed until Windows VM safety validation is complete.
function Get-DisposalDecision($Evidence) {
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    foreach ($field in @('canonicalPath','ownedScope','notProtected','regularFile','localFixed','safePath','singleLink','noAlternateStreams','safeAttributes','exclusiveAccess','ntfs','verifiedHdd')) {
        if ($Evidence[$field] -ne $true) { $reasons.Add($field) }
    }
    return @{ eligibleForHddMethodReview = ($reasons.Count -eq 0); blockedBy = @($reasons.ToArray()); eraseEnabled = $false }
}

# The path Windows itself resolves an open handle to (GetFinalPathNameByHandle). It expands
# short 8.3 names and follows junctions, mount points, symbolic links and subst drives, so
# comparing it with the requested path reveals any alias. Returns $null when unavailable.
function Get-FinalFilesystemPath([string]$Path, [switch]$Directory) {
    try {
        if (-not ('PcstFinalPath' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class PcstFinalPath {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);
    public static string Get(string path, bool directory) {
        // FILE_READ_ATTRIBUTES only; share read, write and delete so nothing is locked or changed.
        uint flags = directory ? 0x02000000u : 0u;
        using (SafeFileHandle h = CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, flags, IntPtr.Zero)) {
            if (h.IsInvalid) return null;
            StringBuilder sb = new StringBuilder(1024);
            uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
            if (n == 0 || n >= sb.Capacity) return null;
            return sb.ToString();
        }
    }
}
'@
        }
        $final = [PcstFinalPath]::Get($Path, [bool]$Directory)
        if (-not $final) { return $null }
        if ($final.StartsWith('\\?\UNC\')) { return $null }
        if ($final.StartsWith('\\?\')) { $final = $final.Substring(4) }
        return $final
    } catch { return $null }
}

# Folders synced to cloud services on this account, so other copies are likely.
function Get-CloudSyncRoots {
    $roots = @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial)
    try {
        foreach ($k in @(Get-ChildItem 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction Stop)) {
            $roots += [string](Get-ItemProperty -LiteralPath $k.PSPath -Name UserFolder -ErrorAction SilentlyContinue).UserFolder
        }
    } catch {}
    foreach ($info in @((Join-Path "$env:LOCALAPPDATA" 'Dropbox\info.json'), (Join-Path "$env:APPDATA" 'Dropbox\info.json'))) {
        try {
            if (Test-Path -LiteralPath $info -PathType Leaf) {
                $j = Get-Content -LiteralPath $info -Raw -Encoding UTF8 | ConvertFrom-Json
                foreach ($p in $j.PSObject.Properties) { if ($p.Value.path) { $roots += [string]$p.Value.path } }
            }
        } catch {}
    }
    if ($env:USERPROFILE) { $roots += @((Join-Path $env:USERPROFILE 'iCloudDrive'), (Join-Path $env:USERPROFILE 'Box')) }
    return @($roots | Where-Object { $_ } | Select-Object -Unique)
}

function Invoke-DisposalPreflight {
    Write-Host 'Read-only file disposal preflight. No file is overwritten, removed, or opened for writing.'
    Write-Host 'Only an individual file in your own Desktop, Documents or Downloads directory may qualify.'
    $path = (Read-Host 'Enter an absolute file path, or press Enter to cancel').Trim('"')
    if (-not $path) { return }
    $e = @{}
    $mediaType = 'Unknown'; $busType = 'Unknown'
    try {
        $syntax = @(Test-DisposalPathSyntax $path)
        if ($syntax.Count) { throw ('Path not accepted (' + ($syntax -join ', ') + '). Type the full, normal path of the file.') }
        $full = [IO.Path]::GetFullPath($path.Replace('/', '\'))
        # Windows' own resolution of the file must be exactly the requested path: no short name,
        # junction, mount point, symbolic link or subst drive anywhere on the way.
        $final = Get-FinalFilesystemPath $full
        $e.canonicalPath = ($null -ne $final -and [string]::Equals($final, $full, [StringComparison]::OrdinalIgnoreCase))
        if (-not $e.canonicalPath) { throw 'The path is an alias of another location (short name, junction, mount point, link or substituted drive), or could not be resolved.' }
        $approved = @([Environment]::GetFolderPath('DesktopDirectory'), [Environment]::GetFolderPath('MyDocuments'), $(if ($env:USERPROFILE) { Join-Path $env:USERPROFILE 'Downloads' }))
        $e.ownedScope = $false
        foreach ($folder in $approved) {
            if ($folder) {
                # Compare against each approved folder's own final path too.
                $resolvedRoot = Get-FinalFilesystemPath ([IO.Path]::GetFullPath($folder)) -Directory
                if (-not $resolvedRoot) { continue }
                $approvedRoot = $resolvedRoot.TrimEnd('\') + '\'
                if ($full.StartsWith($approvedRoot, [StringComparison]::OrdinalIgnoreCase)) { $e.ownedScope = $true }
            }
        }
        if (-not $e.ownedScope) { throw 'File is outside approved personal folders.' }
        $protection = Test-DisposalProtectedPath -FullPath $full -ToolkitRoot (Split-Path -Parent $PSScriptRoot) -CloudRoots (Get-CloudSyncRoots)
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
        # Cloud placeholder bits: RecallOnOpen 0x40000, Pinned 0x80000, Unpinned 0x100000, RecallOnDataAccess 0x400000.
        $cloudBits = 0x40000 -bor 0x80000 -bor 0x100000 -bor 0x400000
        $e.safeAttributes = ((([int64]$file.Attributes) -band ([int64]$forbidden -bor $cloudBits)) -eq 0)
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
