# DISPOSAL LAB - development only. Not reachable from any toolkit menu and not packaged.
#
# A candidate single-file overwrite routine, written so it can be validated on throw-away
# synthetic files before anyone reviews whether it should ever be offered to an owner.
# It refuses to touch anything except a file it can prove is a synthetic test fixture:
#
#   * PCST_DISPOSABLE_WINDOWS=1 and PCST_DISPOSAL_LAB_ACK set to the exact phrase below
#   * the file sits directly in a lab folder under the system temp folder that holds the lab
#     marker file with the exact marker text
#   * its name is pcst-synthetic-<id>.bin and it starts with the synthetic fixture header
#   * it is a plain local NTFS file: no alias path, link, alternate stream, special attribute,
#     other open handle or cloud placeholder, and at most 64 MiB
#   * its identity (volume serial number and NTFS file ID) matches the record written when
#     New-SyntheticDisposalFixture created it, and its ENTIRE content is still the exact
#     synthetic pattern (a real file renamed and given the header is refused)
#   * all of the above is re-checked through the single exclusive handle that then does the
#     overwrite, rename and delete, so the file cannot be swapped between check and use
#
# What a successful run proves: the file's bytes, read back through the file system, were
# replaced, and the file was then removed. What it does NOT prove: that the old data is gone
# from the physical medium. On SSDs (wear levelling) it almost certainly is not; on HDDs,
# remapped sectors, shadow copies, backups and other copies are not reached. NIST SP 800-88
# Rev. 2 sanitization (Clear, Purge, Destroy) applies to whole media, not single files.
# Destructive use on owner files stays disabled until this routine has been independently
# reviewed and tested on disposable hardware for each media type.

$script:DisposalLabAck = 'I-UNDERSTAND-THIS-DESTROYS-SYNTHETIC-TEST-FILES-ONLY'
$script:DisposalLabMarkerName = '.pcst-synthetic-disposal-lab'
$script:DisposalLabMarkerText = 'PCST synthetic disposal lab. Every file in this folder is disposable test data.'
$script:DisposalLabHeader = [Text.Encoding]::ASCII.GetBytes('PCST-SYNTHETIC-FIXTURE v1|')
$script:DisposalLabMaxBytes = 64MB

# File identity through one handle. Kernel32 only; no file is changed by these helpers
# except through Rename and MarkDelete, which act on the handle the caller already verified.
function Initialize-DisposalLabNative {
    if ('PcstLabFile' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class PcstLabFile {
    [StructLayout(LayoutKind.Sequential)]
    struct BY_HANDLE_FILE_INFORMATION {
        // FILETIMEs are pairs of 32-bit values (4-byte aligned), not 64-bit fields.
        public uint Attributes; public uint CreatedLow; public uint CreatedHigh; public uint AccessedLow; public uint AccessedHigh;
        public uint WrittenLow; public uint WrittenHigh; public uint VolumeSerial; public uint SizeHigh; public uint SizeLow; public uint Links;
        public uint IndexHigh; public uint IndexLow;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder path, uint size, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int infoClass, IntPtr info, uint size);
    // GENERIC_READ | GENERIC_WRITE | DELETE, no sharing, open the link itself if it is one,
    // write-through. Returns an invalid handle if anyone else has the file open.
    public static SafeFileHandle OpenExclusive(string path) {
        return CreateFileW(path, 0x80000000u | 0x40000000u | 0x00010000u, 0, IntPtr.Zero, 3, 0x00200000u | 0x80000000u, IntPtr.Zero);
    }
    public static SafeFileHandle OpenForIdentity(string path) {
        // FILE_READ_ATTRIBUTES, share everything, open the link itself.
        return CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, 0x00200000u, IntPtr.Zero);
    }
    public static ulong[] Info(SafeFileHandle h) {
        BY_HANDLE_FILE_INFORMATION i;
        if (!GetFileInformationByHandle(h, out i)) return null;
        return new ulong[] { i.VolumeSerial, ((ulong)i.IndexHigh << 32) | i.IndexLow, i.Links, i.Attributes, ((ulong)i.SizeHigh << 32) | i.SizeLow };
    }
    public static string FinalPath(SafeFileHandle h) {
        StringBuilder sb = new StringBuilder(1024);
        uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
        if (n == 0 || n >= sb.Capacity) return null;
        string s = sb.ToString();
        if (s.StartsWith(@"\\?\UNC\")) return null;
        return s.StartsWith(@"\\?\") ? s.Substring(4) : s;
    }
    // FileRenameInfo (3) on the verified handle; never replaces an existing file.
    public static bool Rename(SafeFileHandle h, string newFullPath) {
        byte[] name = Encoding.Unicode.GetBytes(newFullPath);
        int nameOffset = IntPtr.Size == 8 ? 20 : 12;
        int size = nameOffset + name.Length + 2;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try {
            for (int k = 0; k < size; k++) Marshal.WriteByte(buf, k, 0);
            Marshal.WriteInt32(buf, IntPtr.Size == 8 ? 16 : 8, name.Length);
            Marshal.Copy(name, 0, buf + nameOffset, name.Length);
            return SetFileInformationByHandle(h, 3, buf, (uint)size);
        } finally { Marshal.FreeHGlobal(buf); }
    }
    // FileDispositionInfo (4): the file is deleted when this handle closes.
    public static bool MarkDelete(SafeFileHandle h) {
        IntPtr buf = Marshal.AllocHGlobal(4);
        try { Marshal.WriteInt32(buf, 1); return SetFileInformationByHandle(h, 4, buf, 4); }
        finally { Marshal.FreeHGlobal(buf); }
    }
}
'@
}

$script:DisposalLabManifestName = '.pcst-synthetic-fixtures'

function Get-SyntheticFixturePattern([long]$Offset, [int]$Count) {
    $fill = [Text.Encoding]::ASCII.GetBytes('SYNTHETIC-NOT-PERSONAL-DATA ')
    $out = New-Object byte[] $Count
    if ($Count -le 0) { return ,$out }
    $phase = [int]($Offset % $fill.Length)
    $first = [Math]::Min($Count, $fill.Length)
    for ($i = 0; $i -lt $first; $i++) { $out[$i] = $fill[($phase + $i) % $fill.Length] }
    $filled = $first
    while ($filled -lt $Count) {
        $n = [Math]::Min($filled, $Count - $filled)
        [Array]::Copy($out, 0, $out, $filled, $n)
        $filled += $n
    }
    for ($pos = $Offset; $pos -lt $script:DisposalLabHeader.Length -and ($pos - $Offset) -lt $Count; $pos++) {
        $out[$pos - $Offset] = $script:DisposalLabHeader[$pos]
    }
    return ,$out
}

# Reads the fixture record written at creation: name -> volume serial, file ID, size.
function Get-DisposalLabRecord([string]$Folder, [string]$Name) {
    $path = Join-Path $Folder $script:DisposalLabManifestName
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (-not $item -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $null }
    $hits = @([IO.File]::ReadAllLines($path) | Where-Object { $_ -cmatch ('^' + [regex]::Escape($Name) + '\|\d+\|\d+\|\d+$') })
    if ($hits.Count -ne 1) { return $null }
    $f = $hits[0].Split('|')
    return @{ volume = [uint64]$f[1]; fileId = [uint64]$f[2]; size = [uint64]$f[3] }
}

# Every identity check that must hold for the handle that will do the work.
function Test-DisposalLabHandle {
    param([Parameter(Mandatory)][System.IO.FileStream]$Stream, [Parameter(Mandatory)][string]$FullPath)
    $r = New-Object 'System.Collections.Generic.List[string]'
    $h = $Stream.SafeFileHandle
    $final = [PcstLabFile]::FinalPath($h)
    if (-not $final -or -not [string]::Equals($final, $FullPath, [StringComparison]::OrdinalIgnoreCase)) { $r.Add('handle_path_mismatch') }
    $info = [PcstLabFile]::Info($h)
    if (-not $info) { $r.Add('identity_unreadable'); return @($r.ToArray()) }
    if ($info[2] -ne 1) { $r.Add('multiple_links') }
    $allowed = [int64]([IO.FileAttributes]::Archive -bor [IO.FileAttributes]::Normal -bor [IO.FileAttributes]::NotContentIndexed)
    if ((([int64]$info[3]) -band (-bnot $allowed)) -ne 0) { $r.Add('special_attributes') }
    $record = Get-DisposalLabRecord ([IO.Path]::GetDirectoryName($FullPath)) ([IO.Path]::GetFileName($FullPath))
    if (-not $record) { $r.Add('not_a_registered_fixture') }
    elseif ($record.volume -ne $info[0] -or $record.fileId -ne $info[1] -or $record.size -ne $info[4]) { $r.Add('fixture_identity_mismatch') }
    if ($info[4] -gt $script:DisposalLabMaxBytes -or $info[4] -lt $script:DisposalLabHeader.Length) { $r.Add('size_out_of_range'); return @($r.ToArray()) }
    # The whole file must still be the exact synthetic pattern.
    $Stream.Position = 0
    $buffer = New-Object byte[] 65536
    $offset = [long]0
    $same = $true
    while ($true) {
        $n = $Stream.Read($buffer, 0, $buffer.Length)
        if ($n -le 0) { break }
        $expected = Get-SyntheticFixturePattern $offset $n
        if ([Convert]::ToBase64String($buffer, 0, $n) -cne [Convert]::ToBase64String($expected)) { $same = $false; break }
        $offset += $n
    }
    if (-not $same -or $offset -ne [long]$info[4]) { $r.Add('not_synthetic_content') }
    $Stream.Position = 0
    return @($r.ToArray())
}

function Open-DisposalLabStream([string]$FullPath) {
    Initialize-DisposalLabNative
    $h = [PcstLabFile]::OpenExclusive($FullPath)
    if ($h.IsInvalid) { $h.Dispose(); return $null }
    return New-Object IO.FileStream ($h, [IO.FileAccess]::ReadWrite, 65536, $false)
}

function New-DisposalLabFolder {
    $temp = Get-FinalFilesystemPath ([IO.Path]::GetTempPath()) -Directory
    if (-not $temp) { throw 'Temp folder could not be resolved.' }
    $dir = Join-Path $temp ('pcst-disposal-lab-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
    [IO.File]::WriteAllText((Join-Path $dir $script:DisposalLabMarkerName), $script:DisposalLabMarkerText)
    return $dir
}

function New-SyntheticDisposalFixture {
    param([Parameter(Mandatory)][string]$LabFolder, [int]$SizeBytes = 1MB)
    if ($SizeBytes -lt 64 -or $SizeBytes -gt $script:DisposalLabMaxBytes) { throw 'Fixture size out of range.' }
    Initialize-DisposalLabNative
    $name = 'pcst-synthetic-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.bin'
    $path = Join-Path $LabFolder $name
    $bytes = Get-SyntheticFixturePattern 0 $SizeBytes
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
        $info = [PcstLabFile]::Info($stream.SafeFileHandle)
        if (-not $info) { throw 'Fixture identity could not be read.' }
    } finally { $stream.Dispose() }
    # Record the identity this routine created, so only this exact file can later qualify.
    $line = '{0}|{1}|{2}|{3}' -f $name, $info[0], $info[1], $info[4]
    [IO.File]::AppendAllText((Join-Path $LabFolder $script:DisposalLabManifestName), $line + "`r`n")
    return $path
}

# Every reason the lab would refuse the path. Empty means the file is an eligible fixture.
function Get-DisposalLabRefusals {
    param([string]$Path)
    $r = New-Object 'System.Collections.Generic.List[string]'
    if ($env:PCST_DISPOSABLE_WINDOWS -cne '1') { $r.Add('not_a_disposable_machine') }
    if ($env:PCST_DISPOSAL_LAB_ACK -cne $script:DisposalLabAck) { $r.Add('lab_not_acknowledged') }
    if (@(Test-DisposalPathSyntax $Path).Count) { $r.Add('path_syntax'); return @($r.ToArray()) }
    $full = [IO.Path]::GetFullPath($Path)
    $final = Get-FinalFilesystemPath $full
    if (-not $final -or -not [string]::Equals($final, $full, [StringComparison]::OrdinalIgnoreCase)) { $r.Add('alias_or_missing'); return @($r.ToArray()) }
    $leaf = [IO.Path]::GetFileName($full)
    if ($leaf -cnotmatch '^pcst-synthetic-[0-9a-f]{12}\.bin$') { $r.Add('not_a_fixture_name') }
    $folder = [IO.Path]::GetDirectoryName($full)
    $temp = Get-FinalFilesystemPath ([IO.Path]::GetTempPath()) -Directory
    $parentOfFolder = [IO.Path]::GetDirectoryName($folder)
    if (-not $temp -or -not [string]::Equals($parentOfFolder.TrimEnd('\'), $temp.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase) -or
        ([IO.Path]::GetFileName($folder) -cnotmatch '^pcst-disposal-lab-[0-9a-f]{12}$')) { $r.Add('not_in_a_lab_folder') }
    $marker = Join-Path $folder $script:DisposalLabMarkerName
    try {
        if ([IO.File]::ReadAllText($marker) -cne $script:DisposalLabMarkerText) { $r.Add('lab_marker_mismatch') }
    } catch { $r.Add('lab_marker_missing') }
    $item = Get-ToolkitLocalItem $full
    if (-not $item -or $item.PSIsContainer) { $r.Add('not_a_regular_file'); return @($r.ToArray()) }
    if ($item.Length -gt $script:DisposalLabMaxBytes -or $item.Length -lt $script:DisposalLabHeader.Length) { $r.Add('size_out_of_range') }
    $allowedAttributes = [int64]([IO.FileAttributes]::Archive -bor [IO.FileAttributes]::Normal -bor [IO.FileAttributes]::NotContentIndexed)
    if ((([int64]$item.Attributes) -band (-bnot $allowedAttributes)) -ne 0) { $r.Add('special_attributes') }
    $drive = New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -ne 'NTFS') { $r.Add('not_local_ntfs') }
    try {
        $links = @(& (Join-Path $env:SystemRoot 'System32\fsutil.exe') hardlink list $full 2>$null)
        if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { $r.Add('multiple_links') }
    } catch { $r.Add('multiple_links') }
    try {
        $streams = @(Get-Item -LiteralPath $full -Stream * -ErrorAction Stop)
        if ($streams.Count -ne 1 -or $streams[0].Stream -ne ':$DATA') { $r.Add('alternate_streams') }
    } catch { $r.Add('alternate_streams') }
    # Identity and content through one exclusive handle (refused if anyone else has it open).
    $stream = $null
    try { $stream = Open-DisposalLabStream $full } catch {}
    if (-not $stream) { $r.Add('file_in_use') }
    else {
        try { foreach ($x in (Test-DisposalLabHandle -Stream $stream -FullPath $full)) { if (-not $r.Contains($x)) { $r.Add($x) } } }
        finally { $stream.Dispose() }
    }
    return @($r.ToArray())
}

function Invoke-SyntheticFileOverwrite {
    param([Parameter(Mandatory)][string]$Path)
    $refusals = @(Get-DisposalLabRefusals $Path)
    if ($refusals.Count) { return @{ ok = $false; refused = $refusals; physicalRemovalVerified = $false } }
    $full = [IO.Path]::GetFullPath($Path)
    $result = @{ ok = $false; refused = @(); bytesOverwritten = 0; logicalOverwriteVerified = $false
        removed = $false; physicalRemovalVerified = $false; media = 'Unknown'; bus = 'Unknown' }
    try {
        $partition = @(Get-Partition -DriveLetter $full.Substring(0, 1) -ErrorAction Stop)
        $disk = Get-Disk -Number $partition[0].DiskNumber -ErrorAction Stop
        $physical = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.UniqueId -and $_.UniqueId -eq $disk.UniqueId })
        if ($physical.Count -eq 1) { $result.media = [string]$physical[0].MediaType }
        $result.bus = [string]$disk.BusType
    } catch {}
    $capability = Get-DisposalCapability -MediaType $result.media -BusType $result.bus
    $result.capability = $capability.fileOverwrite
    $result.limits = $capability.limits
    # One exclusive write-through handle does everything from here on: the identity checks are
    # repeated on it, then it overwrites, renames and deletes, so nothing can be swapped in.
    $stream = Open-DisposalLabStream $full
    if (-not $stream) { $result.refused = @('file_in_use'); return $result }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $handleRefusals = @(Test-DisposalLabHandle -Stream $stream -FullPath $full)
        if ($handleRefusals.Count) { $result.refused = $handleRefusals; return $result }
        $identity = [PcstLabFile]::Info($stream.SafeFileHandle)
        $length = $stream.Length
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $buffer = New-Object byte[] 65536
        $written = New-Object Security.Cryptography.SHA256Managed
        try {
            $stream.Position = 0
            $remaining = $length
            while ($remaining -gt 0) {
                $n = [int][Math]::Min($buffer.Length, $remaining)
                $rng.GetBytes($buffer)
                $stream.Write($buffer, 0, $n)
                [void]$written.TransformBlock($buffer, 0, $n, $null, 0)
                $remaining -= $n
            }
            [void]$written.TransformFinalBlock((New-Object byte[] 0), 0, 0)
            $stream.Flush($true)
            $stream.Position = 0
            $readBack = [BitConverter]::ToString($sha.ComputeHash($stream))
            $result.bytesOverwritten = $length
            $result.logicalOverwriteVerified = ($readBack -ceq [BitConverter]::ToString($written.Hash))
        } finally { $rng.Dispose(); $written.Dispose() }
        if (-not $result.logicalOverwriteVerified) { return $result }
        # Replace the name too (same folder, never replacing anything), then delete, both
        # through this handle. The identity must be unchanged after the rename.
        $renamed = Join-Path ([IO.Path]::GetDirectoryName($full)) ('pcst-synthetic-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.bin')
        if (-not [PcstLabFile]::Rename($stream.SafeFileHandle, $renamed)) { return $result }
        $after = [PcstLabFile]::Info($stream.SafeFileHandle)
        $afterPath = [PcstLabFile]::FinalPath($stream.SafeFileHandle)
        if (-not $after -or $after[0] -ne $identity[0] -or $after[1] -ne $identity[1] -or
            -not [string]::Equals($afterPath, $renamed, [StringComparison]::OrdinalIgnoreCase)) { return $result }
        if (-not [PcstLabFile]::MarkDelete($stream.SafeFileHandle)) { return $result }
    } finally { $sha.Dispose(); $stream.Dispose() }
    $result.removed = -not (Test-Path -LiteralPath $full) -and -not (Test-Path -LiteralPath $renamed)
    $result.ok = $result.removed
    return $result
}
