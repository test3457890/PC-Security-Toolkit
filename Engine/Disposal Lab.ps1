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
    $name = 'pcst-synthetic-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.bin'
    $path = Join-Path $LabFolder $name
    $bytes = New-Object byte[] $SizeBytes
    $fill = [Text.Encoding]::ASCII.GetBytes('SYNTHETIC-NOT-PERSONAL-DATA ')
    for ($i = 0; $i -lt $SizeBytes; $i++) { $bytes[$i] = $fill[$i % $fill.Length] }
    [Array]::Copy($script:DisposalLabHeader, $bytes, $script:DisposalLabHeader.Length)
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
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
    try {
        $s = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
        try {
            $head = New-Object byte[] $script:DisposalLabHeader.Length
            $read = $s.Read($head, 0, $head.Length)
            if ($read -ne $head.Length -or [Convert]::ToBase64String($head) -cne [Convert]::ToBase64String($script:DisposalLabHeader)) { $r.Add('not_synthetic_content') }
        } finally { $s.Dispose() }
    } catch { $r.Add('file_in_use') }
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
    # One handle, no sharing, write-through: nothing else can read or swap the file meanwhile.
    $stream = New-Object IO.FileStream ($full, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 65536, [IO.FileOptions]::WriteThrough)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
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
    } finally { $sha.Dispose(); $stream.Dispose() }
    if (-not $result.logicalOverwriteVerified) { return $result }
    # Replace the name too, then remove.
    $renamed = Join-Path ([IO.Path]::GetDirectoryName($full)) ('pcst-synthetic-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.bin')
    [IO.File]::Move($full, $renamed)
    [IO.File]::Delete($renamed)
    $result.removed = -not (Test-Path -LiteralPath $full) -and -not (Test-Path -LiteralPath $renamed)
    $result.ok = $result.removed
    return $result
}
