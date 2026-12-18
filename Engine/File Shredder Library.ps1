<#
  File Shredder Library.ps1 - pure rules and plans for the file shredder. No side effects.

  The shredder overwrites ONE file you picked with random data, renames it, then deletes it.
  Rules (Master Build Plan): nothing happens without a click, it is plain about what it cannot
  promise, and it never touches Windows, programs, the toolkit itself, or things it cannot see
  clearly (folders, shortcuts and links, drive roots).

  Honest limits, shown to the user every time:
    - On SSDs, USB sticks and phones, wear levelling can keep old copies of the data. Overwriting
      is best effort there. Full-disk encryption (BitLocker) is the real protection.
    - Cloud folders (OneDrive, Dropbox, Google Drive, iCloud) keep copies and old versions online.
    - The Recycle Bin, backups, File History and older copies of the file are not touched.
#>

$script:ShredMaxPasses = 3

# Folders (and everything under them) that are never shredded.
function Get-ShredProtectedRoots([hashtable]$Env, [string]$ToolkitRoot) {
    $roots = @()
    foreach ($k in 'SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData') { if ($Env[$k]) { $roots += [string]$Env[$k] } }
    if ($ToolkitRoot) { $roots += $ToolkitRoot }
    $roots += (Join-Path $Env['SystemDrive'] 'Recovery'), (Join-Path $Env['SystemDrive'] 'System Volume Information'), (Join-Path $Env['SystemDrive'] '$Recycle.Bin')
    return @($roots | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimEnd('\') })
}

function Test-ShredPathUnder([string]$Path, [string]$Root) {
    $p = ([string]$Path).TrimEnd('\').ToLowerInvariant(); $r = ([string]$Root).TrimEnd('\').ToLowerInvariant()
    return ($p -eq $r -or $p.StartsWith($r + '\'))
}

# Can this exact path be shredded? $Info comes from the reader: Exists, IsFolder, IsLink (symlink/junction),
# IsDriveRoot, Length, HardLinks, IsSystemOrHidden. Returns Ok and a plain-words reason when refused.
function Test-ShredAllowed([string]$Path, $Info, [string[]]$ProtectedRoots, [string]$UserProfile) {
    if (-not $Path -or $Path -match '[\*\?<>|"]') { return @{ Ok = $false; Why = 'That is not a single file path.' } }
    if (-not [IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\\')) { return @{ Ok = $false; Why = 'Only files on this PC''s own drives can be shredded (no network shares).' } }
    if (([string]$Path) -match '(^|[\\/])\.\.?([\\/]|$)') { return @{ Ok = $false; Why = 'The path has dots in it (. or ..). Give the full path of the file.' } }
    if (-not $Info -or -not $Info.Exists) { return @{ Ok = $false; Why = 'That file was not found.' } }
    if ($Info.IsDriveRoot) { return @{ Ok = $false; Why = 'A whole drive cannot be shredded.' } }
    if ($Info.IsFolder) { return @{ Ok = $false; Why = 'Folders are not shredded in one go. Pick the files inside it.' } }
    if ($Info.IsLink) { return @{ Ok = $false; Why = 'That is a shortcut or link, not the file itself. The shredder will not follow it.' } }
    foreach ($r in $ProtectedRoots) { if (Test-ShredPathUnder $Path $r) { return @{ Ok = $false; Why = 'That file belongs to Windows, a program, or the toolkit itself. It is protected from the shredder.' } } }
    if ($UserProfile -and (([string]$Path).TrimEnd('\').ToLowerInvariant() -eq ([string]$UserProfile).TrimEnd('\').ToLowerInvariant())) { return @{ Ok = $false; Why = 'That is your user folder.' } }
    if ($UserProfile -and ((Test-ShredPathUnder $Path (Join-Path $UserProfile 'AppData\Local\Microsoft')) -or [IO.Path]::GetFileName($Path) -like 'NTUSER.DAT*')) { return @{ Ok = $false; Why = 'That is part of your Windows profile. It is protected from the shredder.' } }
    if ($Info -and [int]$Info.HardLinks -gt 1) { return @{ Ok = $false; Why = "This file has $($Info.HardLinks) names on this drive (hard links). Shredding it would destroy the data behind all of them, so it is not done." } }
    return @{ Ok = $true; Why = '' }
}

# Plain-words warnings shown in the confirmation. $Info adds HardLinks, Length, IsSynced, IsReadOnly, DriveKind ('SSD','HDD','Removable','Unknown').
function Get-ShredWarnings($Info) {
    $w = @()
    switch ([string]$Info.DriveKind) {
        'HDD'       { }
        'SSD'       { $w += 'This file is on an SSD. SSDs can keep old copies of data that overwriting cannot reach. Shredding still makes the file unreadable by normal means; BitLocker is the real protection.' }
        'Removable' { $w += 'This file is on a USB stick or memory card. Those can keep old copies of data that overwriting cannot reach.' }
        default     { $w += 'Could not tell what kind of drive this is. If it is an SSD or USB stick, old copies of the data may remain.' }
    }
    if ($Info.IsSynced) { $w += 'This file is in a cloud-synced folder. The cloud keeps copies and older versions online that the shredder cannot remove. Delete it in the cloud service too.' }
    if ([int]$Info.HardLinks -gt 1) { $w += "This file has $($Info.HardLinks) names on this drive. Shredding changes the data behind all of them." }
    if ($Info.IsReadOnly) { $w += 'This file is marked read-only. Shredding will remove that mark first.' }
    $w += 'Copies in the Recycle Bin, backups, File History or other folders are not touched.'
    return $w
}

function Get-ShredPlan([string]$Path, [int]$Passes, [long]$Length) {
    $n = [Math]::Max(1, [Math]::Min($script:ShredMaxPasses, $Passes))
    $steps = @()
    for ($i = 1; $i -le $n; $i++) { $steps += "Overwrite all $Length bytes with random data (pass $i of $n)" }
    $steps += 'Cut the file down to nothing', 'Give it a random name', 'Delete it'
    return @{ Passes = $n; Steps = $steps; Bytes = $Length }
}

function Format-ShredSize([long]$Bytes) {
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} KB' -f ($Bytes / 1KB)) }
    return "$Bytes bytes"
}

# Confirmation text. The default answer must be No.
function Get-ShredConfirmText([string]$Path, $Info, [string[]]$Warnings, [int]$Passes) {
    $name = [IO.Path]::GetFileName($Path)
    $t = "Permanently destroy this file?`n`n$name`n$(Split-Path -Parent $Path)`n$(Format-ShredSize ([long]$Info.Length))`n`n"
    $t += "It will be overwritten with random data ($Passes time$(if ($Passes -ne 1) { 's' })) and then deleted. This cannot be undone and it does NOT go to the Recycle Bin.`n`n"
    $t += (@($Warnings | ForEach-Object { "- $_" }) -join "`n")
    return $t
}

# What goes in the local log: the file NAME only (never the folder) and the outcome.
function Get-ShredLogLine([datetime]$When, [string]$Path, [long]$Length, [string]$Result) {
    $safe = ([IO.Path]::GetFileName($Path)) -replace '[\r\n\t]', ' '
    return ('{0:yyyy-MM-dd HH:mm:ss}  {1}  {2}  {3}' -f $When, $Result, (Format-ShredSize $Length), $safe)
}

function Get-ShredRandomName {
    return ([guid]::NewGuid().ToString('N').Substring(0, 12)) + '.tmp'
}

# The Send to shortcut (right-click > Send to > Shred this file). Per user, no admin.
function Get-ShredSendToShortcut([string]$SendToDir, [string]$ScriptPath) {
    return @{
        Path      = (Join-Path $SendToDir 'Shred this file (PC Security Toolkit).lnk')
        Target    = 'powershell.exe'
        Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`""
    }
}
