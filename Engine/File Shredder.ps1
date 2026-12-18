<#
  File Shredder.ps1 - overwrite a file with random data, then delete it. Asks first, every time.

  Use:
    powershell -NoProfile -ExecutionPolicy Bypass -File "Engine\File Shredder.ps1"                  (pick files in a window)
    powershell -NoProfile -ExecutionPolicy Bypass -File "Engine\File Shredder.ps1" "C:\path\file.txt"
    ... -Preview            shows what would happen and changes nothing
    ... -Passes 3           overwrite 1 to 3 times (default 1; one random pass is enough on modern drives)
    ... -InstallSendTo      adds right-click > Send to > "Shred this file" for your account (no admin)
    ... -RemoveSendTo       removes it
  Nothing is shredded without you clicking Yes in the confirmation window (default answer: No).
  Only the file NAME and result are written to Logs\Shredder\shredder.log (never the folder).
  -LibraryOnly loads the functions only (tests use it).
#>
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)][string[]]$Path,
    [int]$Passes = 1,
    [switch]$Preview, [switch]$InstallSendTo, [switch]$RemoveSendTo, [switch]$LibraryOnly
)

$EngineDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$RootDir = Split-Path -Parent $EngineDir
. (Join-Path $EngineDir 'File Shredder Library.ps1')

# ------------------------------------------------------------------------------ real path and link count
# Opens the file for reading only and asks Windows for its REAL path (after following short 8.3 names,
# links and junctions in any parent folder) and how many names (hard links) it has.
if (-not ('PcstFileFacts' -as [type])) {
    Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices; using System.Text; using Microsoft.Win32.SafeHandles;
public static class PcstFileFacts {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder sb, uint cch, uint flags);
    [StructLayout(LayoutKind.Sequential)]
    public struct BHFI { public uint Attr; public System.Runtime.InteropServices.ComTypes.FILETIME C, A, W; public uint Vol, SizeHigh, SizeLow, Links, IdHigh, IdLow; }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out BHFI info);
    public static string FinalPath(SafeFileHandle h) { StringBuilder sb = new StringBuilder(2048); uint n = GetFinalPathNameByHandleW(h, sb, 2048, 0); return (n == 0 || n >= 2048) ? null : sb.ToString(); }
    public static int Links(SafeFileHandle h) { BHFI i; return GetFileInformationByHandle(h, out i) ? (int)i.Links : 0; }
    public static string Identity(SafeFileHandle h) { BHFI i; return GetFileInformationByHandle(h, out i) ? (i.Vol + ":" + i.IdHigh + ":" + i.IdLow) : null; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [StructLayout(LayoutKind.Sequential)] struct DISP { public byte Delete; }
    [StructLayout(LayoutKind.Sequential)] struct BASIC { public long C, A, W, Ch; public uint Attr; public uint Pad; }
    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    static extern bool SetDisp(SafeFileHandle h, int cls, ref DISP info, int size);
    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    static extern bool SetBasic(SafeFileHandle h, int cls, ref BASIC info, int size);
    // forWrite = false: a handle that can only read and change attributes. forWrite = true: write + delete, nobody else may open it.
    // Neither follows a link in the last part of the name.
    public static SafeFileHandle Open(string path, bool forWrite) {
        uint access = forWrite ? (0x40000000u | 0x00010000u | 0x80u) : (0x80u | 0x100u | 0x00100000u);
        uint share = forWrite ? 0u : 7u;
        uint flags = forWrite ? (0x80000000u | 0x00200000u) : 0x00200000u;
        SafeFileHandle h = CreateFileW(path, access, share, IntPtr.Zero, 3u, flags, IntPtr.Zero);
        if (h.IsInvalid) {
            int err = Marshal.GetLastWin32Error();
            if (err == 32 || err == 33) throw new System.IO.IOException("The file is in use.");
            if (err == 5) throw new UnauthorizedAccessException();
            throw new System.ComponentModel.Win32Exception(err);
        }
        return h;
    }
    public static bool MarkDelete(SafeFileHandle h) { DISP d = new DISP(); d.Delete = 1; return SetDisp(h, 4, ref d, 1); }
    public static bool ClearReadOnly(SafeFileHandle h, uint current) {
        BASIC b = new BASIC(); b.Attr = current & (0x20u | 0x2u | 0x4u | 0x2000u | 0x1000u | 0x100u); if (b.Attr == 0) b.Attr = 0x80u;
        return SetBasic(h, 0, ref b, 40);
    }
}
"@
}
function Get-ShredHandleFacts([string]$File) {
    try {
        $full = [IO.Path]::GetFullPath($File)
        $fs = New-Object IO.FileStream($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            $p = [PcstFileFacts]::FinalPath($fs.SafeFileHandle)
            $links = [PcstFileFacts]::Links($fs.SafeFileHandle)
            $id = [PcstFileFacts]::Identity($fs.SafeFileHandle)
        } finally { $fs.Dispose() }
        if (-not $p -or -not $id) { return $null }
        if ($p.StartsWith('\\?\UNC\')) { $p = '\\' + $p.Substring(8) } elseif ($p.StartsWith('\\?\')) { $p = $p.Substring(4) }
        return @{ RealPath = $p; Links = [int]$links; Id = [string]$id }
    } catch { return $null }
}
# ------------------------------------------------------------------------------ reader
function Get-ShredInfo([string]$File) {
    $info = @{ Exists = $false; IsFolder = $false; IsLink = $false; IsDriveRoot = $false; Length = 0; HardLinks = 1; IsReadOnly = $false; IsSynced = $false; DriveKind = 'Unknown' }
    try {
        $full = [IO.Path]::GetFullPath($File)
        if ($full.TrimEnd('\').Length -le 3) { $info.Exists = $true; $info.IsDriveRoot = $true; return $info }
        $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
        $info.Exists = $true
        $info.IsFolder = [bool]$item.PSIsContainer
        $info.IsLink = [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item.LinkType -in 'SymbolicLink', 'Junction')
        if ($info.IsFolder -or $info.IsLink) { return $info }
        $info.Length = [long]$item.Length
        $info.IsReadOnly = [bool]($item.Attributes -band [IO.FileAttributes]::ReadOnly)
        $facts = Get-ShredHandleFacts $full
        if ($facts) { $info.HardLinks = $facts.Links }
        $syncRoots = @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial,
                       (Join-Path $env:USERPROFILE 'Dropbox'), (Join-Path $env:USERPROFILE 'Google Drive'),
                       (Join-Path $env:USERPROFILE 'iCloudDrive'), (Join-Path $env:USERPROFILE 'iCloud Drive')) | Where-Object { $_ }
        foreach ($r in $syncRoots) { if (Test-ShredPathUnder $full $r) { $info.IsSynced = $true } }
        $letter = $full.Substring(0, 1)
        $di = New-Object IO.DriveInfo $letter
        if ($di.DriveType -eq 'Removable') { $info.DriveKind = 'Removable' }
        else {
            try {
                $disk = Get-Partition -DriveLetter $letter -ErrorAction Stop | Get-Disk -ErrorAction Stop
                $pd = Get-PhysicalDisk -ErrorAction Stop | Where-Object { [string]$_.DeviceId -eq [string]$disk.Number } | Select-Object -First 1
                if ($pd) { $info.DriveKind = switch ([string]$pd.MediaType) { 'SSD' { 'SSD' } 'HDD' { 'HDD' } default { 'Unknown' } } }
            } catch { }
        }
    } catch { }
    return $info
}

function Get-ShredContext {
    return @{
        ProtectedRoots = Get-ShredProtectedRoots @{ SystemRoot = $env:SystemRoot; ProgramFiles = $env:ProgramFiles; 'ProgramFiles(x86)' = ${env:ProgramFiles(x86)}; ProgramData = $env:ProgramData; SystemDrive = $env:SystemDrive } $RootDir
        UserProfile    = $env:USERPROFILE
    }
}

# ------------------------------------------------------------------------------ the action
# Overwrites then deletes ONE file. No question is asked here: the caller must have asked.
# -OverwriteOnly keeps the (overwritten, emptied) file so tests can look at it.
# True when the open handle is still the file that was confirmed: same drive+file number, same real place, one name.
function Test-ShredHandleMatches($Handle, [string]$ExpectedId, [string]$ExpectedPath) {
    $nowId = [PcstFileFacts]::Identity($Handle); $nowLinks = [PcstFileFacts]::Links($Handle); $nowPath = [PcstFileFacts]::FinalPath($Handle)
    if ($nowPath -and $nowPath.StartsWith('\\?\')) { $nowPath = $nowPath.Substring(4) }
    return ($nowId -and $nowId -eq $ExpectedId -and $nowLinks -eq 1 -and ((-not $ExpectedPath) -or [string]::Equals($nowPath, $ExpectedPath, [StringComparison]::OrdinalIgnoreCase)))
}

# -ExpectedId / -ExpectedPath: what the file was when you confirmed. When they are given (the toolkit always gives them), the
# file is verified on the very handle that is changed, and the final delete is made on that same handle, never by name.
# If it is not the same file any more (swapped, replaced, given more names) nothing is touched.
function Invoke-ShredFile([string]$File, [int]$Passes = 1, [switch]$OverwriteOnly, [string]$ExpectedId = '', [string]$ExpectedPath = '') {
    $notSame = @{ Ok = $false; Message = 'This is not the same file you confirmed (it was swapped, replaced or given more names in the meantime), so nothing was shredded.' }
    $plan = $null
    try {
        $strict = $PSBoundParameters.ContainsKey('ExpectedId'); $roCleared = $false
        if ($strict -and -not $ExpectedId) { return @{ Ok = $false; Message = 'Windows did not give this file a unique identity, so it cannot be shredded safely. Nothing was changed.' } }
        $full = [IO.Path]::GetFullPath($File)
        $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
        if ($item.PSIsContainer) { return @{ Ok = $false; Message = 'That is a folder.' } }
        $len = [long]$item.Length
        $plan = Get-ShredPlan $full $Passes $len
        if ($item.Attributes -band [IO.FileAttributes]::ReadOnly) {
            # Clear the read-only mark through a handle that has been checked first.
            $vh = [PcstFileFacts]::Open($full, $false)
            try {
                if ($strict -and -not (Test-ShredHandleMatches $vh $ExpectedId $ExpectedPath)) { return $notSame }
                $roCleared = [PcstFileFacts]::ClearReadOnly($vh, [uint32][int]$item.Attributes)
            } finally { $vh.Dispose() }
        }
        # Antivirus often holds a file for a moment right after it is created or changed, so try a few times.
        $h = $null
        for ($try = 1; $try -le 4 -and -not $h; $try++) {
            try { $h = [PcstFileFacts]::Open($full, $true) }
            catch [System.IO.IOException] { if ($try -eq 4) { throw }; Start-Sleep -Milliseconds 400 }
        }
        $fs = New-Object IO.FileStream($h, [IO.FileAccess]::Write, 1048576)
        try {
            if ($strict -and -not (Test-ShredHandleMatches $h $ExpectedId $ExpectedPath)) { if ($roCleared) { return @{ Ok = $false; Message = $notSame.Message + ' The read-only mark of the file you confirmed was already removed.' } }; return $notSame }
            if ($len -gt 0) {
                $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
                $buf = New-Object byte[] 1048576
                for ($pass = 1; $pass -le $plan.Passes; $pass++) {
                    $fs.Position = 0; $left = $len
                    while ($left -gt 0) {
                        $n = [int][Math]::Min($left, $buf.Length)
                        $rng.GetBytes($buf)
                        $fs.Write($buf, 0, $n); $left -= $n
                    }
                    $fs.Flush($true)
                }
                $rng.Dispose()
            }
            if (-not $OverwriteOnly) {
                $fs.SetLength(0); $fs.Flush($true)
                # Delete THIS file (the one just overwritten), on this handle. It disappears when the handle closes.
                if (-not [PcstFileFacts]::MarkDelete($h)) { throw 'Windows would not mark the emptied file for deletion.' }
            }
        } finally { $fs.Dispose() }
        if ($OverwriteOnly) { return @{ Ok = $true; Message = 'Overwritten (kept as is, for the test).'; Length = $len } }
        return @{ Ok = $true; Message = 'Shredded.'; Length = $len }
    } catch [System.IO.IOException] {
        return @{ Ok = $false; Message = "Could not shred it. Another program is probably using the file. Close it and try again. ($($_.Exception.Message))" }
    } catch [System.UnauthorizedAccessException] {
        return @{ Ok = $false; Message = ($(if ($roCleared) { 'Windows did not allow it (the file or folder is protected). Its read-only mark was already removed, but the file itself was not changed.' } else { 'Windows did not allow it (the file or folder is protected). Nothing was changed.' })) }
    } catch {
        return @{ Ok = $false; Message = "Could not shred it: $($_.Exception.Message)" }
    }
}
function Write-ShredLog([string]$File, [long]$Length, [string]$Result) {
    try {
        $dir = Join-Path $RootDir 'Logs\Shredder'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Add-Content -LiteralPath (Join-Path $dir 'shredder.log') -Value (Get-ShredLogLine (Get-Date) $File $Length $Result) -Encoding UTF8
    } catch { }
}

# ------------------------------------------------------------------------------ Send to
function Install-ShredSendTo([string]$ScriptPath) {
    $sc = Get-ShredSendToShortcut ([Environment]::GetFolderPath('SendTo')) $ScriptPath
    $ws = New-Object -ComObject WScript.Shell
    $l = $ws.CreateShortcut($sc.Path); $l.TargetPath = $sc.Target; $l.Arguments = $sc.Arguments; $l.WorkingDirectory = $RootDir
    $l.Description = 'Overwrite and delete this file (asks first)'; $l.Save()
    return $sc.Path
}
function Remove-ShredSendTo {
    $sc = Get-ShredSendToShortcut ([Environment]::GetFolderPath('SendTo')) ''
    if (Test-Path -LiteralPath $sc.Path) { Remove-Item -LiteralPath $sc.Path -Force; return $true }
    return $false
}

if ($LibraryOnly) { return }

# ------------------------------------------------------------------------------ main
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$script = Join-Path $EngineDir 'File Shredder.ps1'

if ($InstallSendTo) { Write-Host "Added: $(Install-ShredSendTo $script)"; Write-Host 'Right-click a file > Send to > "Shred this file (PC Security Toolkit)". It always asks first.'; return }
if ($RemoveSendTo) { if (Remove-ShredSendTo) { Write-Host 'Removed the Send to entry.' } else { Write-Host 'There was no Send to entry.' }; return }

if (-not $Path -or -not @($Path | Where-Object { $_ }).Count) {
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = 'Pick the file(s) to shred (permanently destroyed after you confirm)'; $dlg.Multiselect = $true; $dlg.CheckFileExists = $true
    if ($dlg.ShowDialog() -ne 'OK') { Write-Host 'No file picked. Nothing was changed.'; return }
    $Path = @($dlg.FileNames)
}

$ctx = Get-ShredContext
$results = @(); $exit = 0
foreach ($typed in @($Path | Where-Object { $_ })) {
    $name = [IO.Path]::GetFileName($typed)
    # The path as typed, cleaned up (dots, double slashes), and the path Windows really means
    # (short names, links and junctions in parent folders followed). Both must pass; the real one is used.
    try { $f = [IO.Path]::GetFullPath($typed) } catch { $results += "NOT SHREDDED  ${name}: That is not a usable file path."; $exit = 2; continue }
    $typedInfo = Get-ShredInfo $f
    if ($typedInfo.IsLink) { $results += "NOT SHREDDED  ${name}: That is a shortcut or link, not the file itself. The shredder will not follow it."; $exit = 2; continue }
    $facts = Get-ShredHandleFacts $f
    if (-not $facts) { $results += "NOT SHREDDED  ${name}: That file was not found or cannot be opened."; $exit = 2; continue }
    $info = Get-ShredInfo $facts.RealPath
    $ok = Test-ShredAllowed $f $typedInfo $ctx.ProtectedRoots $ctx.UserProfile
    if ($ok.Ok) { $ok = Test-ShredAllowed $facts.RealPath $info $ctx.ProtectedRoots $ctx.UserProfile }
    if (-not $ok.Ok) { $results += "NOT SHREDDED  ${name}: $($ok.Why)"; $exit = 2; continue }
    $f = $facts.RealPath
    $warn = Get-ShredWarnings $info
    $n = (Get-ShredPlan $f $Passes $info.Length).Passes
    if ($Preview) {
        Write-Host "`n$f ($(Format-ShredSize $info.Length))"; (Get-ShredPlan $f $Passes $info.Length).Steps | ForEach-Object { Write-Host "  - $_" }; $warn | ForEach-Object { Write-Host "  ! $_" }
        continue
    }
    $answer = [System.Windows.Forms.MessageBox]::Show((Get-ShredConfirmText $f $info $warn $n), 'PC Security Toolkit - Shred file?', 'YesNo', 'Warning', 'Button2')
    if ($answer -ne 'Yes') { $results += "Skipped (you said No)  $([IO.Path]::GetFileName($f))"; continue }
    $r = Invoke-ShredFile $f $n -ExpectedId $facts.Id -ExpectedPath $facts.RealPath
    Write-ShredLog $f $info.Length $(if ($r.Ok) { 'SHREDDED' } else { 'FAILED' })
    $results += $(if ($r.Ok) { "Shredded  $([IO.Path]::GetFileName($f))" } else { "FAILED  $([IO.Path]::GetFileName($f)): $($r.Message)"; $exit = 1 })
}
if ($Preview) { Write-Host "`nPreview only. Nothing was changed."; $results | ForEach-Object { Write-Host $_ }; exit $exit }
if ($results.Count) { [void][System.Windows.Forms.MessageBox]::Show(($results -join "`n"), 'PC Security Toolkit - File shredder', 'OK', 'Information') }
exit $exit
