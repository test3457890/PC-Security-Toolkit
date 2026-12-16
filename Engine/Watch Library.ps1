<#
  Watch Library.ps1 - read-only helpers for Watch Mode. Dot-source it; it changes nothing.

  Pure functions (tested with fake data in Tests\Watch Mode Tests.ps1):
    ConvertFrom-ConsentKeyName, ConvertTo-ConsentEntry, Compare-ConsentState
    Test-LocalIp, Test-ApprovedApp, Get-ConnectionVerdict, Get-ChangeVerdict
    Compare-Snapshot, Find-RangeValue, Test-AlertAllowed
  Readers (touch the live system, read-only):
    Get-ConsentRaw, Get-ConnectionSnapshot, Get-PersistenceSnapshot, Get-FileTrust, Import-GeoTables
#>

$WatchLibDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$guardPath = Join-Path $WatchLibDir 'Network Guard.ps1'
if (Test-Path -LiteralPath $guardPath) { . $guardPath }

# Remote-control software (same list as Hack Check.ps1).
$RemoteControlPattern = '(?i)AnyDesk|TeamViewer|ScreenConnect|ConnectWise Control|RustDesk|Splashtop|LogMeIn|Atera|UltraViewer|Supremo|AeroAdmin|Chrome Remote Desktop|remoting_host|RemotePC|NinjaRMM|NinjaOne|N-able|Kaseya|GoTo Resolve|Zoho Assist|DWService|Ammyy|Radmin|TightVNC|UltraVNC|RealVNC|TigerVNC|winvnc|Parsec|Remote Utilities|SimpleHelp|MeshAgent|Action1|Level\.io|Tactical RMM'

# Apps that normally use the camera or microphone. Users add their own in Config\watch-approved.json.
$DefaultApprovedApps = @(
    'Microsoft.WindowsCamera', 'MicrosoftTeams', 'MSTeams', 'ms-teams.exe', 'Teams.exe', 'Zoom', 'Zoom.exe',
    'Microsoft.SkypeApp', 'Skype', 'Webex', 'CiscoCollabHost.exe', 'Discord.exe', 'Slack', 'WhatsAppDesktop', 'WhatsApp',
    'obs64.exe', 'chrome.exe', 'msedge.exe', 'firefox.exe', 'brave.exe', 'opera.exe', 'Microsoft.WindowsSoundRecorder',
    'Microsoft.WindowsAlarms', 'Microsoft.Windows.Photos', 'Microsoft.YourPhone', 'Microsoft.WindowsStore', 'Claude', 'ChatGPT',
    'Discord', 'firefox', 'plugin-container.exe', 'crashhelper.exe', 'msedge', 'chrome', 'XboxPcApp', 'XboxPcAppFT.exe', 'WindowsCamera', 'Signal.exe', 'Signal'
)

# ------------------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------------------
function Test-LocalIp([string]$Ip) {
    if (-not $Ip) { return $true }
    if ($Ip -match '^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$)') { return $true }
    if ($Ip -match '^172\.(1[6-9]|2\d|3[01])\.') { return $true }
    if ($Ip -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.') { return $true }   # carrier-grade NAT / Tailscale
    if ($Ip -match '^(::1?$|fe80:|fc|fd)') { return $true }
    if ($Ip -match '^::ffff:(.+)$') { return (Test-LocalIp $Matches[1]) }
    return $false
}

$script:TrustCache = @{}
# 'signed:<publisher>', 'unsigned', 'gone' (file missing) or 'unknown' (no path: system or protected process)
function Get-FileTrust([string]$Path) {
    if (-not $Path) { return 'unknown' }
    if ($script:TrustCache.ContainsKey($Path)) { return $script:TrustCache[$Path] }
    $r = 'unsigned'
    if (-not (Test-Path -LiteralPath $Path)) { $r = 'gone' }
    else {
        $sig = $null
        try { $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop } catch { $script:TrustCache[$Path] = 'unknown'; return 'unknown' }
        if ($sig -and $sig.Status -eq 'Valid' -and $sig.SignerCertificate) {
            $cn = if ($sig.SignerCertificate.Subject -match 'CN=(?:"([^"]+)"|([^,]+))') { if ($Matches[1]) { $Matches[1] } else { $Matches[2] } } else { $sig.SignerCertificate.Subject }
            $r = "signed:$cn"
        }
    }
    $script:TrustCache[$Path] = $r
    return $r
}

function Test-ApprovedApp([string]$App, [string]$Path, [string[]]$Approved) {
    $leaf = if ($Path) { Split-Path $Path -Leaf } else { '' }
    foreach ($a in $Approved) {
        if (-not $a) { continue }
        if ($App -and $App -like "$a*") { return $true }
        if ($leaf -and $leaf -ieq $a) { return $true }
        if ($Path -and $a -match '\\' -and $Path -ieq $a) { return $true }
    }
    return $false
}

function Test-AlertAllowed([hashtable]$State, [string]$Key, [datetime]$Now, [int]$WindowMinutes = 60) {
    if ($State.ContainsKey($Key) -and ($Now - $State[$Key]).TotalMinutes -lt $WindowMinutes) { return $false }
    $State[$Key] = $Now
    return $true
}

# ------------------------------------------------------------------------------
# Camera and microphone (Windows "CapabilityAccessManager" consent store)
#   ...\ConsentStore\webcam\<PackageFamilyName>                 Store apps
#   ...\ConsentStore\webcam\NonPackaged\C:#Program Files#x.exe  desktop apps ('#' replaces '\')
#   LastUsedTimeStart / LastUsedTimeStop are FILETIMEs; Stop = 0 while the device is in use.
# ------------------------------------------------------------------------------
function ConvertFrom-ConsentKeyName([string]$Name, [bool]$NonPackaged) {
    if ($NonPackaged) {
        $path = $Name -replace '#', '\'
        return @{ App = (Split-Path $path -Leaf); Path = $path; Packaged = $false }
    }
    $app = ($Name -split '_')[0]
    return @{ App = $app; Path = ''; Packaged = $true }
}

function ConvertTo-ConsentEntry([string]$Device, [string]$Name, [bool]$NonPackaged, $Start, $Stop, [string]$Hive = 'HKCU') {
    $info = ConvertFrom-ConsentKeyName $Name $NonPackaged
    $s = [int64]0; $e = [int64]0
    if ($null -ne $Start) { $s = [int64]$Start }
    if ($null -ne $Stop) { $e = [int64]$Stop }
    return [pscustomobject]@{
        Key      = "$Hive|$Device|$Name"
        Device   = $Device
        App      = $info.App
        Path     = $info.Path
        Packaged = $info.Packaged
        Start    = $s
        Stop     = $e
        InUse    = ($s -gt 0 -and $e -eq 0)
    }
}

function Get-ConsentRaw {
    $out = @()
    foreach ($hive in 'HKCU:', 'HKLM:') {
        foreach ($device in 'webcam', 'microphone') {
            $base = "$hive\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$device"
            foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
                if ($k.PSChildName -eq 'NonPackaged') {
                    foreach ($n in @(Get-ChildItem -LiteralPath $k.PSPath -ErrorAction SilentlyContinue)) {
                        $p = Get-ItemProperty -LiteralPath $n.PSPath -ErrorAction SilentlyContinue
                        $out += ConvertTo-ConsentEntry $device $n.PSChildName $true $p.LastUsedTimeStart $p.LastUsedTimeStop $hive.TrimEnd(':')
                    }
                } else {
                    $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                    $out += ConvertTo-ConsentEntry $device $k.PSChildName $false $p.LastUsedTimeStart $p.LastUsedTimeStop $hive.TrimEnd(':')
                }
            }
        }
    }
    return $out
}

# Returns events: Started (in use now), Stopped, Brief (started and stopped between two looks).
function Compare-ConsentState([object[]]$Previous, [object[]]$Current) {
    $prev = @{}; foreach ($p in @($Previous)) { if ($p) { $prev[$p.Key] = $p } }
    $events = @()
    foreach ($c in @($Current)) {
        if (-not $c) { continue }
        $p = $prev[$c.Key]
        if ($c.InUse) {
            if (-not $p -or -not $p.InUse -or $p.Start -ne $c.Start) { $events += [pscustomobject]@{ Kind = 'Started'; Entry = $c } }
        } elseif ($p -and $p.InUse) {
            $events += [pscustomobject]@{ Kind = 'Stopped'; Entry = $c }
        } elseif ($p -and $c.Start -gt 0 -and $c.Start -ne $p.Start) {
            $events += [pscustomobject]@{ Kind = 'Brief'; Entry = $c }
        } elseif (-not $p -and $c.Start -gt 0 -and $Previous) {
            $events += [pscustomobject]@{ Kind = 'Brief'; Entry = $c }
        }
    }
    return $events
}

function Get-ConsentVerdict($Entry, [string]$Trust, [string[]]$Approved) {
    if (-not $Entry.Packaged -and $Trust -eq 'unsigned') { return @{ Severity = 'High'; Why = "an unsigned program used the $($Entry.Device)" } }
    if (-not $Entry.Packaged -and $Trust -eq 'gone') { return @{ Severity = 'Medium'; Why = "a program whose file is no longer on disk (often an app that just updated itself) used the $($Entry.Device)" } }
    if (Test-ApprovedApp $Entry.App $Entry.Path $Approved) { return @{ Severity = 'Info'; Why = 'approved app' } }
    if ($Entry.Path -and $Trust -like 'signed:Microsoft*' -and $Entry.Path -like "$env:SystemRoot\*") { return @{ Severity = 'Info'; Why = 'a part of Windows' } }
    return @{ Severity = 'Medium'; Why = 'an app that is not on your approved list' }
}

# ------------------------------------------------------------------------------
# Camera on newer Windows 11: the camera service ("Frame Server") logs every time a camera stream starts
# (event 6, "Initialization Start") in Microsoft-Windows-MF-FrameServer/Camera_FrameServer. Readable without admin.
# It does not say which app; Get-CameraCandidates lists running apps that have camera permission.
# ------------------------------------------------------------------------------
function Get-CameraOpenEvents([datetime]$Since) {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-MF-FrameServer/Camera_FrameServer'; Id = 6; StartTime = $Since } -ErrorAction SilentlyContinue)
    return @($ev | ForEach-Object {
        $dev = if ($_.Message -match 'vid_([0-9a-f]{4})&pid_([0-9a-f]{4})') { "USB camera $($Matches[1]):$($Matches[2])" } else { 'camera' }
        [pscustomobject]@{ Time = $_.TimeCreated; Device = $dev }
    } | Sort-Object Time)
}

# Pure: keeps only camera starts more than $DebounceSeconds after the previous one reported.
function Select-NewCameraOpens([object[]]$Events, $LastReported, [int]$DebounceSeconds = 60) {
    $out = @(); $last = $LastReported
    foreach ($e in @($Events | Sort-Object Time)) {
        if (-not $e) { continue }
        if ($null -eq $last -or ($e.Time - $last).TotalSeconds -gt $DebounceSeconds) { $out += $e; $last = $e.Time }
    }
    return $out
}

function Get-CameraCandidates([object[]]$Processes) {
    $allowed = @()
    $base = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam'
    foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
        if ($k.PSChildName -eq 'NonPackaged') { foreach ($n in @(Get-ChildItem -LiteralPath $k.PSPath -ErrorAction SilentlyContinue)) { $allowed += @{ Path = ($n.PSChildName -replace '#', '\'); Pkg = '' } } }
        elseif ((Get-ItemProperty -LiteralPath $k.PSPath -Name Value -ErrorAction SilentlyContinue).Value -ne 'Deny') { $allowed += @{ Path = ''; Pkg = (($k.PSChildName -split '_')[0]) } }
    }
    $names = @{}
    foreach ($p in @($Processes)) {
        $path = $null; try { $path = $p.Path } catch { }
        if (-not $path) { continue }
        foreach ($a in $allowed) {
            if (($a.Path -and ($path -ieq $a.Path -or (Split-Path $path -Leaf) -ieq (Split-Path $a.Path -Leaf))) -or ($a.Pkg -and $path -like "*\WindowsApps\$($a.Pkg)_*")) { $names[$p.ProcessName] = $path }
        }
    }
    return $names
}

# ------------------------------------------------------------------------------
# Microphone: Windows audio "capture sessions" (Core Audio). An Active capture session = a program is recording
# from a microphone right now. Exact process, real time, no admin. Compiled once with Add-Type.
# ------------------------------------------------------------------------------
$script:MicApiReady = $false
function Initialize-MicApi {
    if ($script:MicApiReady) { return $true }
    if ('PCST.MicSessions' -as [type]) { $script:MicApiReady = $true; return $true }
    try {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
namespace PCST {
  [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IMMDeviceEnumerator { int EnumAudioEndpoints(int dataFlow, int stateMask, out IMMDeviceCollection devices); }
  [ComImport, Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IMMDeviceCollection { int GetCount(out uint count); int Item(uint index, out IMMDevice device); }
  [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IMMDevice { int Activate(ref Guid iid, int clsCtx, IntPtr activationParams, [MarshalAs(UnmanagedType.IUnknown)] out object iface); }
  [ComImport, Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IAudioSessionManager2 { int GetAudioSessionControl(IntPtr a, int b, out IntPtr c); int GetSimpleAudioVolume(IntPtr a, int b, out IntPtr c); int GetSessionEnumerator(out IAudioSessionEnumerator e); }
  [ComImport, Guid("E2F5BB11-0570-40CA-ACDD-3AA01277DEE8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IAudioSessionEnumerator { int GetCount(out int count); int GetSession(int index, out IAudioSessionControl2 session); }
  [ComImport, Guid("bfb7ff88-7239-4fc9-8fa2-07c950be9c6d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
  interface IAudioSessionControl2 {
    int GetState(out int state); int GetDisplayName(IntPtr p); int SetDisplayName(IntPtr a, IntPtr b); int GetIconPath(IntPtr p); int SetIconPath(IntPtr a, IntPtr b);
    int GetGroupingParam(IntPtr p); int SetGroupingParam(IntPtr a, IntPtr b); int RegisterAudioSessionNotification(IntPtr p); int UnregisterAudioSessionNotification(IntPtr p);
    int GetSessionIdentifier(IntPtr p); int GetSessionInstanceIdentifier(IntPtr p); int GetProcessId(out uint pid); int IsSystemSoundsSession(); int SetDuckingPreference(bool b);
  }
  [ComImport, Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")] class MMDeviceEnumeratorCom { }
  public static class MicSessions {
    // Returns the process IDs that have an ACTIVE recording session on any active microphone.
    public static uint[] ActivePids() {
      var result = new List<uint>();
      var en = (IMMDeviceEnumerator)(new MMDeviceEnumeratorCom());
      IMMDeviceCollection col; if (en.EnumAudioEndpoints(1, 1, out col) != 0) return result.ToArray();
      uint n; col.GetCount(out n);
      Guid iid = typeof(IAudioSessionManager2).GUID;
      for (uint i = 0; i < n; i++) {
        IMMDevice dev; if (col.Item(i, out dev) != 0) continue;
        object o; if (dev.Activate(ref iid, 23, IntPtr.Zero, out o) != 0) continue;
        var mgr = (IAudioSessionManager2)o; IAudioSessionEnumerator se; if (mgr.GetSessionEnumerator(out se) != 0) continue;
        int c; se.GetCount(out c);
        for (int j = 0; j < c; j++) {
          IAudioSessionControl2 s; if (se.GetSession(j, out s) != 0) continue;
          int st; s.GetState(out st); uint pid; s.GetProcessId(out pid);
          if (st == 1 && !result.Contains(pid)) result.Add(pid);
        }
      }
      return result.ToArray();
    }
  }
}
'@
        $script:MicApiReady = $true
    } catch { $script:MicApiReady = $false }
    return $script:MicApiReady
}

# Returns @{ <process path or name> = @{ Pid; Process; Path } } for programs recording from a microphone now.
function Get-MicrophoneUsers {
    $out = @{}
    if (-not (Initialize-MicApi)) { return $out }
    foreach ($procId in [PCST.MicSessions]::ActivePids()) {
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
        $name = if ($p) { $p.ProcessName } elseif ($procId -eq 0) { 'System' } else { "pid $procId" }
        $path = $null; if ($p) { try { $path = $p.Path } catch { } }
        $key = if ($path) { $path } else { $name }
        $out[$key] = @{ Pid = [int]$procId; Process = $name; Path = $path }
    }
    return $out
}

# Pure: compares two Get-MicrophoneUsers results.
function Compare-MicUsers([hashtable]$Previous, [hashtable]$Current) {
    $ev = @()
    foreach ($k in $Current.Keys) { if (-not $Previous.ContainsKey($k)) { $ev += [pscustomobject]@{ Kind = 'Started'; Key = $k; User = $Current[$k] } } }
    foreach ($k in $Previous.Keys) { if (-not $Current.ContainsKey($k)) { $ev += [pscustomobject]@{ Kind = 'Stopped'; Key = $k; User = $Previous[$k] } } }
    return $ev
}

# ------------------------------------------------------------------------------
# Network connections
# ------------------------------------------------------------------------------
function Get-ConnectionSnapshot {
    $procs = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $procs[$p.Id] = $p }
    $tcp = @(Get-NetTCPConnection -State Listen, Established -ErrorAction SilentlyContinue)
    $listenPorts = @{}
    foreach ($t in $tcp) { if ([string]$t.State -eq 'Listen') { $listenPorts[[int]$t.LocalPort] = $true } }
    $out = @()
    foreach ($t in $tcp) {
        $p = $procs[[int]$t.OwningProcess]
        $name = if ($p) { $p.ProcessName } else { "pid $($t.OwningProcess)" }
        $path = $null; if ($p) { try { $path = $p.Path } catch { } }
        $state = [string]$t.State
        $out += [pscustomobject]@{
            State = $state; Pid = [int]$t.OwningProcess; Process = $name; Path = $path
            LocalAddress = [string]$t.LocalAddress; LocalPort = [int]$t.LocalPort
            RemoteAddress = [string]$t.RemoteAddress; RemotePort = [int]$t.RemotePort
            Incoming = ($state -eq 'Established' -and $listenPorts.ContainsKey([int]$t.LocalPort) -and [int]$t.LocalPort -lt 49152)
        }
    }
    return $out
}

# $Conn has Process, Path, State, Incoming, RemoteAddress, LocalAddress, LocalPort; $Trust from Get-FileTrust.
function Get-ConnectionVerdict($Conn, [string]$Trust) {
    $reasons = @(); $sev = 'Info'
    $remotePublic = -not (Test-LocalIp $Conn.RemoteAddress)
    $tag = "$($Conn.Process) $($Conn.Path)"
    if ($Conn.State -eq 'Listen') {
        $exposed = -not ($Conn.LocalAddress -match '^(127\.|::1$)')
        if ($exposed) {
            $reasons += "opened port $($Conn.LocalPort) to the network"
            $sev = if ($Trust -eq 'unsigned') { 'High' } elseif ($Trust -eq 'gone') { 'Medium' } else { 'Low' }
        }
        if ($tag -match $RemoteControlPattern) { $reasons += 'remote-control software is waiting for connections'; $sev = 'High' }
        return @{ Severity = $sev; Reasons = $reasons }
    }
    if ($Conn.Incoming -and $remotePublic) { $reasons += 'a computer on the internet connected IN to this PC'; $sev = 'High' }
    if ($tag -match $RemoteControlPattern) { $reasons += 'remote-control software is connected'; $sev = 'High' }
    if ($remotePublic -and $Trust -eq 'unsigned') { $reasons += 'an unsigned program is talking to the internet'; $sev = 'High' }
    if ($remotePublic -and $Trust -eq 'gone') {
        # Store apps live in the protected WindowsApps folder; an old version folder vanishing there means the app updated.
        if ($Conn.Path -like '*\WindowsApps\*') { $reasons += 'a Store app that updated itself while running (restart it to use the new version)'; if ($sev -eq 'Info') { $sev = 'Low' } }
        else { $reasons += 'its program file was replaced or deleted while running (usually an app update; malware sometimes deletes itself)'; if ($sev -ne 'High') { $sev = 'Medium' } }
    }
    if ($remotePublic -and $Conn.Path -match '(?i)\\(Temp|Downloads)\\') { $reasons += 'a program running from a Temp or Downloads folder is talking to the internet'; $sev = 'High' }
    return @{ Severity = $sev; Reasons = $reasons }
}

# ------------------------------------------------------------------------------
# Offline GeoIP / network owner (DB-IP Lite, CC BY 4.0 - see Tools\Get GeoIP Data.ps1)
# Files: Tools\GeoIP\country-v4.tsv and asn-v4.tsv, each line "start<TAB>end<TAB>value", sorted, numeric IPv4.
# ------------------------------------------------------------------------------
function ConvertTo-IPv4Number([string]$Ip) {
    $parts = $Ip.Split('.')
    if ($parts.Count -ne 4) { return $null }
    return ([uint32]$parts[0] -shl 24) + ([uint32]$parts[1] -shl 16) + ([uint32]$parts[2] -shl 8) + [uint32]$parts[3]
}

function Import-RangeTable([string]$File) {
    if (-not (Test-Path -LiteralPath $File)) { return $null }
    $lines = [IO.File]::ReadAllLines($File)
    $n = $lines.Length
    $starts = New-Object 'uint32[]' $n; $ends = New-Object 'uint32[]' $n; $vals = New-Object 'string[]' $n
    $intern = @{}
    for ($i = 0; $i -lt $n; $i++) {
        $f = $lines[$i].Split("`t")
        $starts[$i] = [uint32]$f[0]; $ends[$i] = [uint32]$f[1]
        $v = $f[2]; if (-not $intern.ContainsKey($v)) { $intern[$v] = $v }; $vals[$i] = $intern[$v]
    }
    return @{ Starts = $starts; Ends = $ends; Values = $vals; Count = $n }
}

function New-RangeTable([object[]]$Rows) {
    # For tests: rows of @(startIp, endIp, value), already sorted.
    $n = $Rows.Count
    $starts = New-Object 'uint32[]' $n; $ends = New-Object 'uint32[]' $n; $vals = New-Object 'string[]' $n
    for ($i = 0; $i -lt $n; $i++) { $starts[$i] = ConvertTo-IPv4Number $Rows[$i][0]; $ends[$i] = ConvertTo-IPv4Number $Rows[$i][1]; $vals[$i] = $Rows[$i][2] }
    return @{ Starts = $starts; Ends = $ends; Values = $vals; Count = $n }
}

function Find-RangeValue($Table, [string]$Ip) {
    if (-not $Table -or $Table.Count -eq 0) { return $null }
    if ($Ip -match '^::ffff:(\d+\.\d+\.\d+\.\d+)$') { $Ip = $Matches[1] }
    if ($Ip -notmatch '^\d+\.\d+\.\d+\.\d+$') { return $null }
    $x = ConvertTo-IPv4Number $Ip
    $lo = 0; $hi = $Table.Count - 1
    while ($lo -le $hi) {
        $mid = [int][Math]::Floor(($lo + $hi) / 2)
        if ($x -lt $Table.Starts[$mid]) { $hi = $mid - 1 }
        elseif ($x -gt $Table.Ends[$mid]) { $lo = $mid + 1 }
        else { return $Table.Values[$mid] }
    }
    return $null
}

function Import-GeoTables([string]$Folder) {
    return @{
        Country = Import-RangeTable (Join-Path $Folder 'country-v4.tsv')
        Asn     = Import-RangeTable (Join-Path $Folder 'asn-v4.tsv')
    }
}

# ------------------------------------------------------------------------------
# Persistence and tampering snapshot: a flat hashtable "Category:Key" -> value.
# ------------------------------------------------------------------------------
function Get-PersistenceSnapshot([switch]$IncludeTasks, [string[]]$IgnorePattern = @('PC Security Toolkit')) {
    $s = @{}
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $p) { continue }
        foreach ($prop in $p.PSObject.Properties) { if ($prop.Name -notlike 'PS*') { $s["Startup:$($k -replace '^HK(CU|LM):\\Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\', 'HK$1 ')\$($prop.Name)"] = [string]$prop.Value } }
    }
    foreach ($dir in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue)) { if ($f.Name -ne 'desktop.ini') { $s["Startup:Folder\$($f.Name)"] = $f.FullName } }
    }
    foreach ($svc in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { $s["Service:$($svc.Name)"] = "$($svc.StartMode)|$($svc.PathName)" }
    if (Get-Variable NetworkCriticalServices -ErrorAction SilentlyContinue) {
        foreach ($n in $NetworkCriticalServices.Keys) {
            $v = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n" -Name Start -ErrorAction SilentlyContinue).Start
            if ($null -ne $v) { $s["NetSvc:$n"] = [string]$v }
        }
    }
    if ($IncludeTasks) {
        foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            $a = (@($t.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ; '
            $s["Task:$($t.TaskPath)$($t.TaskName)"] = "$([string]$t.State -ne 'Disabled')|$a"
        }
    }
    try {
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] })
        foreach ($u in @(Get-LocalUser -ErrorAction Stop)) { $s["User:$($u.Name)"] = "$(if ($u.Enabled) { 'enabled' } else { 'disabled' })|$(if ($admins -contains $u.Name) { 'admin' } else { 'standard' })" }
    } catch { }
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp) { $s['Defender:RealTimeProtection'] = [string]$mp.RealTimeProtectionEnabled; $s['Defender:Antivirus'] = [string]$mp.AntivirusEnabled }
    foreach ($fp in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) { $s["Firewall:$($fp.Name)"] = [string]$fp.Enabled }
    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) { $sha = [Security.Cryptography.SHA256]::Create(); $s['Hosts:file'] = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($hosts))) -replace '-', '' }
    $inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($inet) { $s['Proxy:user'] = "$($inet.ProxyEnable)|$($inet.ProxyServer)|$($inet.AutoConfigURL)" }
    $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
    if ($ts) { $s['RemoteDesktop:fDenyTSConnections'] = [string]$ts.fDenyTSConnections }
    foreach ($d in @(Get-CimInstance Win32_DiskDrive -Filter "InterfaceType='USB'" -ErrorAction SilentlyContinue)) { $s["USB:$($d.PNPDeviceID)"] = "$($d.Model)" }
    foreach ($key in @($s.Keys)) { foreach ($ig in $IgnorePattern) { if ("$key $($s[$key])" -match [regex]::Escape($ig)) { $s.Remove($key) } } }
    return $s
}

function Compare-Snapshot([hashtable]$Previous, [hashtable]$Current, [string[]]$SkipCategories = @()) {
    $out = @()
    foreach ($k in $Current.Keys) {
        $cat = ($k -split ':', 2)[0]; if ($SkipCategories -contains $cat) { continue }
        if (-not $Previous.ContainsKey($k)) { $out += [pscustomobject]@{ Key = $k; Category = $cat; Change = 'Added'; Old = $null; New = $Current[$k] } }
        elseif ([string]$Previous[$k] -ne [string]$Current[$k]) { $out += [pscustomobject]@{ Key = $k; Category = $cat; Change = 'Changed'; Old = $Previous[$k]; New = $Current[$k] } }
    }
    foreach ($k in $Previous.Keys) {
        $cat = ($k -split ':', 2)[0]; if ($SkipCategories -contains $cat) { continue }
        if (-not $Current.ContainsKey($k)) { $out += [pscustomobject]@{ Key = $k; Category = $cat; Change = 'Removed'; Old = $Previous[$k]; New = $null } }
    }
    return $out
}

# Turns one snapshot change into Severity / Title / What it means / What to do.
function Get-ChangeVerdict($C) {
    $name = ($C.Key -split ':', 2)[1]
    $v = @{ Severity = 'Info'; Title = "$($C.Category) $($C.Change.ToLower()): $name"; Why = ''; Fix = '' }
    switch ($C.Category) {
        'NetSvc' {
            if ($C.New -eq '4') {
                $v.Severity = 'High'; $v.Title = "Network service $name was set to Disabled"
                $v.Why = 'Wi-Fi or networking will stop working at the next restart (this is exactly what broke a real laptop).'
                $v.Fix = 'Run NETWORK RESCUE Windows.bat > Fix before restarting.'
            }
        }
        'Startup' {
            if ($C.Change -ne 'Removed') { $v.Severity = 'Medium'; $v.Title = "New program set to start automatically: $name"; $v.Why = "It runs: $($C.New)"; $v.Fix = 'If you did not just install something, check it in Task Manager > Startup apps.' }
        }
        'Service' {
            if ($C.Change -eq 'Added') { $v.Severity = 'Medium'; $v.Title = "New Windows service installed: $name"; $v.Why = "$($C.New)"; $v.Fix = 'Normal after installing software or drivers. If not, run "Was I hacked?".' }
        }
        'Task' {
            if ($C.Change -ne 'Removed') {
                $v.Severity = if ($name -like '\Microsoft\*') { 'Info' } else { 'Medium' }
                $v.Title = "Scheduled task $($C.Change.ToLower()): $name"; $v.Why = "$($C.New)"; $v.Fix = 'Check it in Task Scheduler if you do not recognise it.'
            }
        }
        'User' {
            if ($C.Change -eq 'Added') { $v.Severity = if ($C.New -match 'admin') { 'High' } else { 'Medium' }; $v.Title = "New Windows account: $name ($($C.New -replace '\|', ', '))"; $v.Fix = 'Settings > Accounts > Other users. Remove it if you did not create it.' }
            elseif ($C.Change -eq 'Changed' -and $C.New -match 'admin' -and $C.Old -notmatch 'admin') { $v.Severity = 'High'; $v.Title = "Account $name became an administrator"; $v.Fix = 'If you did not do this, remove it from Administrators and change your passwords.' }
        }
        'Defender' { if ($C.New -eq 'False') { $v.Severity = 'High'; $v.Title = "Microsoft Defender $name was turned OFF"; $v.Why = 'Malware often does this first.'; $v.Fix = 'Windows Security > Virus & threat protection > turn it back on.' } }
        'Firewall' { if ($C.New -eq 'False') { $v.Severity = 'High'; $v.Title = "Windows Firewall turned OFF for the $name profile"; $v.Fix = 'Windows Security > Firewall & network protection > turn it on.' } }
        'Hosts' { $v.Severity = 'Medium'; $v.Title = 'The hosts file changed'; $v.Why = 'It can send websites to fake addresses.'; $v.Fix = 'Run "Was I hacked?" to see the entries.' }
        'Proxy' { $v.Severity = 'Medium'; $v.Title = 'Your proxy settings changed'; $v.Why = "Now: $($C.New)"; $v.Fix = 'Settings > Network & internet > Proxy.' }
        'RemoteDesktop' { if ($C.New -eq '0') { $v.Severity = 'High'; $v.Title = 'Remote Desktop was turned ON'; $v.Fix = 'Settings > System > Remote Desktop > Off, unless you meant to.' } }
        'USB' { if ($C.Change -eq 'Added') { $v.Title = "USB drive connected: $($C.New)" } else { $v.Title = "USB drive removed: $($C.Old)" } }
    }
    return $v
}
