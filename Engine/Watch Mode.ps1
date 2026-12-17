<#
  Watch Mode.ps1 - a visible, read-only guard that watches this PC while you use it.

  It notices and explains:
    - camera or microphone turned on, and by which program (approved app, unknown app, unsigned program)
    - which programs talk to which networks (country and network owner, offline) and red flags:
      incoming connections from the internet, remote-control software, unsigned programs, programs in Temp/Downloads
    - new startup programs, services, scheduled tasks, accounts; Defender or firewall turned off; hosts/proxy changes;
      Remote Desktop turned on; network-critical services disabled; USB drives
  It never blocks, deletes or changes anything, never sends data anywhere, and always shows a tray icon.

  Modes:
    (default)   run with a tray icon (right-click: Today's summary, Open log, Pause, Stop)
    -Once       look once and print what it sees (JSON with -Json) - useful for AI helpers
    -Seconds N  run without a tray icon for N seconds, then stop (testing)
    -Install    start Watch Mode when you sign in (adds a shortcut to your Startup folder)
    -Uninstall  remove that shortcut
#>
param(
    [switch]$Once,
    [int]$Seconds = 0,
    [switch]$Json,
    [switch]$Install,
    [switch]$Uninstall,
    [ValidateSet('', 'Home', 'School', 'Work', 'Public')][string]$Label = '',
    [int]$IntervalSeconds = 5
)

# Started from PowerShell 7 (any install type), Windows PowerShell inherits a module path that breaks Get-AuthenticodeSignature; always use its own.
if ($PSVersionTable.PSEdition -ne 'Core') {
    $env:PSModulePath = ((Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules'), [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')) -join ';'
}

$EngineDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$RootDir   = Split-Path -Parent $EngineDir
. (Join-Path $EngineDir 'Watch Library.ps1')
. (Join-Path $EngineDir 'Spy Check Library.ps1')
. (Join-Path $EngineDir 'Defend Library.ps1')
. (Join-Path $EngineDir 'Defend Actions.ps1')
. (Join-Path $EngineDir 'Network Bait Library.ps1')
. (Join-Path $EngineDir 'Home Network Reader.ps1')

$LogDir      = Join-Path $RootDir "Reports\Watch Mode\$env:COMPUTERNAME"
$ConfigDir   = Join-Path $RootDir 'Config'
$ApprovedFile = Join-Path $ConfigDir 'watch-approved.json'
$ConsentFile = Join-Path $ConfigDir 'watch-mode-consent.txt'
$GeoDir      = Join-Path $RootDir 'Tools\GeoIP'
$ShortcutPath = Join-Path ([Environment]::GetFolderPath('Startup')) 'PC Security Toolkit Watch Mode.lnk'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

# ------------------------------------------------------------------------------ install / uninstall
if ($Install) {
    $sh = New-Object -ComObject WScript.Shell
    $lnk = $sh.CreateShortcut($ShortcutPath)
    $lnk.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`""
    $lnk.WorkingDirectory = $RootDir
    $lnk.Description = 'PC Security Toolkit Watch Mode (read-only, shows a tray icon)'
    $lnk.Save()
    Write-Host "Watch Mode will start when you sign in. Shortcut: $ShortcutPath" -ForegroundColor Green
    Write-Host 'Remove it any time with WATCH MODE Windows.bat > Stop starting at sign-in.'
    return
}
if ($Label) {
    $id = Get-CurrentNetworkIdentity
    if (-not $id -or -not $id.Key) { Write-Host 'This network cannot be identified (no router found), so it stays Public.' -ForegroundColor Yellow; return }
    Set-NetworkLabel $id.Key $Label
    Write-Host "'$($id.ProfileName)' is now labelled $Label." -ForegroundColor Green
    return
}
if ($Uninstall) {
    if (Test-Path -LiteralPath $ShortcutPath) { Remove-Item -LiteralPath $ShortcutPath -Force; Write-Host 'Watch Mode will no longer start at sign-in.' -ForegroundColor Green }
    else { Write-Host 'Watch Mode was not set to start at sign-in.' }
    return
}

# ------------------------------------------------------------------------------ state
$script:Approved = @($DefaultApprovedApps)
if (Test-Path -LiteralPath $ApprovedFile) { try { $script:Approved += @((Get-Content -LiteralPath $ApprovedFile -Raw | ConvertFrom-Json).approved) } catch { } }
else { New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null; @{ approved = @(); note = 'Add program names (Zoom.exe) or Store app names that may use your camera and microphone without a warning.' } | ConvertTo-Json | Out-File -LiteralPath $ApprovedFile -Encoding utf8 }

$script:Geo = $null
$script:Consent = @()
$script:SeenConn = @{}
$script:SeenListen = @{}
$script:Persist = $null
$script:PersistTick = 0
$script:AlertState = @{}
$script:FlagSeen = @{}
$script:ErrorState = @{}
$script:CamSince = $null; $script:CamLastOpen = $null; $script:CamGroup = $null; $script:MicUsers = $null
$script:Summary = @{ Started = (Get-Date).ToString('s'); Camera = @(); Talkers = @{}; Flags = @(); Changes = @(); Spy = @() }
$script:SpyBaseline = $null
$script:SpyTick = 0
$script:SpySeen = @{}
$script:SpyLast = $null
$script:BaitListeners = @{}
$script:BaitTick = 0
$script:BaitHome = $false
$script:BaitLastTouch = $null
$script:HomeTick = 0
$script:HomeLast = $null
$script:LastAlertAction = $null
$script:InCountdown = $false
$script:PendingOffline = $null
$script:Paused = $false
$script:FirstPass = $true

function Get-Geo([string]$Ip) {
    if (-not $script:Geo) { return @{ Country = ''; Org = '' } }
    return @{ Country = [string](Find-RangeValue $script:Geo.Country $Ip); Org = [string](Find-RangeValue $script:Geo.Asn $Ip) }
}

function Write-WatchEvent([string]$Type, [string]$Severity, [string]$Title, [string]$Why, [string]$Fix, $Data, [string]$AlertKey, [string]$Action) {
    $e = [ordered]@{ Time = (Get-Date).ToString('s'); Type = $Type; Severity = $Severity; Title = $Title; Why = $Why; Fix = $Fix; Data = $Data }
    $line = $e | ConvertTo-Json -Depth 5 -Compress
    Add-Content -LiteralPath (Join-Path $LogDir ("events-{0}.jsonl" -f (Get-Date -Format 'yyyy-MM-dd'))) -Value $line -Encoding UTF8
    if ($Severity -eq 'High' -or $Severity -eq 'Medium') {
        if (-not $script:FlagSeen.ContainsKey("$Severity|$Title")) { $script:FlagSeen["$Severity|$Title"] = $true; $script:Summary.Flags += "$((Get-Date).ToString('HH:mm')) [$Severity] $Title" }
        if (-not $AlertKey) { $AlertKey = $Title }
        if (Test-AlertAllowed $script:AlertState $AlertKey (Get-Date) 60) { Show-Alert $Severity $Title $Why $Action; if ($script:Notify -and (Test-OfflineOffer $Type $Severity)) { $script:PendingOffline = "$Title. $Why" } }
    }
    if (-not $script:Notify -and -not $Json -and -not $Once -and -not $script:FirstPass) {
        $c = switch ($Severity) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'Gray' } default { 'DarkGray' } }
        Write-Host ("{0} [{1}] {2}" -f (Get-Date -Format 'HH:mm:ss'), $Severity, $Title) -ForegroundColor $c
    }
}

function Show-Alert([string]$Severity, [string]$Title, [string]$Why, [string]$Action) {
    if (-not $script:Notify) { return }
    $script:LastAlertAction = $Action
    $icon = if ($Severity -eq 'High') { [System.Windows.Forms.ToolTipIcon]::Warning } else { [System.Windows.Forms.ToolTipIcon]::Info }
    $text = if ($Why) { "$Why`nClick for details." } else { 'Click for details.' }
    $script:Notify.ShowBalloonTip(15000, "Watch Mode: $Title", $text, $icon)
}

# ------------------------------------------------------------------------------ the three watchers
# Camera (newer Windows): the camera service's own log. Groups repeats from the same likely app.
function Watch-CameraLog {
    $since = if ($script:CamSince) { $script:CamSince } else { (Get-Date).AddSeconds(-2) }
    $script:CamSince = Get-Date
    $opens = @(Select-NewCameraOpens @(Get-CameraOpenEvents $since) $script:CamLastOpen 60)
    if (-not $opens.Count) { return }
    $procs = @(Get-Process -ErrorAction SilentlyContinue)
    foreach ($o in $opens) {
        $script:CamLastOpen = $o.Time
        $justStarted = @($procs | Where-Object { $_.StartTime -and ($o.Time - $_.StartTime).TotalSeconds -ge -1 -and ($o.Time - $_.StartTime).TotalSeconds -le 10 } | ForEach-Object ProcessName | Select-Object -Unique)
        $cands = Get-CameraCandidates $procs
        $likely = if ($justStarted | Where-Object { $cands.ContainsKey($_) }) { @($justStarted | Where-Object { $cands.ContainsKey($_) }) } else { @($cands.Keys | Sort-Object) }
        $groupKey = ($likely -join ',')
        $script:Summary.Camera += "$($o.Time.ToString('HH:mm')) Camera ON (likely: $(if ($groupKey) { $groupKey } else { 'unknown' }))"
        if ($script:CamGroup -and $script:CamGroup.Key -eq $groupKey -and ($o.Time - $script:CamGroup.Logged).TotalMinutes -lt 30) { $script:CamGroup.Count++; continue }
        $repeat = if ($script:CamGroup -and $script:CamGroup.Key -eq $groupKey -and $script:CamGroup.Count -gt 0) { " (it also turned on $($script:CamGroup.Count) more time(s) in the last 30 minutes)" } else { '' }
        $script:CamGroup = @{ Key = $groupKey; Logged = $o.Time; Count = 0 }
        $unapproved = @($likely | Where-Object { -not (Test-ApprovedApp $_ $cands[$_] $script:Approved) -and -not (Test-ApprovedApp "$_.exe" $cands[$_] $script:Approved) })
        $sev = if (-not $likely.Count -or $unapproved.Count) { 'Medium' } else { 'Info' }
        $title = if ($likely.Count) { "Camera turned ON - likely $($likely -join ' or ')$repeat" } else { "Camera turned ON - the app could not be identified$repeat" }
        $why = "Windows' camera service started $($o.Device) at $($o.Time.ToString('HH:mm:ss')). Windows does not record which app asked; Watch Mode lists running apps that have camera permission$(if ($justStarted) { ' and started just before' })."
        if ($unapproved.Count) { $why += " Not on your approved list: $($unapproved -join ', ')." }
        Write-WatchEvent 'Camera' $sev $title $why 'If your camera light came on unexpectedly, close those apps and check Settings > Privacy & security > Camera. Some apps (for example Discord) briefly open cameras to check them.' @{ Time = $o.Time.ToString('s'); Device = $o.Device; Likely = $likely } "camlog|$groupKey" 'ms-settings:privacy-webcam'
    }
}

# Microphone: exact program, real time, from Windows audio capture sessions.
function Watch-Microphone {
    $now = Get-MicrophoneUsers
    if ($null -eq $script:MicUsers) { $script:MicUsers = $now; foreach ($u in $now.Values) { Write-WatchEvent 'Microphone' 'Info' "Microphone already in use by $($u.Process) when Watch Mode started" '' '' $u }; return }
    foreach ($ev in @(Compare-MicUsers $script:MicUsers $now)) {
        $u = $ev.User
        if ($ev.Kind -eq 'Stopped') { Write-WatchEvent 'Microphone' 'Info' "Microphone released by $($u.Process)" '' '' $u; continue }
        $trust = Get-FileTrust $u.Path
        $entry = [pscustomobject]@{ App = $u.Process; Path = $u.Path; Packaged = ($u.Path -like '*\WindowsApps\*'); Device = 'microphone' }
        $v = Get-ConsentVerdict $entry $trust $script:Approved
        $script:Summary.Camera += "$((Get-Date).ToString('HH:mm')) Microphone ON: $($u.Process)"
        Write-WatchEvent 'Microphone' $v.Severity "Microphone turned ON by $($u.Process) ($trust)" "This is $($v.Why). Program: $($u.Path)" 'If you are not in a call or recording, close the program and check Settings > Privacy & security > Microphone.' $u "mic|$($ev.Key)" 'ms-settings:privacy-microphone'
    }
    $script:MicUsers = $now
}

function Watch-CameraMic {
    try { Watch-CameraLog } catch { Write-WatchError 'Camera log watcher' $_ }
    try { Watch-Microphone } catch { Write-WatchError 'Microphone watcher' $_ }
    $now = @(Get-ConsentRaw)
    if ($script:FirstPass) {
        foreach ($c in $now | Where-Object InUse) { Write-WatchEvent 'Camera' 'Info' "$(if ($c.Device -eq 'webcam') { 'Camera' } else { 'Microphone' }) already in use by $($c.App) when Watch Mode started" '' '' $c }
        $script:Consent = $now; return
    }
    foreach ($ev in @(Compare-ConsentState $script:Consent $now)) {
        $e = $ev.Entry
        $dev = if ($e.Device -eq 'webcam') { 'Camera' } else { 'Microphone' }
        $trust = if ($e.Packaged) { 'store app' } else { Get-FileTrust $e.Path }
        $who = if ($e.Path) { "$($e.App) ($trust)" } else { "$($e.App) (Store app)" }
        $settings = if ($e.Device -eq 'webcam') { 'ms-settings:privacy-webcam' } else { 'ms-settings:privacy-microphone' }
        switch ($ev.Kind) {
            'Started' {
                $v = Get-ConsentVerdict $e $trust $script:Approved
                $script:Summary.Camera += "$((Get-Date).ToString('HH:mm')) $dev ON: $($e.App)"
                Write-WatchEvent 'Camera' $v.Severity "$dev turned ON by $who" "This is $($v.Why)." "If you did not expect this, close the program and turn its access off in Settings > Privacy & security > $dev." $e "cam|$($e.Key)" $settings
            }
            'Stopped' { Write-WatchEvent 'Camera' 'Info' "$dev turned off ($($e.App))" '' '' $e }
            'Brief' {
                $v = Get-ConsentVerdict $e $trust $script:Approved
                $script:Summary.Camera += "$((Get-Date).ToString('HH:mm')) $dev used briefly: $($e.App)"
                Write-WatchEvent 'Camera' $v.Severity "$dev was used briefly by $who" "This is $($v.Why)." "Settings > Privacy & security > $dev shows every app that used it." $e "cam|$($e.Key)" $settings
            }
        }
    }
    $script:Consent = $now
}

function Watch-Connections {
    foreach ($c in @(Get-ConnectionSnapshot)) {
        if ($c.State -eq 'Listen') {
            $key = "$($c.Process)|$($c.LocalPort)"
            if ($script:SeenListen.ContainsKey($key)) { continue }
            $script:SeenListen[$key] = $true
            if ($script:FirstPass) { continue }
            $trust = Get-FileTrust $c.Path
            $v = Get-ConnectionVerdict $c $trust
            if (-not $v.Reasons.Count) { continue }
            Write-WatchEvent 'Port' $v.Severity "$($c.Process) $($v.Reasons -join '; ')" "Program: $($c.Path) ($trust)." 'If you do not recognise the program, run "Was I hacked?" and check it in Task Manager.' $c "port|$key" $null
            continue
        }
        if (Test-LocalIp $c.RemoteAddress) { continue }
        $key = "$($c.Process)|$($c.RemoteAddress)"
        if ($script:SeenConn.ContainsKey($key)) { continue }
        $script:SeenConn[$key] = $true
        $trust = Get-FileTrust $c.Path
        $geo = Get-Geo $c.RemoteAddress
        $where = (@($geo.Org, $geo.Country) | Where-Object { $_ }) -join ', '
        if (-not $where) { $where = 'unknown network' }
        if (-not $script:Summary.Talkers.ContainsKey($c.Process)) { $script:Summary.Talkers[$c.Process] = @{ Trust = $trust; Where = @{} } }
        $script:Summary.Talkers[$c.Process].Where[$where] = 1 + [int]$script:Summary.Talkers[$c.Process].Where[$where]
        $v = Get-ConnectionVerdict $c $trust
        $data = [ordered]@{ Process = $c.Process; Path = $c.Path; Trust = $trust; Remote = "$($c.RemoteAddress):$($c.RemotePort)"; Country = $geo.Country; Org = $geo.Org; Incoming = $c.Incoming }
        if ($v.Severity -eq 'High' -or $v.Severity -eq 'Medium') {
            Write-WatchEvent 'Connection' $v.Severity "$($c.Process): $($v.Reasons -join '; ')" "Other side: $($c.RemoteAddress) ($where). Program: $($c.Path) ($trust). A country alone is not proof of anything - many normal services are abroad." 'If you did not start this, disconnect from the internet, close the program, and run "Was I hacked?". Ask a trusted person before paying or calling anyone.' $data "conn|$($c.Process)|$($v.Reasons -join ',')" $null
        } elseif (-not $script:FirstPass) {
            Write-WatchEvent 'Connection' 'Info' "$($c.Process) -> $where" '' '' $data
        }
    }
}

function Watch-Changes {
    $script:PersistTick++
    $withTasks = ($script:PersistTick % 24 -eq 1)        # tasks every ~2 minutes, the rest every ~1 minute
    if (-not $script:FirstPass -and ($script:PersistTick % 12) -ne 1) { return }
    $now = Get-PersistenceSnapshot -IncludeTasks:$withTasks
    if (-not $script:Persist) { $script:Persist = $now; return }
    $skip = if ($withTasks) { @() } else { @('Task') }
    if (-not $withTasks) { foreach ($k in @($script:Persist.Keys)) { if ($k -like 'Task:*') { $now[$k] = $script:Persist[$k] } } }
    foreach ($c in @(Compare-Snapshot $script:Persist $now $skip)) {
        $v = Get-ChangeVerdict $c
        $script:Summary.Changes += "$((Get-Date).ToString('HH:mm')) [$($v.Severity)] $($v.Title)"
        Write-WatchEvent 'Change' $v.Severity $v.Title $v.Why $v.Fix $c "chg|$($c.Key)" $null
    }
    $script:Persist = $now
}

# "Is someone watching my traffic?" about once a minute; saved Wi-Fi networks every ~10 minutes.
function Watch-SpyCheck {
    $script:SpyTick++
    if (-not $script:FirstPass -and ($script:SpyTick % 12) -ne 1) { return }
    if (-not $script:SpyBaseline) { $script:SpyBaseline = Import-SpyBaseline }
    $r = Invoke-SpyCheck $script:SpyBaseline -SkipProfiles:(($script:SpyTick % 120) -ne 1)
    $script:SpyLast = $r
    if ($r.WifiStatus -eq 'NeedsLocation' -and -not $script:SpySeen.ContainsKey('needs-location')) {
        $script:SpySeen['needs-location'] = $true
        Write-WatchEvent 'Spy' 'Info' 'Fake Wi-Fi (evil twin) check is off: Windows needs location permission' 'Windows only shows nearby Wi-Fi networks to apps allowed to use location.' 'Settings > Privacy & security > Location > turn on "Let desktop apps access your location". Nothing is sent anywhere.' $null 'spy|needs-location' 'ms-settings:privacy-location'
    }
    foreach ($f in $r.Findings) {
        $sig = "$($f.Kind)|$(($f.Data | ConvertTo-Json -Compress -Depth 3))"
        $strongAgain = ($f.Severity -eq 'High') -and $script:SpySeen.ContainsKey($sig) -and ((Get-Date) - $script:SpySeen[$sig]).TotalMinutes -ge 60
        if ($script:SpySeen.ContainsKey($sig) -and -not $strongAgain) { continue }
        $script:SpySeen[$sig] = Get-Date
        $script:Summary.Spy += "$((Get-Date).ToString('HH:mm')) [$($f.Severity)] $($f.Title)"
        $action = if ($f.Kind -eq 'RiskySavedOpen') { 'ms-settings:network-wifisettings' } else { $null }
        Write-WatchEvent 'Spy' $f.Severity $f.Title $f.Why $f.Fix ([ordered]@{ Kind = $f.Kind; Network = $r.Network; Label = $r.Label; Data = $f.Data }) "spy|$sig" $action
    }
}

# ------------------------------------------------------------------------------ network bait (Phase 4)
# Fake printer, camera, router page, remote desktop, FTP and telnet ports, open only while this PC is
# on a network labelled Home and you turned bait on. Accept, record who, close. Nothing is read.
function Get-NetworkBaitSettingsPath { Join-Path $env:LOCALAPPDATA 'PC Security Toolkit\network-bait.json' }
function Get-NetworkBaitSettings {
    $f = Get-NetworkBaitSettingsPath
    $s = @{ enabled = $false; trusted = @(); disabled = @() }
    if (Test-Path -LiteralPath $f) { try { $j = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json; $s.enabled = [bool]$j.enabled; $s.trusted = @($j.trusted | Where-Object { $_ }); $s.disabled = @($j.disabled | Where-Object { $_ }) } catch { } }
    return $s
}
function Save-NetworkBaitSettings($S) { $f = Get-NetworkBaitSettingsPath; New-Item -ItemType Directory -Force -Path (Split-Path $f) | Out-Null; $S | ConvertTo-Json | Out-File -LiteralPath $f -Encoding utf8 }

function Stop-NetworkBait {
    foreach ($l in @($script:BaitListeners.Values)) { try { $l.Listener.Stop() } catch { } }
    $script:BaitListeners = @{}
}

function Start-NetworkBait($Settings) {
    $busy = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
    foreach ($b in Select-NetworkBait $busy $Settings.disabled) {
        if ($script:BaitListeners.ContainsKey($b.port)) { continue }
        try {
            $l = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::IPv6Any), $b.port
            $l.Server.DualMode = $true
            $l.Start(4)
            $script:BaitListeners[$b.port] = @{ Listener = $l; Bait = $b }
        } catch { }
    }
}

function Watch-NetworkBait {
    $script:BaitTick++
    if ($script:FirstPass -or ($script:BaitTick % 12) -eq 1) {
        $s = Get-NetworkBaitSettings
        $isHome = $false
        if ($s.enabled) {
            $id = Get-CurrentNetworkIdentity
            if ($id) { $isHome = (Test-NetworkBaitAllowed (Resolve-NetworkLabel $id.Key (Import-NetworkLabels) $id.Category)).Ok }
        }
        $script:BaitHome = $isHome
        if ($isHome) { Start-NetworkBait $s } elseif ($script:BaitListeners.Count) { Stop-NetworkBait }
        $script:BaitSettings = $s
    }
    if (-not $script:BaitListeners.Count) { return }
    $own = $null
    foreach ($entry in @($script:BaitListeners.Values)) {
        $n = 0
        while ($n -lt 20 -and $entry.Listener.Pending()) {
            $n++
            $c = $entry.Listener.AcceptTcpClient()
            $ep = $c.Client.RemoteEndPoint
            $c.Close()   # dumb on purpose: nothing the other side sends is read
            if (-not $own) { $own = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress }) }
            $ip = ([string]$ep.Address) -replace '^::ffff:', ''
            $mac = [string](Get-NetNeighbor -IPAddress $ip -ErrorAction SilentlyContinue | Select-Object -First 1).LinkLayerAddress
            $v = Get-NetworkBaitVerdict $ip $own $mac $script:BaitSettings.trusted
            if (-not $v.Alert) { continue }
            $device = $null
            if (Get-Command Import-HomeStore -ErrorAction SilentlyContinue) {
                try { $hs = Import-HomeStore (Get-HomeStorePath); $mk = ($mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant(); foreach ($nk in $hs.Networks.Keys) { $d = $hs.Networks[$nk].Devices[$mk]; if ($d) { $device = [pscustomobject]@{ Name = $(if ($d.Name) { $d.Name } else { $d.HostName }); Maker = $d.Vendor } } } } catch { }
            }
            $txt = Get-NetworkBaitAlertText $entry.Bait $v.Ip $mac $device
            $script:BaitLastTouch = @{ Ip = $v.Ip; Mac = $mac; Time = Get-Date }
            $script:Summary.Flags += "$((Get-Date).ToString('HH:mm')) [$($txt.Severity)] $($txt.Title)"
            Write-WatchEvent 'Bait' $txt.Severity $txt.Title $txt.Why $txt.Fix ([ordered]@{ RemoteAddress = $v.Ip; Mac = $mac; Port = $entry.Bait.port; Bait = $entry.Bait.id }) "bait|$($v.Ip)|$($entry.Bait.id)" $null
        }
    }
}

# Home Network (Phase 3): on a network labelled Home only, read Windows' neighbour table about once
# a minute (passive: no ping, no scan) and say when a new device joins. Refuses on other networks.
function Watch-HomeNetwork {
    $script:HomeTick++
    if (-not $script:FirstPass -and ($script:HomeTick % 12) -ne 6) { return }
    $r = Invoke-HomeWatchPass
    $script:HomeLast = $r
    if (-not $r.Ok) { return }
    foreach ($f in $r.Findings) {
        if ($f.Severity -eq 'Info') { Write-WatchEvent 'Home' 'Info' $f.Title $f.Why '' ([ordered]@{ Ip = $f.Ip; Mac = $f.Mac }) $null; continue }
        $script:Summary.Changes += "$((Get-Date).ToString('HH:mm')) [$($f.Severity)] $($f.Title)"
        Write-WatchEvent 'Home' $f.Severity $f.Title $f.Why $f.Fix ([ordered]@{ Ip = $f.Ip; Mac = $f.Mac; Network = $r.Network }) "home|$($f.Mac)" $null
    }
}

function Write-WatchError([string]$Part, $Err) {
    $msg = "$($Part): $($Err.Exception.Message)"
    if (Test-AlertAllowed $script:ErrorState $msg (Get-Date) 60) { Write-WatchEvent 'Error' 'Info' $msg '' '' $null }
}

function Invoke-WatchPass {
    if ($script:Paused -or $script:InCountdown) { return }
    try { Watch-CameraMic } catch { Write-WatchError 'Camera watcher' $_ }
    try { Watch-Connections } catch { Write-WatchError 'Connection watcher' $_ }
    try { Watch-Changes } catch { Write-WatchError 'Change watcher' $_ }
    try { Watch-SpyCheck } catch { Write-WatchError 'Spy check' $_ }
    try { Watch-NetworkBait } catch { Write-WatchError 'Network bait' $_ }
    try { Watch-HomeNetwork } catch { Write-WatchError 'Home network' $_ }
    $script:FirstPass = $false
}

# A short, AI-friendly digest (a few KB instead of the full log).
function Get-WatchDigest {
    $talk = @()
    foreach ($p in $script:Summary.Talkers.Keys) {
        $t = $script:Summary.Talkers[$p]
        $top = @($t.Where.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { $_.Key })
        $talk += [ordered]@{ Program = $p; Trust = $t.Trust; Talks = $top }
    }
    return [ordered]@{
        Tool = 'PC Security Toolkit - Watch Mode'; Computer = $env:COMPUTERNAME; Since = $script:Summary.Started; Now = (Get-Date).ToString('s')
        GeoData = [bool]$script:Geo
        Flags = @($script:Summary.Flags | Select-Object -Last 30); CameraMic = @($script:Summary.Camera | Select-Object -Last 30)
        Changes = @($script:Summary.Changes | Select-Object -Last 30); Programs = @($talk | Sort-Object { $_.Program })
        SpyCheck = [ordered]@{
            Network = $(if ($script:SpyLast) { $script:SpyLast.Network } else { $null }); Label = $(if ($script:SpyLast) { $script:SpyLast.Label } else { $null })
            LearningWeek = $(if ($script:SpyLast) { $script:SpyLast.Learning } else { $null }); WifiScan = $(if ($script:SpyLast) { $script:SpyLast.WifiStatus } else { $null })
            Findings = @($script:Summary.Spy | Select-Object -Last 30)
        }
        Note = 'Countries are context, not proof. Red flags: incoming internet connections, remote-control software, unsigned programs, unexpected camera/microphone use, someone in the middle of your network (evil twin, ARP spoofing, unknown root certificates).'
    }
}

function Save-Digest { Get-WatchDigest | ConvertTo-Json -Depth 5 | Out-File -LiteralPath (Join-Path $LogDir ("summary-{0}.json" -f (Get-Date -Format 'yyyy-MM-dd'))) -Encoding utf8 }

# ------------------------------------------------------------------------------ main
if (Test-Path $GeoDir) { $script:Geo = Import-GeoTables $GeoDir; if (-not $script:Geo.Country) { $script:Geo = $null } }
# Loading the tables leaves ~60 MB of temporary text behind; release it before watching starts.
[GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect()

if ($Once) {
    $script:FirstPass = $false
    $script:Persist = $null
    Watch-Connections
    $cams = @(Get-ConsentRaw | Where-Object InUse | ForEach-Object { "$(if ($_.Device -eq 'webcam') { 'Camera' } else { 'Microphone' }) in use by $($_.App)" })
    $d = Get-WatchDigest; $d.CameraMic = $cams
    $listen = @(Get-ConnectionSnapshot | Where-Object { $_.State -eq 'Listen' -and $_.LocalAddress -notmatch '^(127\.|::1$)' } | Group-Object Process | ForEach-Object { "$($_.Name): " + ((@($_.Group | ForEach-Object LocalPort | Sort-Object -Unique)) -join ',') })
    $d.OpenPorts = $listen
    $spy = Invoke-SpyCheck (Import-SpyBaseline)
    $d.SpyCheck = [ordered]@{ Network = $spy.Network; Label = $spy.Label; LearningWeek = $spy.Learning; WifiScan = $spy.WifiStatus
                              Findings = @($spy.Findings | ForEach-Object { "[$($_.Severity)] $($_.Title)" }) }
    if ($Json) { $d | ConvertTo-Json -Depth 5; return }
    Write-Host "== Who is this PC talking to right now? ($env:COMPUTERNAME) ==" -ForegroundColor Cyan
    if (-not $script:Geo) { Write-Host '  (No offline country data yet: run Tools\Get GeoIP Data.ps1 to add country and network owner.)' -ForegroundColor DarkGray }
    foreach ($p in $d.Programs) { Write-Host ("  {0,-28} {1}" -f $p.Program, ($p.Talks -join ' | ')) ; Write-Host ("  {0,-28} {1}" -f '', $p.Trust) -ForegroundColor DarkGray }
    Write-Host ''; Write-Host '  Ports open to the network:' -ForegroundColor Cyan; $listen | ForEach-Object { Write-Host "    $_" }
    Write-Host ''; Write-Host '  Camera / microphone in use now:' -ForegroundColor Cyan; if ($cams) { $cams | ForEach-Object { Write-Host "    $_" -ForegroundColor Yellow } } else { Write-Host '    none' -ForegroundColor Green }
    Write-Host ''; Write-Host '  Red flags:' -ForegroundColor Cyan; if ($d.Flags) { $d.Flags | ForEach-Object { Write-Host "    $_" -ForegroundColor Red } } else { Write-Host '    none' -ForegroundColor Green }
    Write-Host ''; Write-Host "  Is someone watching my traffic? (network: $($spy.Network), labelled $($spy.Label)$(if ($spy.Learning) { ', learning week' }))" -ForegroundColor Cyan
    if ($spy.WifiStatus -eq 'NeedsLocation') { Write-Host '    Fake Wi-Fi check is off: turn on Settings > Privacy & security > Location > "Let desktop apps access your location".' -ForegroundColor DarkGray }
    if ($spy.Findings) {
        foreach ($f in $spy.Findings) {
            $c = switch ($f.Severity) { 'High' { 'Red' } 'Medium' { 'Yellow' } default { 'Gray' } }
            Write-Host "    [$($f.Severity)] $($f.Title)" -ForegroundColor $c
            if ($f.Severity -ne 'Info' -or $f.Kind -eq 'RiskySavedOpen') { Write-Host "        $($f.Fix)" -ForegroundColor DarkGray }
        }
    } else { Write-Host '    nothing found' -ForegroundColor Green }
    return
}

if ($Seconds -gt 0) {
    $end = (Get-Date).AddSeconds($Seconds)
    Invoke-WatchPass
    Write-Host "Watching for $Seconds seconds (no tray icon)..." -ForegroundColor Cyan
    while ((Get-Date) -lt $end) { Start-Sleep -Seconds $IntervalSeconds; Invoke-WatchPass }
    Save-Digest
    Write-Host "Log: $LogDir" -ForegroundColor DarkGray
    return
}

# Tray mode
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
if (-not (Test-Path -LiteralPath $ConsentFile)) {
    $msg = "Watch Mode watches THIS PC while you use it: camera and microphone use, which programs connect to the internet, and new startup items or accounts.`n`nIt only reads. It never blocks, deletes or uploads anything, and it keeps a tray icon visible while it runs.`n`nOnly use it on your own PC. Start Watch Mode?"
    $r = [System.Windows.Forms.MessageBox]::Show($msg, 'PC Security Toolkit - Watch Mode', 'YesNo', 'Question')
    if ($r -ne 'Yes') { return }
    "Agreed $(Get-Date -Format s) by $env:USERNAME" | Out-File -LiteralPath $ConsentFile -Encoding utf8
}

$script:Notify = New-Object System.Windows.Forms.NotifyIcon
$script:Notify.Icon = [System.Drawing.SystemIcons]::Shield
$script:Notify.Text = 'PC Security Toolkit - Watch Mode (watching)'
$script:Notify.Visible = $true
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$miSummary = $menu.Items.Add("Today's summary")
$miLog = $menu.Items.Add('Open log folder')
$miCam = $menu.Items.Add('Camera privacy settings')
$miLabel = New-Object System.Windows.Forms.ToolStripMenuItem 'This network is...'
foreach ($l in 'Home', 'School', 'Work', 'Public') {
    $it = $miLabel.DropDownItems.Add($l)
    $it.Tag = $l
    $it.add_Click({
        param($s, $e)
        $id = Get-CurrentNetworkIdentity
        if (-not $id -or -not $id.Key) { [void][System.Windows.Forms.MessageBox]::Show('This network cannot be identified (no router found), so it stays Public.', 'Watch Mode'); return }
        Set-NetworkLabel $id.Key $s.Tag
        $script:Notify.ShowBalloonTip(5000, 'Network labelled', "'$($id.ProfileName)' is now $($s.Tag).", [System.Windows.Forms.ToolTipIcon]::Info)
    })
}
[void]$menu.Items.Add($miLabel)

# ------------------------------------------------------------------------------ Defend buttons (Phase 2)
# Every item is a click. Admin changes open Verified Run (shows the script, type RUN).
$DefendBackupDir = Join-Path $RootDir 'Backups\Defend'
$RunLogDir = Join-Path $RootDir 'Logs'
function Get-DefendContext {
    $id = Get-CurrentNetworkIdentity
    $label = 'Public'
    if ($id) { $label = Resolve-NetworkLabel $id.Key (Import-NetworkLabels) $id.Category }
    $wifi = $false
    if ($id) { $a = Get-NetAdapter -InterfaceIndex $id.InterfaceIndex -ErrorAction SilentlyContinue; $wifi = ($a -and ($a.PhysicalMediaType -match '802\.11' -or $a.InterfaceDescription -match '(?i)wi-?fi|wireless')) }
    return @{ Id = $id; Label = $label; Network = $(if ($id -and $id.ProfileName) { $id.ProfileName } else { 'unknown network' }); OnWifi = $wifi }
}
function Show-DefendResult([string]$Title, $R) {
    $icon = if ($R.Ok) { [System.Windows.Forms.ToolTipIcon]::Info } else { [System.Windows.Forms.ToolTipIcon]::Warning }
    $script:Notify.ShowBalloonTip(8000, $Title, [string]$R.Message, $icon)
    Write-WatchEvent 'Defend' 'Info' "$Title - $($R.Message)" '' '' $null
}
function Confirm-Defend([string]$Text) { return ([System.Windows.Forms.MessageBox]::Show($Text, 'PC Security Toolkit - Defend', 'OKCancel', 'Question') -eq 'OK') }
function Invoke-DefendAction([string]$Action) {
    $ctx = Get-DefendContext
    if (-not (Test-DefendAllowed $Action $ctx.Label)) { [void][System.Windows.Forms.MessageBox]::Show("That button is not available on a $($ctx.Label) network.", 'Defend'); return }
    switch ($Action) {
        'offline'    { Show-DefendResult 'Going offline' (Set-DefendRadios 'Off') }
        'online'     { Show-DefendResult 'Back online' (Set-DefendRadios 'On') }
        'disconnect' { if (-not $ctx.OnWifi) { [void][System.Windows.Forms.MessageBox]::Show('This PC is not on Wi-Fi right now.', 'Defend'); return }; Show-DefendResult 'Disconnected' (Invoke-WifiDisconnect) }
        'forget' {
            $n = $ctx.Network
            if (-not $ctx.OnWifi -or -not (Test-DefendProfileName $n)) { [void][System.Windows.Forms.MessageBox]::Show('This PC is not on a Wi-Fi network the toolkit can name.', 'Defend'); return }
            if (-not (Confirm-Defend "Forget the Wi-Fi '$n'?`n`nThis PC disconnects and will not join it again by itself. To use it again you pick it and type its password.")) { return }
            Show-DefendResult 'Forget Wi-Fi' (Start-DefendElevated (Get-ForgetNetworkScript @($n)) "Forget Wi-Fi $n" $EngineDir $RunLogDir)
        }
        'manualjoin' {
            $risky = Find-OpenAutoProfiles @(Get-WifiProfiles | ForEach-Object { [pscustomobject]@{ Name = $_.Ssid; Open = $_.Open; Auto = $_.Auto } })
            if (-not $risky.Count) { [void][System.Windows.Forms.MessageBox]::Show('No saved open networks join by themselves. Nothing to change.', 'Defend'); return }
            if (-not (Confirm-Defend ("These open networks will stop joining by themselves (you can still pick them):`n`n  " + ($risky -join "`n  ")))) { return }
            Show-DefendResult 'Open networks' (Start-DefendElevated (Get-ManualJoinScript $risky) 'Stop open networks auto-joining' $EngineDir $RunLogDir)
        }
        'block' {
            Add-Type -AssemblyName Microsoft.VisualBasic
            $addr = [Microsoft.VisualBasic.Interaction]::InputBox("Address to block on this PC (for example one from an alert or the evidence report).`n`nThis only stops THIS PC talking to it. It does nothing to the other device.", 'Block an address', '')
            if (-not $addr) { return }
            $own = @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
            $gws = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0', '::/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.NextHop } | Where-Object { $_ -notin '0.0.0.0', '::' })
            $v = Test-BlockableAddress $addr $gws $own
            if (-not $v.Ok) { [void][System.Windows.Forms.MessageBox]::Show($v.Why, 'Block an address'); return }
            Show-DefendResult "Block $($v.Address)" (Start-DefendElevated (Get-BlockAddressScript $v.Address) "Block $($v.Address)" $EngineDir $RunLogDir)
        }
        'unblock' { Show-DefendResult 'Remove address blocks' (Start-DefendElevated (Get-UnblockAllScript) 'Remove Defend address blocks' $EngineDir $RunLogDir) }
        'reset' {
            $hp = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
            $clean = Get-CleanHostsText ([IO.File]::ReadAllText($hp))
            if (-not $clean.Ok) { [void][System.Windows.Forms.MessageBox]::Show($clean.Why, 'Defend'); return }
            $what = "DNS goes back to automatic, the proxy is switched off and the hosts file is reset.`n`n" +
                    $(if ($clean.Removed.Count) { "Hosts lines that will be removed:`n  " + (($clean.Removed | Select-Object -First 12) -join "`n  ") + $(if ($clean.Removed.Count -gt 12) { "`n  ...and $($clean.Removed.Count - 12) more" }) } else { 'The hosts file has no extra lines.' }) +
                    $(if ($clean.Sections.Count) { "`n`nKept (made by this toolkit): " + ($clean.Sections -join ', ') } else { '' }) + "`n`nBackups are saved first."
            if (-not (Confirm-Defend $what)) { return }
            $p1 = Reset-UserProxy $DefendBackupDir
            $p2 = Start-DefendElevated (Get-NetworkResetScript $clean.Text $DefendBackupDir) 'Reset DNS proxy and hosts' $EngineDir $RunLogDir
            Show-DefendResult 'Reset DNS, proxy and hosts' @{ Ok = $p2.Ok; Message = "$($p1.Message) $($p2.Message)" }
        }
        'evidence' { $e = Save-EvidenceReport $LogDir $ctx.Network $ctx.Label; Start-Process notepad.exe -ArgumentList "`"$($e.Text)`"" }
        'reportit' {
            $e = Save-EvidenceReport $LogDir $ctx.Network $ctx.Label
            Set-Clipboard -Value (Format-ITReport $e.Report)
            [void][System.Windows.Forms.MessageBox]::Show("A short report for your school or work IT desk is copied. Paste it into an email or their help form.`n`nNothing was sent. The full evidence report is saved here:`n$($e.Text)", 'Report to IT')
        }
    }
}
$miDefend = New-Object System.Windows.Forms.ToolStripMenuItem 'Defend this PC'
$miDefend.add_DropDownOpening({
    $miDefend.DropDownItems.Clear()
    $ctx = Get-DefendContext
    $hdr = $miDefend.DropDownItems.Add("On $($ctx.Network) ($($ctx.Label))"); $hdr.Enabled = $false
    foreach ($a in Get-DefendActions $ctx.Label) {
        $it = $miDefend.DropDownItems.Add($(if ($a.admin) { "$($a.text) (admin)" } else { $a.text }))
        $it.Tag = $a.id
        $it.add_Click({ param($s, $e) try { Invoke-DefendAction $s.Tag } catch { [void][System.Windows.Forms.MessageBox]::Show("That did not work: $($_.Exception.Message)", 'Defend') } })
    }
})
[void]$miDefend.DropDownItems.Add('...')
[void]$menu.Items.Add($miDefend)
$miBait = New-Object System.Windows.Forms.ToolStripMenuItem 'Network bait (Home only)'
$miBait.add_DropDownOpening({
    $miBait.DropDownItems.Clear()
    $s = Get-NetworkBaitSettings
    $state = if (-not $s.enabled) { 'Off' } elseif ($script:BaitListeners.Count) { "On: $(@($script:BaitListeners.Values | ForEach-Object { $_.Bait.name }) -join ', ')" } else { 'On, but paused: this network is not labelled Home' }
    $h = $miBait.DropDownItems.Add($state); $h.Enabled = $false
    if (-not $s.enabled) {
        $on = $miBait.DropDownItems.Add('Turn on (admin, once)')
        $on.add_Click({
            $msg = "Network bait opens fake printer, camera, router-page, remote-desktop, FTP and telnet ports on this PC, but only while you are on a network you labelled Home.`n`nThey accept a connection, note which device it was, and close it. Nothing is read from the device and nothing is sent back. Only devices on your own network can reach them, never the internet.`n`nAny device that knocks is looking around your network, so you get an alert. Turn it on?"
            if ([System.Windows.Forms.MessageBox]::Show($msg, 'Network bait', 'OKCancel', 'Question') -ne 'OK') { return }
            $s2 = Get-NetworkBaitSettings; $s2.enabled = $true; Save-NetworkBaitSettings $s2
            $r = Start-DefendElevated (Get-NetworkBaitSetupScript @($script:NetworkBaitCatalog | ForEach-Object { $_.port })) 'Network bait firewall rule' $EngineDir (Join-Path $RootDir 'Logs')
            $script:BaitTick = 0
            $script:Notify.ShowBalloonTip(8000, 'Network bait', "Turned on. $($r.Message)", [System.Windows.Forms.ToolTipIcon]::Info)
        })
    } else {
        $off = $miBait.DropDownItems.Add('Turn off')
        $off.add_Click({
            $s2 = Get-NetworkBaitSettings; $s2.enabled = $false; Save-NetworkBaitSettings $s2; Stop-NetworkBait
            $r = Start-DefendElevated (Get-NetworkBaitRemoveScript) 'Remove network bait firewall rule' $EngineDir (Join-Path $RootDir 'Logs')
            $script:Notify.ShowBalloonTip(8000, 'Network bait', "Turned off. $($r.Message)", [System.Windows.Forms.ToolTipIcon]::Info)
        })
    }
    if ($script:BaitLastTouch) {
        $me = $miBait.DropDownItems.Add("This was me: trust $($script:BaitLastTouch.Ip)")
        $me.Enabled = [bool]$script:BaitLastTouch.Mac
        $me.add_Click({
            $s2 = Get-NetworkBaitSettings; $s2.trusted = @($s2.trusted) + @($script:BaitLastTouch.Mac) | Sort-Object -Unique; Save-NetworkBaitSettings $s2; $script:BaitSettings = $s2
            $script:Notify.ShowBalloonTip(5000, 'Network bait', "Device $($script:BaitLastTouch.Mac) is trusted; it will not raise bait alerts again.", [System.Windows.Forms.ToolTipIcon]::Info)
        })
    }
})
[void]$miBait.DropDownItems.Add('...')
[void]$menu.Items.Add($miBait)
$miShred = $menu.Items.Add('Shred a file (asks first)...')
$miShred.add_Click({ Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$(Join-Path $EngineDir 'File Shredder.ps1')`"" })
$miHome = $menu.Items.Add('Devices on my home network')
$miHome.add_Click({ Start-Process powershell.exe -ArgumentList "-NoProfile -NoExit -ExecutionPolicy Bypass -File `"$(Join-Path $EngineDir 'Home Network.ps1')`" -Scan" })
$miTest = $menu.Items.Add('Test the alarm')
$miPause = $menu.Items.Add('Pause')
[void]$menu.Items.Add('-')
$miStop = $menu.Items.Add('Stop Watch Mode')
$script:Notify.ContextMenuStrip = $menu

$miSummary.add_Click({
    Save-Digest
    $d = Get-WatchDigest
    $prog = @($d.Programs | Select-Object -First 15 | ForEach-Object { "$($_.Program): $($_.Talks -join ', ')" })
    $txt = "Red flags:`n  " + $(if ($d.Flags) { $d.Flags -join "`n  " } else { 'none' }) +
           "`n`nIs someone watching my traffic? ($($d.SpyCheck.Network), $($d.SpyCheck.Label)$(if ($d.SpyCheck.LearningWeek) { ', learning week' }))`n  " + $(if ($d.SpyCheck.Findings) { ($d.SpyCheck.Findings | Select-Object -Last 10) -join "`n  " } else { 'nothing found' }) +
           "`n`nCamera / microphone:`n  " + $(if ($d.CameraMic) { $d.CameraMic -join "`n  " } else { 'not used' }) +
           "`n`nChanges:`n  " + $(if ($d.Changes) { ($d.Changes | Select-Object -Last 10) -join "`n  " } else { 'none' }) + "`n`nPrograms online (network owner, country):`n  " + ($prog -join "`n  ") +
           $(if (-not $d.GeoData) { "`n`n(Run Tools\Get GeoIP Data.ps1 to see countries and network owners.)" } else { '' })
    [void][System.Windows.Forms.MessageBox]::Show($txt, "Watch Mode - since $($d.Since)", 'OK', 'Information')
})
$miLog.add_Click({ Start-Process explorer.exe $LogDir })
$miTest.add_Click({ $script:LastAlertAction = $null; $script:Notify.ShowBalloonTip(10000, 'Watch Mode: TEST alarm (not real)', 'This is what a High alert looks like. Nothing is wrong.', [System.Windows.Forms.ToolTipIcon]::Warning) })
$miCam.add_Click({ Start-Process 'ms-settings:privacy-webcam' })
$miPause.add_Click({
    $script:Paused = -not $script:Paused
    $miPause.Text = if ($script:Paused) { 'Resume' } else { 'Pause' }
    $script:Notify.Text = if ($script:Paused) { 'PC Security Toolkit - Watch Mode (PAUSED)' } else { 'PC Security Toolkit - Watch Mode (watching)' }
})
$miStop.add_Click({ $script:Timer.Stop(); Stop-NetworkBait; Save-Digest; $script:Notify.Visible = $false; $script:Notify.Dispose(); [System.Windows.Forms.Application]::Exit() })
$script:Notify.add_BalloonTipClicked({ if ($script:LastAlertAction) { Start-Process $script:LastAlertAction } else { Start-Process explorer.exe $LogDir } })
$script:Notify.add_DoubleClick({ $miSummary.PerformClick() })

Invoke-WatchPass
$script:Notify.ShowBalloonTip(5000, 'Watch Mode is on', 'Watching camera, microphone, connections, startup changes and spying on your network. Right-click the shield icon for options and Defend buttons.', [System.Windows.Forms.ToolTipIcon]::Info)
$script:Ticks = 0
$script:Timer = New-Object System.Windows.Forms.Timer
$script:Timer.Interval = [Math]::Max(2, $IntervalSeconds) * 1000
$script:Timer.add_Tick({
    if ($script:InCountdown) { return }
    Invoke-WatchPass; $script:Ticks++; if ($script:Ticks % 120 -eq 0) { Save-Digest }
    if ($script:PendingOffline) {
        # A High spying or bait alert: offer airplane mode with a 30-second countdown the user can cancel.
        $why = $script:PendingOffline; $script:PendingOffline = $null; $script:InCountdown = $true
        try {
            $r = Show-OfflineCountdown $why
            if ($r -eq 'Offline') { Show-DefendResult 'Going offline' (Set-DefendRadios 'Off') } else { Write-WatchEvent 'Defend' 'Info' 'Go-offline countdown cancelled by the user' '' '' $null }
        } finally { $script:InCountdown = $false }
    }
})
$script:Timer.Start()
[System.Windows.Forms.Application]::Run()
