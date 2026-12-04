# Hack Check.ps1 - "Was I hacked?" check. READ-ONLY: it only reads Windows' own logs and settings
# and changes nothing. Run normally it does the quick checks; run as administrator it also reads
# the Security log (sign-ins, failed passwords, new accounts, wiped logs).
param([string]$OutFile, [int]$Days = 30)
$ErrorActionPreference = 'SilentlyContinue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$since = (Get-Date).AddDays(-$Days)
$ms = [int64]$Days * 86400000
$t = "TimeCreated[timediff(@SystemTime) <= $ms]"
$findings = New-Object System.Collections.ArrayList
$checked = New-Object System.Collections.ArrayList
$skipped = New-Object System.Collections.ArrayList
$bad = '(?i)\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\Windows\\Temp\\|powershell[^|]*\s-(e|ec|enc|encodedcommand)\s|-w(indowstyle)?\s+hidden|downloadstring|downloadfile|invoke-expression|\biex\b|frombase64string|mshta|wscript|cscript|regsvr32|rundll32[^,]*\\appdata\\|\.(vbs|js|hta)\b|bitsadmin|certutil[^|]*-urlcache'

function Add-Finding($sev, $title, $detail, $fix, $evidence) {
    [void]$findings.Add([ordered]@{ severity = $sev; title = $title; detail = $detail; fix = $fix; evidence = @(@($evidence) | Where-Object { $_ } | Select-Object -First 15 | ForEach-Object { [string]$_ }) })
}
function Get-Data($e) { $h = @{}; try { foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $h[[string]$d.Name] = [string]$d.'#text' } } catch {}; return $h }
function Test-LocalIp([string]$ip) {
    if (-not $ip -or $ip -in @('-', '::1', '127.0.0.1', '0.0.0.0')) { return $true }
    $ip = $ip -replace '^::ffff:', ''
    return [bool]($ip -match '^(10\.|192\.168\.|169\.254\.|127\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fc|fd)')
}
function Get-Events([string]$log, [string]$xpath, [int]$max = 2000) {
    try { return @{ ok = $true; ev = @(Get-WinEvent -LogName $log -FilterXPath $xpath -MaxEvents $max -ErrorAction Stop) } }
    catch { if ($_.Exception.Message -match 'No events were found') { return @{ ok = $true; ev = @() } } return @{ ok = $false; ev = @(); err = $_.Exception.Message } }
}
function Fmt([datetime]$d) { $d.ToString('yyyy-MM-dd HH:mm') }
function Get-ExePath([string]$cmd) {
    if ($cmd -match '^\s*"([^"]+)"') { $p = $Matches[1] } elseif ($cmd -match '^\s*(.+?\.(exe|sys))\b') { $p = $Matches[1] } else { return $null }
    return ([Environment]::ExpandEnvironmentVariables($p) -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\")
}
# Returns: 'signed:<publisher>' for a valid signature, 'gone' if the file no longer exists, else 'unsigned'.
function Get-FileTrust([string]$path) {
    if (-not $path) { return 'unsigned' }
    if (-not (Test-Path -LiteralPath $path)) { return 'gone' }
    $s = Get-AuthenticodeSignature -LiteralPath $path
    if ($s.Status -eq 'Valid') { return 'signed:' + ($s.SignerCertificate.Subject -replace '^CN="?([^",]+).*$', '$1') }
    return 'unsigned'
}

# ---------------------------------------------------------------- Security log (admin only)
if ($isAdmin) {
    $r = Get-Events 'Security' "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=1102) and $t]]" 20
    if ($r.ok) {
        [void]$checked.Add('Security log wiped')
        if ($r.ev.Count) { Add-Finding 'HIGH' "The Security log was wiped $($r.ev.Count) time(s)" 'Attackers often clear this log to hide what they did.' 'If you did not clear it yourself, treat this PC as possibly compromised: change passwords from another device and run a Defender Offline scan.' ($r.ev | ForEach-Object { "$(Fmt $_.TimeCreated) by $((Get-Data $_).SubjectUserName)" }) }
    }

    $r = Get-Events 'Security' "*[System[(EventID=4625) and $t]]" 5000
    if ($r.ok) {
        [void]$checked.Add('Failed password attempts')
        $fails = @($r.ev | ForEach-Object { $d = Get-Data $_; [pscustomobject]@{ ip = $d.IpAddress; user = $d.TargetUserName; type = $d.LogonType; time = $_.TimeCreated } })
        $remote = @($fails | Where-Object { -not (Test-LocalIp $_.ip) })
        if ($remote.Count) {
            Add-Finding 'HIGH' "$($remote.Count) failed sign-ins from the internet" 'Someone outside your network tried to guess a password on this PC. This usually means Remote Desktop or file sharing is reachable from the internet.' 'Turn off Remote Desktop if you do not use it (Settings > System > Remote Desktop), make sure the network is set to Public, and use a long password.' ($remote | Group-Object ip | Sort-Object Count -Descending | ForEach-Object { "$($_.Name): $($_.Count) tries (accounts: $((@($_.Group.user) | Select-Object -Unique) -join ', '))" })
        } elseif ($fails.Count -ge 20) {
            Add-Finding 'MEDIUM' "$($fails.Count) failed sign-ins in the last $Days days" 'Many wrong passwords on this PC or from your home network. Often it is just a mistyped PIN or an old saved password, but it can be someone guessing.' 'If you did not mistype it this often, change your Windows password and check who has access to the PC.' ($fails | Group-Object user | Sort-Object Count -Descending | ForEach-Object { "$($_.Name): $($_.Count) tries, last $(Fmt (($_.Group | Sort-Object time)[-1].time))" })
        }
    }

    $r = Get-Events 'Security' "*[System[(EventID=4624) and $t]] and *[EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']]" 5000
    if ($r.ok) {
        [void]$checked.Add('Sign-ins from other computers')
        $logons = @($r.ev | ForEach-Object { $d = Get-Data $_; [pscustomobject]@{ ip = $d.IpAddress; user = $d.TargetUserName; type = $d.LogonType; time = $_.TimeCreated } } | Where-Object { $_.ip -and $_.ip -ne '-' -and $_.user -notmatch '\$$|^ANONYMOUS' })
        $pub = @($logons | Where-Object { -not (Test-LocalIp $_.ip) })
        $rdp = @($logons | Where-Object { $_.type -eq '10' -and (Test-LocalIp $_.ip) })
        if ($pub.Count) { Add-Finding 'HIGH' "Successful sign-ins from the internet ($($pub.Count))" 'Someone signed in to this PC from outside your network.' 'If this was not you, disconnect from the internet, change your password from another device, turn off Remote Desktop, and get help.' ($pub | Sort-Object time -Descending | ForEach-Object { "$(Fmt $_.time)  $($_.user) from $($_.ip) ($(if ($_.type -eq '10') { 'Remote Desktop' } else { 'network' }))" }) }
        if ($rdp.Count) { Add-Finding 'MEDIUM' "Remote Desktop sign-ins from your local network ($($rdp.Count))" 'Someone used Remote Desktop to sign in from another device on your network.' 'Fine if it was you or your IT person. If not, change your password and turn off Remote Desktop.' ($rdp | Sort-Object time -Descending | ForEach-Object { "$(Fmt $_.time)  $($_.user) from $($_.ip)" }) }
    }

    $r = Get-Events 'Security' "*[System[(EventID=4720 or EventID=4732) and $t]]" 200
    if ($r.ok) {
        [void]$checked.Add('New accounts and new administrators')
        $new = @(); $adm = @()
        foreach ($e in $r.ev) {
            $d = Get-Data $e
            if ($e.Id -eq 4720) { $new += "$(Fmt $e.TimeCreated)  account '$($d.TargetUserName)' created by $($d.SubjectUserName)" }
            elseif ($d.TargetUserName -match '^(Administrators|Remote Desktop Users|Administratoren|Administrateurs)$') {
                $who = $d.MemberName; if (-not $who -or $who -eq '-') { try { $who = (New-Object Security.Principal.SecurityIdentifier($d.MemberSid)).Translate([Security.Principal.NTAccount]).Value } catch { $who = $d.MemberSid } }
                $adm += "$(Fmt $e.TimeCreated)  $who added to $($d.TargetUserName) by $($d.SubjectUserName)"
            }
        }
        if ($new) { Add-Finding 'MEDIUM' "New Windows account(s) created ($($new.Count))" 'Attackers sometimes add their own account to keep access.' 'If you (or an app you installed, like a developer tool) did not create it: Settings > Accounts > Other users > Remove.' $new }
        if ($adm) { Add-Finding 'HIGH' "Account(s) given administrator or Remote Desktop rights ($($adm.Count))" 'This gives full control of the PC, or remote access to it.' 'If you did not do this, remove the account from the group (Computer Management > Local Users and Groups) and change your password.' $adm }
    }
} else {
    [void]$skipped.Add('Sign-ins, failed passwords, new accounts and wiped Security log (needs the deep check as administrator)')
}

# ---------------------------------------------------------------- System log
$r = Get-Events 'System' "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104) and $t]]" 20
if ($r.ok) {
    [void]$checked.Add('Other Windows logs wiped')
    if ($r.ev.Count) {
        # Event 104 keeps its details under UserData (not EventData).
        $wipes = @($r.ev | ForEach-Object { $u = $null; try { $u = ([xml]$_.ToXml()).Event.UserData.LogFileCleared } catch {}; [pscustomobject]@{ time = $_.TimeCreated; channel = [string]$u.Channel; who = "$($u.SubjectDomainName)\$($u.SubjectUserName)".Trim('\') } })
        $key = @($wipes | Where-Object { $_.channel -match '^(System|Application|Windows PowerShell|Microsoft-Windows-PowerShell/Operational|Microsoft-Windows-Windows Defender/Operational|Microsoft-Windows-TaskScheduler/Operational|Microsoft-Windows-TerminalServices.*)$' })
        $sev = if ($key.Count) { 'HIGH' } else { 'MEDIUM' }
        Add-Finding $sev "A Windows event log was wiped $($wipes.Count) time(s)$(if ($key.Count) { ' (including important logs)' })" 'Clearing logs hides what happened on the PC. Cleanup tools and some installers also clear logs.' 'If you (or a cleanup tool you ran) did not clear these, run a Defender Offline scan and change your passwords from another device.' ($wipes | ForEach-Object { "$(Fmt $_.time)  $(if ($_.channel) { $_.channel } else { '(unknown log)' }) cleared by $(if ($_.who) { $_.who } else { 'unknown' })" })
    }
}
$r = Get-Events 'System' "*[System[(EventID=7045) and $t]]" 300
if ($r.ok) {
    [void]$checked.Add('New services installed')
    $svcs = @($r.ev | ForEach-Object { $d = Get-Data $_; [pscustomobject]@{ name = $d.ServiceName; path = $d.ImagePath; time = $_.TimeCreated } })
    $sus = @(); $gone = @(); $signedTemp = @()
    foreach ($s in @($svcs | Where-Object { $_.path -match $bad })) {
        $trust = Get-FileTrust (Get-ExePath $s.path)
        $line = "$(Fmt $s.time)  $($s.name): $($s.path)"
        # Installers (for example Malwarebytes) briefly run a signed service from Temp - that is normal.
        if ($trust -like 'signed:*' -and $s.path -notmatch '(?i)powershell|cmd(\.exe)?\s+/c|mshta|wscript|cscript|rundll32|regsvr32') { $signedTemp += "$line  (signed by $($trust.Substring(7)))" }
        elseif ($trust -eq 'gone') { $gone += "$line  (file already deleted)" }
        else { $sus += $line }
    }
    if ($sus) { Add-Finding 'HIGH' "Suspicious new service(s) installed ($($sus.Count))" 'A service runs in the background with full rights. These start a script, or run an unsigned program from a temporary or public folder, which real software rarely does.' 'Search the name online. If it is unknown, run a Defender Offline scan and HitmanPro before removing it.' $sus }
    if ($gone) { Add-Finding 'MEDIUM' "Service(s) that ran from a temporary folder and are gone now ($($gone.Count))" 'Installers often do this (for example antivirus or driver installers), but so does some malware.' 'If the name matches something you installed around that time, it is fine. Otherwise run a Defender Offline scan.' $gone }
    if ($signedTemp) { Add-Finding 'LOW' "Signed installer service(s) ran from a temporary folder ($($signedTemp.Count))" 'Normal for many installers; the program has a valid digital signature.' 'Nothing to do if you recognise the publisher.' $signedTemp }
    $other = @($svcs | Where-Object { $_.path -notmatch $bad })
    if ($other) { Add-Finding 'LOW' "New services installed in the last $Days days ($($other.Count))" 'Usually updates and programs you installed. Check that you recognise them.' 'Unknown? Search the name online before doing anything.' ($other | Sort-Object time -Descending | ForEach-Object { "$(Fmt $_.time)  $($_.name)" }) }
}

# ---------------------------------------------------------------- Microsoft Defender (read only)
$det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $since })
if ($?) {
    [void]$checked.Add('Microsoft Defender detections')
    if ($det.Count) {
        $names = @{}; foreach ($th in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$th.ThreatID] = $th.ThreatName }
        $open = @($det | Where-Object { -not $_.ActionSuccess })
        $sev = if ($open.Count) { 'HIGH' } else { 'MEDIUM' }
        Add-Finding $sev "Microsoft Defender found $($det.Count) threat(s) in the last $Days days$(if ($open.Count) { " ($($open.Count) not fully removed)" })" 'Defender caught something. Removed threats are usually fine, but they show how something got in.' 'Open Windows Security > Virus & threat protection > Protection history. Run a Microsoft Defender Offline scan to be sure.' ($det | ForEach-Object { "$(Fmt $_.InitialDetectionTime)  $($names[[string]$_.ThreatID])  $(@($_.Resources)[0])  $(if ($_.ActionSuccess) { '(removed)' } else { '(NOT removed)' })$(if (@($_.Resources)[0] -match 'PC Security Toolkit[^\\]*\\Engine\\Hack Check\.ps1') { ' - an early version of this check, which listed attack-tool names as search words; fixed' })" })
    }
}
$r = Get-Events 'Microsoft-Windows-Windows Defender/Operational' "*[System[(EventID=5001 or EventID=5010 or EventID=5012 or EventID=5013) and $t]]" 100
if ($r.ok) {
    [void]$checked.Add('Defender being switched off')
    $off = @($r.ev | Where-Object { $_.Id -ne 5013 }); $tamper = @($r.ev | Where-Object { $_.Id -eq 5013 })
    if ($tamper.Count) { Add-Finding 'MEDIUM' "Something tried to change Defender's settings and was blocked ($($tamper.Count))" 'Tamper Protection stopped a change to Defender. Malware often tries to turn Defender off.' 'Keep Tamper Protection on. If you were not changing Defender settings yourself, run a Defender Offline scan.' ($tamper | ForEach-Object { "$(Fmt $_.TimeCreated)  $(($_.Message -split "`n")[0])" }) }
    if ($off.Count) { Add-Finding 'MEDIUM' "Defender protection was switched off $($off.Count) time(s)" 'Real-time protection or scanning was turned off.' 'Fine if another antivirus took over or you did it yourself. Otherwise check Windows Security now.' ($off | ForEach-Object { "$(Fmt $_.TimeCreated)  $(($_.Message -split "`n")[0])" }) }
} else { [void]$skipped.Add('Defender history log (not readable)') }
if ($isAdmin) {
    $p = Get-MpPreference -ErrorAction SilentlyContinue
    if ($p) {
        [void]$checked.Add('Defender exclusions')
        $ex = @(@($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch '^N/A' })
        if ($ex) { Add-Finding 'MEDIUM' "Defender is told to skip $($ex.Count) location(s)" 'Malware sometimes adds exclusions so Defender never scans it. Developers and VM users often add them on purpose.' 'Make sure you added each one yourself: Windows Security > Virus & threat protection > Manage settings > Exclusions.' $ex }
    }
} else { [void]$skipped.Add('Defender exclusions (needs the deep check)') }

# ---------------------------------------------------------------- Suspicious PowerShell
$r = Get-Events 'Microsoft-Windows-PowerShell/Operational' "*[System[(EventID=4104) and (Level=3) and $t]]" 200
if ($r.ok) {
    [void]$checked.Add('Suspicious PowerShell scripts')
    # Windows flags lots of harmless scripts (including PowerShell's own module code), so only report
    # the ones that also download-and-run code, decode hidden text, or change antivirus settings.
    # (Names of specific attack tools are left out on purpose: Microsoft Defender treats a script that
    # lists them as an attack tool itself. Defender's own detections are reported above.)
    $attack = '(?i)downloadstring|downloadfile|downloaddata|net\.webclient|iex\s*\(|invoke-expression\s*\(|frombase64string|set-mppreference[^;]*disable|add-mppreference[^;]*exclusion'
    $ps = @($r.ev | ForEach-Object { $d = Get-Data $_; [pscustomobject]@{ time = $_.TimeCreated; path = $d.Path; text = (([string]$d.ScriptBlockText) -replace '\s+', ' ').Trim() } } |
        Where-Object { $_.text -match $attack -and $_.path -notmatch 'PC Security Toolkit' -and $_.text -notmatch 'PC Security Toolkit' -and
            # Skip code Windows generates itself for built-in modules (for example the Defender cmdlets).
            $_.text -notmatch '__cmdletization|\$script:MyModule = \$MyInvocation\.MyCommand\.ScriptBlock\.Module' })
    $ps = @($ps | Group-Object { $_.text.Substring(0, [Math]::Min(200, $_.text.Length)) } | ForEach-Object { ($_.Group | Sort-Object time -Descending)[0] })
    if ($ps.Count) { Add-Finding 'MEDIUM' "PowerShell scripts that used attack-style tricks ($($ps.Count))" 'These downloaded and ran code, used encoded text, or touched antivirus settings. Some installers and admin tools do this too.' 'Look at where they came from. If you do not recognise them, run a Defender Offline scan and keep this report.' ($ps | Sort-Object time -Descending | ForEach-Object { "$(Fmt $_.time)  $(if ($_.path) { $_.path } else { '(typed or hidden script)' }): $($_.text.Substring(0, [Math]::Min(160, $_.text.Length)))" }) }
}

# ---------------------------------------------------------------- Things that start by themselves
[void]$checked.Add('Startup entries')
$runs = @()
foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
    $item = Get-ItemProperty -LiteralPath $k
    if ($item) { foreach ($pr in $item.PSObject.Properties) { if ($pr.Name -notmatch '^PS' -and ([string]$pr.Value) -match $bad) { $runs += "$($pr.Name): $($pr.Value)" } } }
}
foreach ($dir in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
    Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Extension -match '^\.(vbs|js|jse|bat|cmd|ps1|hta|wsf|scr)$' } | ForEach-Object { $runs += "Startup folder: $($_.FullName)" }
}
if ($runs) { Add-Finding 'HIGH' "Suspicious program(s) set to start with Windows ($($runs.Count))" 'They start a script or run from a temporary or public folder, which malware commonly does.' 'Search the names online. Turn unknown ones off in Task Manager > Startup apps, then run a Defender Offline scan.' $runs }

[void]$checked.Add('Scheduled tasks')
$tasks = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
$susTask = @(); $newTask = @()
foreach ($tk in $tasks) {
    $cmd = (@($tk.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
    if ($cmd -match $bad) { $susTask += "$($tk.TaskPath)$($tk.TaskName): $cmd" }
    $reg = $null; try { $reg = [datetime]$tk.Date } catch {}
    if ($reg -and $reg -ge $since) { $newTask += "$(Fmt $reg)  $($tk.TaskPath)$($tk.TaskName)" }
}
if ($susTask) { Add-Finding 'HIGH' "Suspicious scheduled task(s) ($($susTask.Count))" 'These start a hidden or encoded script, or run from a temporary or public folder.' 'Search the names online. Unknown ones: Task Scheduler > right-click > Disable (do not delete yet), then run a Defender Offline scan.' $susTask }
if ($newTask) { Add-Finding 'LOW' "New scheduled tasks in the last $Days days ($($newTask.Count))" 'Usually from programs you installed or updated.' 'Check that you recognise them in Task Scheduler.' $newTask }

$wmi = @(@(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer) + @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer) | Where-Object { $_ })
if ($?) {
    [void]$checked.Add('Hidden WMI start-up triggers')
    if ($wmi) { Add-Finding 'HIGH' "Hidden WMI trigger(s) that run commands ($($wmi.Count))" 'This is a rare, well-hidden way to make something run by itself, used by advanced malware. A few business tools use it too.' 'Get a second opinion before changing anything: run a Defender Offline scan and HitmanPro, and keep this report.' ($wmi | ForEach-Object { "$($_.Name): $($_.CommandLineTemplate)$($_.ScriptText)" }) }
}

# ---------------------------------------------------------------- Remote access
[void]$checked.Add('Remote-control apps')
$rat = '(?i)AnyDesk|TeamViewer|ScreenConnect|ConnectWise Control|RustDesk|Splashtop|LogMeIn|Atera|UltraViewer|Supremo|AeroAdmin|Chrome Remote Desktop|RemotePC|NinjaRMM|NinjaOne|N-able|Kaseya|GoTo Resolve|Zoho Assist|DWService|Ammyy|Radmin|TightVNC|UltraVNC|RealVNC|TigerVNC|Parsec|Remote Utilities|SimpleHelp|MeshAgent|Action1|Level\.io|Tactical RMM'
$found = @{}
foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    Get-ItemProperty $k | Where-Object { $_.DisplayName -match $rat } | ForEach-Object { $found[$_.DisplayName] = 'installed' }
}
Get-CimInstance Win32_Service | Where-Object { $_.DisplayName -match $rat -or $_.PathName -match $rat } | ForEach-Object { $found[$_.DisplayName] = "service, $($_.State)" }
Get-Process | Where-Object { $_.ProcessName -match $rat -or $_.Description -match $rat } | ForEach-Object { $found[$_.ProcessName] = 'running now' }
if ($found.Count) { Add-Finding 'MEDIUM' "Remote-control software found ($($found.Count))" 'These let someone see and control this PC from anywhere. Scammers ("tech support", "your bank") ask people to install them.' 'If you did not install it on purpose, uninstall it (Settings > Apps) and change your passwords from another device.' ($found.GetEnumerator() | ForEach-Object { "$($_.Key) ($($_.Value))" }) }

$ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
if ($ts) {
    [void]$checked.Add('Remote Desktop')
    if ($ts.fDenyTSConnections -eq 0) { Add-Finding 'MEDIUM' 'Remote Desktop is turned on' 'Other computers can try to sign in to this PC.' 'Turn it off if you do not use it: Settings > System > Remote Desktop.' @() }
}

# ---------------------------------------------------------------- Traffic redirection
[void]$checked.Add('Hosts file and proxy')
$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$redir = @(Get-Content -LiteralPath $hostsFile | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ -and -not (Test-LocalIp (($_ -split '\s+')[0])) -and $_ -notmatch '^(0\.0\.0\.0|::)\s' })
if ($redir) { Add-Finding 'MEDIUM' "The hosts file sends $($redir.Count) website name(s) to a specific address" 'Malware uses this to send you to fake banking or login pages. Developers and some apps (Docker, VMs) add entries on purpose.' "Check each line in $hostsFile. Remove lines you do not recognise (this needs admin)." $redir }
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$prox = @()
if ($inet.ProxyEnable -eq 1 -and $inet.ProxyServer) { $prox += "Proxy server: $($inet.ProxyServer)" }
if ($inet.AutoConfigURL) { $prox += "Automatic proxy script: $($inet.AutoConfigURL)" }
if ($prox) { Add-Finding 'MEDIUM' 'Your internet traffic is sent through a proxy' 'A proxy can read or change your web traffic. Work, school and some VPN or security apps set one on purpose.' 'Settings > Network & internet > Proxy. Turn it off if you do not know why it is there.' $prox }

# ---------------------------------------------------------------- Accounts that can sign in
$users = @(Get-LocalUser | Where-Object { $_.Enabled })
if ($users) {
    [void]$checked.Add('Accounts that can sign in')
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { ($_.Name -split '\\')[-1] })
    if ($users | Where-Object { $_.SID -like '*-501' }) { Add-Finding 'MEDIUM' 'The Guest account is turned on' 'Anyone can use the PC without a password.' 'Computer Management > Local Users and Groups > Users > Guest > Account is disabled.' @() }
    if ($users | Where-Object { $_.SID -like '*-500' }) { Add-Finding 'MEDIUM' 'The built-in Administrator account is turned on' 'It is a favourite target for password guessing.' 'Turn it off unless you need it: Computer Management > Local Users and Groups > Users > Administrator.' @() }
    Add-Finding 'LOW' "$($users.Count) Windows account(s) can sign in" 'Make sure you recognise every one. Some apps (for example developer sandboxes) create their own.' 'Unknown account? Settings > Accounts > Other users.' ($users | ForEach-Object { "$($_.Name)$(if ($admins -contains $_.Name) { ' (administrator)' })$(if ($_.LastLogon) { ', last sign-in ' + (Fmt $_.LastLogon) })" })
}

# ---------------------------------------------------------------- Result
$order = @{ HIGH = 0; MEDIUM = 1; LOW = 2 }
$sorted = @($findings | Sort-Object { $order[$_.severity] })
$verdict = if ($sorted | Where-Object { $_.severity -eq 'HIGH' }) { 'act' } elseif ($sorted | Where-Object { $_.severity -eq 'MEDIUM' }) { 'check' } else { 'clean' }
$report = [ordered]@{ generatedAt = (Get-Date).ToString('s'); computer = $env:COMPUTERNAME; admin = $isAdmin; days = $Days; verdict = $verdict; findings = $sorted; checked = @($checked); skipped = @($skipped) }
if ($OutFile) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $OutFile) -Force | Out-Null
    [IO.File]::WriteAllText($OutFile, ($report | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
}
Write-Host ''
Write-Host "Was I hacked? check - last $Days days ($(if ($isAdmin) { 'deep' } else { 'quick' }))" -ForegroundColor Cyan
foreach ($f in $sorted) { Write-Host "[$($f.severity)] $($f.title)" -ForegroundColor $(switch ($f.severity) { 'HIGH' { 'Red' } 'MEDIUM' { 'Yellow' } default { 'Gray' } }) }
Write-Host $(switch ($verdict) { 'act' { 'Some findings need attention now. See the toolkit dashboard for details and what to do.' } 'check' { 'Nothing clearly bad, but check the yellow items.' } default { 'No signs of a break-in were found.' } }) -ForegroundColor Green
if ($OutFile) { Write-Host "Saved for the dashboard: $OutFile" -ForegroundColor DarkGray }
