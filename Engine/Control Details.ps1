# Control Details.ps1 - turns raw scan values into plain-words details for the
# Privacy & Network matrix: what was found, what it means, and why a tile says
# PROTECTED, EXPOSED, UNKNOWN or N/A. Pure functions: no OS queries, no changes.
# Tested with fake data by Tests\Control Details Tests.ps1.

# Every detail is a hashtable:
#   status  = 'protected' | 'exposed' | 'unknown' (could not read it) | 'na' (does not apply here)
#   summary = one short line shown on the tile
#   found   = list of plain sentences: exactly what was seen on this PC
#   meaning = why that leads to the status, and what to do

function New-ControlDetail([string]$Status, [string]$Summary, [string[]]$Found, [string]$Meaning) {
    return [ordered]@{ status = $Status; summary = $Summary; found = @($Found); meaning = $Meaning }
}

# ------------------------------------------------------------------------------
# Network adapters (NetBIOS)
# ------------------------------------------------------------------------------
function Get-AdapterKind([string]$Description) {
    # Order matters: a VPN or virtual adapter can also say "Ethernet".
    if ($Description -match 'TAP-|Wintun|WireGuard|OpenVPN|ZeroTier|Tailscale|AnyConnect|Fortinet|PANGP|NordLynx') { return 'VPN' }
    if ($Description -match 'VirtualBox|VMware|Hyper-V|vEthernet|WSL|Loopback|GNS3|Npcap|Virtual') { return 'Virtual' }
    if ($Description -match 'Wi-?Fi|Wireless|WLAN|802\.11') { return 'Wi-Fi' }
    if ($Description -match 'Bluetooth') { return 'Bluetooth' }
    return 'Wired'
}

function Get-NetbiosSettingText($Value) {
    switch ("$Value") {
        '0' { return 'Default: follows the router (on at almost every home and public network)' }
        '1' { return 'On' }
        '2' { return 'Off' }
        default { return 'Could not read' }
    }
}

# $Adapters: objects with Description, TcpipNetbiosOptions and IPAddress (array), as from
#            Win32_NetworkAdapterConfiguration where IPEnabled = TRUE.
# $Listening139: local IP addresses that have TCP port 139 open (Get-NetTCPConnection -LocalPort 139 -State Listen).
function Get-NetbiosReport($Adapters, $Listening139) {
    $listen = @($Listening139 | ForEach-Object { "$_" })
    $rows = @(foreach ($a in @($Adapters)) {
        if (-not $a) { continue }
        $kind = Get-AdapterKind ([string]$a.Description)
        $ips = @($a.IPAddress | Where-Object { $_ -and "$_" -notmatch ':' } | ForEach-Object { "$_" })
        [ordered]@{
            name = [string]$a.Description
            kind = $kind
            setting = $a.TcpipNetbiosOptions
            settingText = Get-NetbiosSettingText $a.TcpipNetbiosOptions
            ip = ($ips -join ', ')
            listening = [bool]@($ips | Where-Object { $listen -contains $_ }).Count
        }
    })
    $wifi = @($rows | Where-Object { $_.kind -eq 'Wi-Fi' })
    $found = @(foreach ($r in $rows) {
        $port = if ($r.listening) { 'port 139 is open on ' + $r.ip } else { 'port 139 not open' }
        $reach = switch ($r.kind) {
            'Virtual' { ' Virtual adapter: only this PC and its virtual machines (VirtualBox, WSL, GNS3 and similar) can reach it.' }
            'VPN'     { ' VPN adapter: reachable from the VPN''s network.' }
            default   { '' }
        }
        "$($r.name) ($($r.kind)): $($r.settingText); $port.$reach"
    })
    $base = 'NetBIOS over TCP/IP is a 1990s way for Windows PCs to find each other by name. It answers anyone on the same network who asks, which tells strangers your PC name and opens port 139 to them. Modern Windows file sharing and printers use DNS and port 445 instead, so almost nobody needs it.'

    if ($wifi.Count -eq 0) {
        return (New-ControlDetail 'na' 'No Wi-Fi adapter connected right now' $found ("$base This check looks only at Wi-Fi, and no Wi-Fi adapter is connected, so there is nothing to check."))
    }
    $unread = @($wifi | Where-Object { "$($_.setting)" -notin @('0', '1', '2') })
    $on = @($wifi | Where-Object { "$($_.setting)" -in @('0', '1') })
    if ($on.Count -gt 0) {
        $names = ($on | ForEach-Object { $_.name }) -join ', '
        $why = if (@($on | Where-Object { "$($_.setting)" -eq '0' }).Count) { 'This is the Windows default, not something a program changed.' } else { 'It was set to On by hand or by a program.' }
        return (New-ControlDetail 'exposed' "On for $names" $found ("$base It is on for your real Wi-Fi card ($names). $why Fix turns it off on Wi-Fi only and blocks port 139 on Wi-Fi, so it cannot be reached from public or home Wi-Fi. Virtual adapters (VirtualBox, WSL, GNS3) are not changed."))
    }
    if ($unread.Count -gt 0) {
        return (New-ControlDetail 'unknown' 'Could not read the Wi-Fi setting' $found "$base Windows did not report the setting for your Wi-Fi adapter, so the toolkit cannot say either way.")
    }
    return (New-ControlDetail 'protected' 'Off on Wi-Fi' $found "$base It is off on Wi-Fi, so people on the same Wi-Fi cannot use it.")
}

# ------------------------------------------------------------------------------
# Disk encryption
# ------------------------------------------------------------------------------
# $ShellValue: System.Volume.BitLockerProtection for C: (readable without admin).
#   1 = on, 2 = off, 3 = encrypting, 4 = decrypting, 5 = paused (suspended), 6 = on (locked),
#   0 or nothing = Windows could not say (common on Home editions without Device encryption).
function Get-DiskEncryptionReport($ShellValue, [string]$Edition) {
    $isHome = $Edition -match '\bHome\b'
    $feature = if ($isHome) { 'Device encryption' } else { 'BitLocker' }
    $homeNote = if ($isHome) { ' Windows 11 Home does not include full BitLocker. It has a simpler "Device encryption" switch, but only on PCs whose hardware supports it.' } else { '' }
    $why = 'Encryption scrambles drive C: so that if the PC is lost or stolen, nobody can read your files by taking the drive out. Your files are readable normally once you sign in.'
    $found = @("Edition: $Edition.", ("C: encryption status reported by Windows: " + $(switch ("$ShellValue") {
        '1' { 'on' } '2' { 'off' } '3' { 'turning on (encrypting now)' } '4' { 'turning off (decrypting now)' }
        '5' { 'paused (suspended)' } '6' { 'on (locked)' } default { 'not reported' }
    }) + '.'))
    $where = if ($isHome) { 'Settings > Privacy & security > Device encryption' } else { 'Control Panel > BitLocker Drive Encryption' }
    switch ("$ShellValue") {
        { $_ -in @('1', '3', '6') } { return (New-ControlDetail 'protected' "$feature is on" $found "$why It is on. Keep the recovery key safe (it is usually saved in your Microsoft account).") }
        '2' { return (New-ControlDetail 'exposed' "$feature is off" $found "$why$homeNote It is off. Turn it on in $where. Save the recovery key first; you need it if Windows ever asks.") }
        '4' { return (New-ControlDetail 'exposed' "$feature is being turned off" $found "$why$homeNote Someone or something is decrypting the drive right now. If that was not you, check $where.") }
        '5' { return (New-ControlDetail 'exposed' "$feature is paused" $found "$why The drive is encrypted but protection is paused, so it currently unlocks without a check. Windows pauses it during some updates and resumes after a restart. If it stays paused, resume it in $where.") }
    }
    if ($isHome) {
        return (New-ControlDetail 'unknown' 'Not available or not reported (Windows Home)' $found "$why$homeNote Windows did not report an encryption status, which on Home usually means Device encryption is not supported on this hardware or not set up. To check: open $where. If the page is there, turn it on. If it is missing, your choices are Windows 11 Pro (BitLocker) or the free, open-source VeraCrypt. This is not counted against your score.")
    }
    return (New-ControlDetail 'unknown' 'Windows did not report a status' $found "$why Windows did not report an encryption status for C:, so the toolkit cannot say either way. Check $where. This is not counted against your score.")
}

# ------------------------------------------------------------------------------
# Firewall
# ------------------------------------------------------------------------------
function Get-FirewallReport($Profiles) {
    $found = @(foreach ($n in @('Domain', 'Private', 'Public')) {
        $p = @($Profiles | Where-Object { $_.Name -eq $n })
        $state = if ($p.Count -ne 1) { 'could not read' } elseif ("$($p[0].Enabled)" -eq 'True') { 'on' } elseif ("$($p[0].Enabled)" -eq 'False') { 'OFF' } else { 'could not read' }
        "$n profile: $state."
    })
    $why = 'The firewall stops other devices on the network from connecting into this PC unless you allowed it. Windows has three profiles: Public (cafes, school), Private (home) and Domain (work networks).'
    if (@($found | Where-Object { $_ -match 'could not read' }).Count) { return (New-ControlDetail 'unknown' 'Could not read every profile' $found "$why The toolkit could not read all three, so it cannot say they are all on.") }
    $off = @($found | Where-Object { $_ -match 'OFF' } | ForEach-Object { ($_ -split ' ')[0] })
    if ($off.Count) { return (New-ControlDetail 'exposed' ("Off for: " + ($off -join ', ')) $found "$why A profile is off, so on that kind of network anything listening on this PC can be reached. Fix turns all three back on.") }
    return (New-ControlDetail 'protected' 'On for all three profiles' $found "$why All three are on.")
}

# ------------------------------------------------------------------------------
# Simple value checks (registry policies and Defender preferences)
# ------------------------------------------------------------------------------
# Where = what is read; Want = the protected value; Texts = what each value means;
# Unset = what Windows does when nothing is set, and whether that counts as exposed.
$script:ValueControls = [ordered]@{
    defenderRealTime = @{ Where = 'Microsoft Defender: Real-time protection'; Want = $true
        Texts = @{ 'True' = 'on'; 'False' = 'off' }
        Why = 'Real-time protection checks files and programs as they open, so malware is stopped before it runs. If another antivirus is installed, Windows turns this off on purpose and that antivirus takes over; then this tile is EXPOSED even though you are protected.' }
    defenderNetProt = @{ Where = 'Microsoft Defender: Network protection (EnableNetworkProtection)'; Want = 1
        Texts = @{ '0' = 'off (Windows default)'; '1' = 'block'; '2' = 'audit only (logs but does not block)' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so it is off (Windows default)'
        Why = 'Network protection stops every app, not just Edge, from connecting to known phishing and malware sites. It is off by default on home PCs.' }
    uacOn = @{ Where = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA'; Want = 1
        Texts = @{ '0' = 'off'; '1' = 'on' }
        Why = 'User Account Control shows the "Do you want to allow this app to make changes?" prompt, so programs cannot quietly take admin control.' }
    secureBootOn = @{ Where = 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled'; Want = 1
        Texts = @{ '0' = 'off'; '1' = 'on' }
        UnsetStatus = 'unknown'; UnsetText = 'not reported (older BIOS mode or unreadable)'
        Why = 'Secure Boot makes the PC refuse to start anything before Windows that is not signed, which blocks boot-level rootkits. It is switched in the PC''s firmware (BIOS/UEFI) menu, not in Windows.' }
    llmnrOff = @{ Where = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast'; Want = 0
        Texts = @{ '0' = 'LLMNR off'; '1' = 'LLMNR on' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so LLMNR is on (Windows default)'
        Why = 'LLMNR lets your PC shout "who is FILESERVER?" to everyone on the network when a name is mistyped. An attacker on the same Wi-Fi can answer and capture your Windows password hash (a tool called Responder does this). Turning it off does not affect browsing.' }
    ntlmv2Only = @{ Where = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel'; Want = 5
        Texts = @{ '0' = 'level 0 (sends old LM and NTLMv1)'; '1' = 'level 1'; '2' = 'level 2'; '3' = 'level 3 (sends NTLMv2 only, still accepts old replies)'; '4' = 'level 4'; '5' = 'level 5 (NTLMv2 only, refuses old LM and NTLMv1)' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so Windows uses level 3 (sends NTLMv2, still accepts old LM and NTLMv1)'
        Why = 'This controls which old Windows sign-in formats are allowed on the network. LM and NTLMv1 can be cracked in minutes. Level 5 refuses them. Very old NAS boxes or printers may need them; most homes do not.' }
    usbAutorunOff = @{ Where = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun'; Want = 255
        Texts = @{ '255' = 'AutoRun off for all drives'; '145' = 'Windows default (0x91)' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so Windows uses its default (AutoPlay can still offer to open USB drives and discs)'
        Why = 'AutoRun and AutoPlay can start programs or offer to open files as soon as a USB drive or disc is plugged in. Modern Windows already refuses to auto-run programs from USB sticks, so this is defence in depth.' }
    remoteAssistOff = @{ Where = 'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance\fAllowToGetHelp'; Want = 0
        Texts = @{ '0' = 'off'; '1' = 'on' }
        UnsetStatus = 'exposed'; UnsetText = 'not set'
        Why = 'Windows Remote Assistance lets someone you invite take control of your screen. Tech-support scammers use it. Turning it off does not affect Quick Assist or Remote Desktop.' }
    recallBlocked = @{ Where = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI\DisableAIDataAnalysis'; Want = 1
        Texts = @{ '0' = 'not blocked'; '1' = 'blocked by policy' }
        UnsetStatus = 'exposed'; UnsetText = 'no block policy set'
        Why = 'Recall takes screenshots of what you do so you can search them later; those can include passwords and messages. It exists only on Copilot+ PCs and is off unless you turn it on. This policy makes sure it can never be turned on.' }
    typingBlocked = @{ Where = 'HKCU\Software\Microsoft\InputPersonalization\RestrictImplicitTextCollection'; Want = 1
        Texts = @{ '0' = 'allowed'; '1' = 'blocked' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so Windows may collect typing and handwriting samples (default)'
        Why = 'Windows can collect samples of what you type and write to improve suggestions. Blocking it keeps that on your PC.' }
    bingSearchOff = @{ Where = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer\DisableSearchBoxSuggestions'; Want = 1
        Texts = @{ '0' = 'web results on'; '1' = 'web results off' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so Start menu searches are also sent to Bing (default)'
        Why = 'By default, what you type in the Start menu search is also sent to Bing for web results. Turning it off keeps searches on your PC.' }
    clipboardOff = @{ Where = 'HKCU\Software\Microsoft\Clipboard\EnableClipboardHistory'; Want = 0
        Texts = @{ '0' = 'clipboard history off'; '1' = 'clipboard history on' }
        UnsetStatus = 'exposed'; UnsetText = 'not set'
        Why = 'This reads Clipboard history (Win+V), which keeps copies of things you copied, including passwords. Syncing it to the cloud is a separate switch in Settings > System > Clipboard; history must be on for sync to work, so history off means no sync either.' }
    adIdOff = @{ Where = 'HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo\Enabled'; Want = 0
        Texts = @{ '0' = 'off'; '1' = 'on' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so the advertising ID is on (default)'
        Why = 'The advertising ID lets apps link what you do across apps to show targeted ads.' }
    doSvcHttpOnly = @{ Where = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode'; Want = 0
        Texts = @{ '0' = 'download from Microsoft only'; '1' = 'share with PCs on your local network'; '2' = 'share within a group'; '3' = 'share with PCs on the internet'; '99' = 'simple mode'; '100' = 'bypass' }
        UnsetStatus = 'exposed'; UnsetText = 'not set, so Windows uses its default (shares update pieces with PCs on your local network, port 7680)'
        Why = 'Delivery Optimization lets Windows share update pieces with other PCs. Setting it to Microsoft only stops your PC uploading to others and closes port 7680.' }
}

function Get-ValueControlReport([string]$Key, $Value) {
    $c = $script:ValueControls[$Key]
    if (-not $c) { return $null }
    if ($null -eq $Value) {
        $status = if ($c.UnsetStatus) { $c.UnsetStatus } else { 'unknown' }
        $text = if ($c.UnsetText) { $c.UnsetText } else { 'could not read' }
        $meaning = if ($status -eq 'exposed') { "$($c.Why) Nothing is set, so Windows uses its less-private default." } else { "$($c.Why) The toolkit could not read this, so it cannot say either way." }
        return (New-ControlDetail $status ($text.Substring(0, 1).ToUpper() + $text.Substring(1)) @("$($c.Where): $text.") $meaning)
    }
    $vt = "$Value"
    $text = if ($c.Texts.ContainsKey($vt)) { $c.Texts[$vt] } else { "value $vt" }
    $ok = ($vt -eq "$($c.Want)")
    $wantText = if ($c.Texts.ContainsKey("$($c.Want)")) { $c.Texts["$($c.Want)"] } else { "$($c.Want)" }
    $meaning = if ($ok) { "$($c.Why) It is set the protected way." } else { "$($c.Why) Protected means: $wantText." }
    return (New-ControlDetail $(if ($ok) { 'protected' } else { 'exposed' }) ($text.Substring(0, 1).ToUpper() + $text.Substring(1)) @("$($c.Where) = $vt ($text).") $meaning)
}
