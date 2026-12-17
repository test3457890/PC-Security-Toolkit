<#
  Defend Library.ps1 - pure decisions for the Defend buttons (Master Build Plan, Phase 2).
  No side effects: everything here returns data or script text. Watch Mode does the clicking.

  Buttons (every one needs a click, or a countdown the user can cancel):
    - Go offline (airplane mode): turns the Wi-Fi and Bluetooth radios off, with a 30-second countdown
    - Disconnect from this Wi-Fi / Forget this Wi-Fi
    - Stop open networks joining by themselves
    - Block an address (Windows Firewall, admin prompt, undoable)
    - Reset DNS, proxy and hosts (keeps the toolkit's own marked hosts sections)
    - Save an evidence report; "Report to IT" text on School / Work networks
  Defend, never attack: nothing here touches any other device or network.
#>

$script:DefendRulePrefix = 'Toolkit Defend Block'
$script:DefendCountdownSeconds = 30

# ------------------------------------------------------------------------------ which buttons where
# Every button protects THIS PC, so all are allowed on every network type (plan, section 2).
# "Report to IT" only makes sense where an IT department runs the network.
function Get-DefendActions([string]$Label) {
    if ($Label -notin 'Home', 'School', 'Work', 'Public') { $Label = 'Public' }
    $all = @(
        [ordered]@{ id = 'offline';  text = 'Go offline now (airplane mode)';            admin = $false },
        [ordered]@{ id = 'online';   text = 'Turn Wi-Fi and Bluetooth back on';          admin = $false },
        [ordered]@{ id = 'disconnect'; text = 'Disconnect from this Wi-Fi';              admin = $false },
        [ordered]@{ id = 'forget';   text = 'Forget this Wi-Fi';                          admin = $true },
        [ordered]@{ id = 'manualjoin'; text = 'Stop open networks joining by themselves'; admin = $true },
        [ordered]@{ id = 'block';    text = 'Block an address...';                        admin = $true },
        [ordered]@{ id = 'unblock';  text = 'Remove my address blocks';                   admin = $true },
        [ordered]@{ id = 'reset';    text = 'Reset DNS, proxy and hosts';                 admin = $true },
        [ordered]@{ id = 'evidence'; text = 'Save an evidence report';                    admin = $false }
    )
    if ($Label -in 'School', 'Work') { $all += [ordered]@{ id = 'reportit'; text = 'Report to IT (copy a summary)'; admin = $false } }
    return $all
}

function Test-DefendAllowed([string]$Action, [string]$Label) {
    return [bool](@(Get-DefendActions $Label) | Where-Object { $_.id -eq $Action })
}

# ------------------------------------------------------------------------------ countdown
# The offer shown after a High alert: goes offline when it reaches 0 unless the user cancels.
function Get-CountdownState([datetime]$Start, [datetime]$Now, [int]$Seconds = $script:DefendCountdownSeconds) {
    $left = [int][Math]::Ceiling($Seconds - ($Now - $Start).TotalSeconds)
    if ($left -lt 0) { $left = 0 }
    return @{ Remaining = $left; Done = ($left -eq 0) }
}

# Only alerts that point at the network (spying, bait) offer to go offline. Camera, microphone
# and program alerts are about this PC, where going offline would not help the user decide.
function Test-OfflineOffer([string]$Type, [string]$Severity) {
    return ($Severity -eq 'High' -and $Type -in 'Spy', 'Bait')
}

# ------------------------------------------------------------------------------ Wi-Fi profiles
# netsh needs the profile name, which can differ from the network name (SSID).
function Test-DefendProfileName([string]$Name) {
    return ($Name -and $Name.Length -le 64 -and $Name -notmatch '["\x00-\x1F\x7F]' -and $Name.Trim() -eq $Name)
}

# $Profiles: @{ Name; Open; Auto }  -> names of saved open networks Windows joins by itself.
function Find-OpenAutoProfiles([object[]]$Profiles) {
    return @($Profiles | Where-Object { $_ -and $_.Open -and $_.Auto -and (Test-DefendProfileName $_.Name) } | ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
}

function ConvertTo-PsQuoted([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

function Get-ForgetNetworkScript([string[]]$Names) {
    $ok = @($Names | Where-Object { Test-DefendProfileName $_ })
    if (-not $ok.Count) { return '' }
    $L = @('# PC Security Toolkit - forget these Wi-Fi networks (you can join them again by typing the password)')
    foreach ($n in $ok) {
        $q = ConvertTo-PsQuoted $n
        $L += "Write-Host ('Forgetting ' + $q + '...') -ForegroundColor Cyan"
        $L += "netsh wlan delete profile name=`"$n`""
    }
    $L += "Write-Host 'Done.' -ForegroundColor Green"
    return ($L -join "`r`n")
}

function Get-ManualJoinScript([string[]]$Names) {
    $ok = @($Names | Where-Object { Test-DefendProfileName $_ })
    if (-not $ok.Count) { return '' }
    $L = @('# PC Security Toolkit - saved open networks will no longer join by themselves (you can still pick them)')
    foreach ($n in $ok) {
        $L += "Write-Host ('Manual join only: ' + $(ConvertTo-PsQuoted $n)) -ForegroundColor Cyan"
        $L += "netsh wlan set profileparameter name=`"$n`" connectionmode=manual"
    }
    $L += "Write-Host 'Done.' -ForegroundColor Green"
    return ($L -join "`r`n")
}

# ------------------------------------------------------------------------------ address blocks
# Refuses addresses whose block would hurt this PC rather than protect it.
function Test-BlockableAddress([string]$Address, [string[]]$GatewayIps, [string[]]$OwnIps) {
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse(([string]$Address).Trim(), [ref]$ip)) { return @{ Ok = $false; Why = 'That is not an IP address (for example 203.0.113.7).' } }
    $text = $ip.ToString()
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return @{ Ok = $false; Why = 'That address is this PC itself.' } }
    if ($text -in '0.0.0.0', '::', '255.255.255.255') { return @{ Ok = $false; Why = 'That is not a single device.' } }
    if ($ip.AddressFamily -eq 'InterNetwork' -and [int]($text.Split('.')[0]) -ge 224) { return @{ Ok = $false; Why = 'That is a group (multicast) address, not a device.' } }
    if ($ip.AddressFamily -eq 'InterNetworkV6' -and $ip.IsIPv6Multicast) { return @{ Ok = $false; Why = 'That is a group (multicast) address, not a device.' } }
    if (@($OwnIps) -contains $text) { return @{ Ok = $false; Why = 'That address is this PC itself.' } }
    if (@($GatewayIps) -contains $text) { return @{ Ok = $false; Why = 'That is your router. Blocking it cuts off the internet; use Go offline instead.' } }
    return @{ Ok = $true; Address = $text; Why = '' }
}

function Get-DefendRuleName([string]$Address) { return "$script:DefendRulePrefix $Address" }

function Get-BlockAddressScript([string]$Address) {
    $q = ConvertTo-PsQuoted (Get-DefendRuleName $Address)
    $a = ConvertTo-PsQuoted $Address
    return (@(
        "# PC Security Toolkit - block all traffic to and from $Address on this PC (undo: Remove my address blocks, or Recovery Mode)",
        "Get-NetFirewallRule -DisplayName $q -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
        "New-NetFirewallRule -DisplayName $q -Group 'PC Security Toolkit Defend' -Direction Outbound -RemoteAddress $a -Action Block -Profile Any | Out-Null",
        "New-NetFirewallRule -DisplayName $q -Group 'PC Security Toolkit Defend' -Direction Inbound -RemoteAddress $a -Action Block -Profile Any | Out-Null",
        "Write-Host ('Blocked ' + $a + ' in both directions.') -ForegroundColor Green") -join "`r`n")
}

function Get-UnblockAllScript {
    $p = ConvertTo-PsQuoted ($script:DefendRulePrefix + ' *')
    return (@(
        '# PC Security Toolkit - remove every address block made with the Defend buttons',
        "`$r = @(Get-NetFirewallRule -DisplayName $p -ErrorAction SilentlyContinue)",
        "`$r | Remove-NetFirewallRule",
        "Write-Host (`"Removed `$(`$r.Count) rule(s).`") -ForegroundColor Green") -join "`r`n")
}

# ------------------------------------------------------------------------------ hosts reset
# Windows' default hosts file has only comments. Keeps every section the toolkit marked
# ("# >>> PC Security Toolkit ... >>>" to "# <<< PC Security Toolkit ... <<<"): the Chinese and
# Russian AI blocks, Family Plan and Family Schedule, and Docker Desktop's *.docker.internal
# names. Removes every other active line.
$script:DefaultHostsHeader = @(
    '# Copyright (c) 1993-2009 Microsoft Corp.',
    '#',
    '# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.',
    '#',
    '# localhost name resolution is handled within DNS itself.',
    '#	127.0.0.1       localhost',
    '#	::1             localhost')

function Get-CleanHostsText([string]$Text) {
    $lines = @(([string]$Text) -split "`r?`n")
    $keep = New-Object System.Collections.Generic.List[string]
    $removed = New-Object System.Collections.Generic.List[string]
    $sections = New-Object System.Collections.Generic.List[string]
    $inside = $null
    $docker = $false
    foreach ($l in $lines) {
        if (-not $inside -and $l -match '^# >>> (PC Security Toolkit .+?) >>>\s*$') { $inside = $Matches[1]; $sections.Add($inside); $keep.Add($l); continue }
        if ($inside) { $keep.Add($l); if ($l -match '^# <<< PC Security Toolkit .+ <<<\s*$') { $inside = $null }; continue }
        # Docker Desktop's own section. Only its *.docker.internal names are kept, so a fake
        # "Added by Docker Desktop" line cannot hide a redirect of a real website.
        if (-not $docker -and $l -match '^# Added by Docker Desktop\s*$') { $docker = $true; $sections.Add('Docker Desktop'); $keep.Add($l); continue }
        if ($docker) {
            if ($l -match '^# End of section\s*$') { $docker = $false; $keep.Add($l); continue }
            if ($l -match '^\s*#' -or -not $l.Trim()) { $keep.Add($l); continue }
            if ($l -match '^\s*[0-9A-Fa-f:.]+\s+[A-Za-z0-9.-]+\.docker\.internal\s*$') { $keep.Add($l); continue }
            $removed.Add($l.Trim()); continue
        }
        if ($l -match '^\s*[^#\s]') { $removed.Add($l.Trim()) }
    }
    if ($docker) { $keep.Add('# End of section') }
    if ($inside) {
        # An unclosed toolkit section: keep the original file untouched rather than guess.
        return @{ Ok = $false; Why = "The '$inside' section in the hosts file has no end marker, so it was left alone."; Text = $Text; Removed = @(); Sections = @($sections) }
    }
    $out = @($script:DefaultHostsHeader)
    if ($keep.Count) { $out += ''; $out += $keep.ToArray() }
    return @{ Ok = $true; Text = (($out -join "`r`n") + "`r`n"); Removed = @($removed.ToArray()); Sections = @($sections.ToArray()); Why = '' }
}

# Elevated part of "Reset DNS, proxy and hosts". The per-user proxy (HKCU) is reset by Watch Mode
# itself, in the user's own account, because an admin prompt may run as a different account.
function Get-NetworkResetScript([string]$CleanHostsText, [string]$BackupDir) {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($CleanHostsText))
    $bd = ConvertTo-PsQuoted $BackupDir
    return (@(
        '# PC Security Toolkit - reset DNS servers, the system proxy and the hosts file',
        '# The hosts file keeps the toolkit''s own marked sections (AI blocks, Family Plan, Family Schedule).',
        '$hosts = Join-Path $env:SystemRoot ''System32\drivers\etc\hosts''',
        "New-Item -ItemType Directory -Force -Path $bd | Out-Null",
        "Copy-Item -LiteralPath `$hosts -Destination (Join-Path $bd ('hosts-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.bak')) -Force",
        "[IO.File]::WriteAllText(`$hosts, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$b64')), (New-Object Text.UTF8Encoding `$false))",
        'Write-Host ''Hosts file reset (backup saved).'' -ForegroundColor Green',
        'foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq ''Up'' })) {',
        '    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue',
        '    Write-Host (''DNS back to automatic on '' + $a.Name) -ForegroundColor Green',
        '}',
        'Clear-DnsClientCache',
        'netsh winhttp reset proxy | Out-Null',
        'Write-Host ''System proxy reset. Done.'' -ForegroundColor Green') -join "`r`n")
}

# ------------------------------------------------------------------------------ evidence report
# Times, sources and file hashes, readable by IT or police; no legal claims (plan, section 5).
# $Events: Watch Mode event objects (Time Type Severity Title Why Data).  $HashOf: { param($path) sha256 or $null }
function Get-EventPaths($Data) {
    $out = @()
    if ($null -eq $Data) { return $out }
    if ($Data -is [string]) { if ($Data -match '^[A-Za-z]:\\[^<>|"*?]+\.(exe|dll|sys|ps1|bat|cmd|vbs|js|msi|scr)$') { $out += $Data }; return $out }
    if ($Data -is [System.Collections.IDictionary]) { foreach ($v in $Data.Values) { $out += Get-EventPaths $v }; return $out }
    if ($Data -is [System.Collections.IEnumerable]) { foreach ($v in $Data) { $out += Get-EventPaths $v }; return $out }
    if ($Data.PSObject) { foreach ($p in $Data.PSObject.Properties) { $out += Get-EventPaths $p.Value } }
    return $out
}

function Get-EventAddresses($Data) {
    $out = @()
    if ($null -eq $Data) { return $out }
    if ($Data -is [System.Collections.IDictionary]) { foreach ($k in $Data.Keys) { if ($k -match '^(RemoteAddress|Address|Ip)$' -and $Data[$k]) { $out += [string]$Data[$k] } elseif ($Data[$k] -isnot [string]) { $out += Get-EventAddresses $Data[$k] } } ; return $out }
    if ($Data -is [string]) { return $out }
    if ($Data.PSObject) { foreach ($p in $Data.PSObject.Properties) { if ($p.Name -match '^(RemoteAddress|Address|Ip)$' -and $p.Value) { $out += [string]$p.Value } elseif ($p.Value -isnot [string]) { $out += Get-EventAddresses $p.Value } } }
    return $out
}

function New-EvidenceReport([object[]]$Events, [string]$Computer, [string]$Network, [string]$Label, [datetime]$Now, [scriptblock]$HashOf) {
    $serious = @($Events | Where-Object { $_ -and $_.Severity -in 'High', 'Medium' })
    $paths = @($serious | ForEach-Object { Get-EventPaths $_.Data } | Sort-Object -Unique)
    $files = @(foreach ($p in $paths) { $h = $null; if ($HashOf) { try { $h = & $HashOf $p } catch { } }; [ordered]@{ Path = $p; Sha256 = $(if ($h) { $h } else { 'not available (file missing or unreadable)' }) } })
    $addresses = @($serious | ForEach-Object { Get-EventAddresses $_.Data } | Where-Object { $_ } | Sort-Object -Unique)
    return [ordered]@{
        Title    = 'PC Security Toolkit evidence report'
        Created  = $Now.ToString('yyyy-MM-dd HH:mm:ss zzz')
        Computer = $Computer
        Network  = $Network
        NetworkType = $(if ($Label) { $Label } else { 'Public' })
        Events   = @($serious | ForEach-Object { [ordered]@{ Time = [string]$_.Time; Type = [string]$_.Type; Severity = [string]$_.Severity; What = [string]$_.Title; Detail = [string]$_.Why } })
        Addresses = $addresses
        Files    = $files
        Note     = 'Recorded automatically by PC Security Toolkit on this PC. It lists what was observed and when; it does not prove who did it. A country or network owner never identifies a person.'
    }
}

function Format-EvidenceText($Report) {
    $L = @($Report.Title, ('=' * $Report.Title.Length), "Created:  $($Report.Created)", "Computer: $($Report.Computer)", "Network:  $($Report.Network) ($($Report.NetworkType))", '')
    $L += 'What happened:'
    if ($Report.Events.Count) { foreach ($e in $Report.Events) { $L += "  $($e.Time)  [$($e.Severity)] $($e.What)"; if ($e.Detail) { $L += "      $($e.Detail)" } } } else { $L += '  No High or Medium alerts in this period.' }
    $L += ''; $L += 'Addresses involved:'
    $L += $(if ($Report.Addresses.Count) { @($Report.Addresses | ForEach-Object { "  $_" }) } else { '  none' })
    $L += ''; $L += 'Program files (SHA-256):'
    $L += $(if ($Report.Files.Count) { @($Report.Files | ForEach-Object { "  $($_.Sha256)  $($_.Path)" }) } else { '  none' })
    $L += ''; $L += $Report.Note
    return ($L -join "`r`n")
}

# Short, plain text a school or work IT desk can act on. Leaves out the user's own file paths.
function Format-ITReport($Report) {
    $L = @("Hello IT,", '', "PC Security Toolkit on $($Report.Computer) raised these alerts on the network '$($Report.Network)':", '')
    if ($Report.Events.Count) { foreach ($e in $Report.Events) { $L += "- $($e.Time) [$($e.Severity)] $($e.What)" } } else { $L += '- (no High or Medium alerts in this period)' }
    if ($Report.Addresses.Count) { $L += ''; $L += "Addresses involved: $($Report.Addresses -join ', ')" }
    $L += ''; $L += 'If any of this is your own equipment (for example a security certificate or monitoring), please let me know so I can mark it as expected.'
    $L += ''; $L += "Report created $($Report.Created). The full evidence report (with file fingerprints) is available on request."
    return ($L -join "`r`n")
}
