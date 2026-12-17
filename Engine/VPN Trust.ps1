# VPN Trust.ps1 - which VPN is on this PC, and can you trust it? Pure functions only; the server
# reads the installed-apps list and the network adapters and passes them in.
#
# Owner's rule: a trustworthy VPN you already use is left alone. Only a VPN that sells or exposes
# your data, or is owned where the law can force it to hand data over, gets a warning. The
# toolkit never removes, blocks or switches off a VPN; it only tells you.
#
# Verdicts:
#   ours    - one of the three the toolkit offers (Proton VPN, Mullvad, IVPN)
#   ok      - reputable paid VPN with an independently audited no-logs policy; fine to keep
#   avoid   - documented problem (reason given); the card suggests one of ours instead
#   unknown - a VPN-type adapter or app we have no facts about; check who owns it
# Reasons state what was reported and when. They never call a product malware.

function Get-VpnTrustCatalog {
    return @(
        [ordered]@{ id = 'proton';   name = 'Proton VPN';  verdict = 'ours'; match = '^Proton ?VPN|ProtonVPN';      adapter = 'ProtonVPN|Proton VPN'
                    reason = 'Swiss company, audited no-logs policy, open-source apps. One of the VPNs this toolkit offers.' },
        [ordered]@{ id = 'mullvad';  name = 'Mullvad VPN'; verdict = 'ours'; match = '^Mullvad';                    adapter = 'Mullvad'
                    reason = 'No email or account details needed, audited. One of the VPNs this toolkit offers.' },
        [ordered]@{ id = 'ivpn';     name = 'IVPN';        verdict = 'ours'; match = '^IVPN';                       adapter = 'IVPN'
                    reason = 'No email needed, open-source apps, audited. One of the VPNs this toolkit offers.' },
        [ordered]@{ id = 'nordvpn';  name = 'NordVPN';     verdict = 'ok';   match = '^NordVPN';                    adapter = 'NordVPN|NordLynx'
                    reason = 'Paid VPN with an independently audited no-logs policy. Fine to keep.' },
        [ordered]@{ id = 'expressvpn'; name = 'ExpressVPN'; verdict = 'ok';  match = '^ExpressVPN';                 adapter = 'ExpressVPN'
                    reason = 'Paid VPN with an independently audited no-logs policy. Fine to keep.' },
        [ordered]@{ id = 'surfshark'; name = 'Surfshark';  verdict = 'ok';   match = '^Surfshark';                  adapter = 'Surfshark'
                    reason = 'Paid VPN with an independently audited no-logs policy. Fine to keep.' },
        [ordered]@{ id = 'windscribe'; name = 'Windscribe'; verdict = 'ok';  match = '^Windscribe';                 adapter = 'Windscribe'
                    reason = 'Open-source apps and a no-logs policy that has held up in court. Fine to keep.' },
        [ordered]@{ id = 'pia';      name = 'Private Internet Access'; verdict = 'ok'; match = '^Private Internet Access'; adapter = 'Private Internet Access|PIA'
                    reason = 'No-logs policy that has held up in court cases. Fine to keep.' },
        [ordered]@{ id = 'hola';     name = 'Hola VPN';    verdict = 'avoid'; match = '^Hola\b';                    adapter = 'Hola'
                    reason = "Hola's free version lets other people's traffic run through your connection, which its owner sells as a paid proxy service (it says so in Hola's own terms)." },
        [ordered]@{ id = 'urban';    name = 'Urban VPN';   verdict = 'avoid'; match = '^Urban ?VPN';               adapter = 'Urban ?VPN'
                    reason = "Its owner's business includes collecting browsing data, and its browser extension was reported in 2025 to capture people's AI chat conversations." },
        [ordered]@{ id = 'innovative'; name = 'Turbo VPN / VPN Proxy Master / Snap VPN / Thunder VPN'; verdict = 'avoid'
                    match = '^(Turbo ?VPN|VPN Proxy Master|Snap ?VPN|Thunder ?VPN)';                                  adapter = 'Turbo ?VPN|VPN Proxy Master|Snap ?VPN|Thunder ?VPN'
                    reason = 'Reported in 2025 (Tech Transparency Project) to be owned through companies linked to China, where the law can require companies to hand over data.' }
    )
}

# Adapter descriptions that mean "some VPN tunnel" when no catalog entry claims them.
$script:GenericTunnelPattern = 'TAP-Windows|\bTAP\b|Wintun|WireGuard|\bTUN\b|OpenVPN|Tunnel Adapter|VPN'
# Windows' own built-in adapters; never a third-party VPN.
$script:WindowsBuiltinAdapter = 'WAN Miniport|Microsoft Teredo|6to4|ISATAP|Microsoft IP-HTTPS|Kernel Debug|Hyper-V|Loopback|Wi-Fi Direct|Bluetooth'

# $Apps: @{ name; publisher } from the Uninstall keys. $Adapters: @{ description; status } (status
# 'Up' means connected). Returns one finding per catalog VPN that is installed or active, plus
# one 'unknown' finding per active tunnel adapter nothing in the catalog explains.
function Get-VpnTrustFindings($Apps, $Adapters) {
    $apps = @($Apps | Where-Object { $_ -and $_.name })
    $ads = @($Adapters | Where-Object { $_ -and $_.description -and [string]$_.description -notmatch $script:WindowsBuiltinAdapter })
    $claimed = New-Object System.Collections.Generic.HashSet[string]
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($v in Get-VpnTrustCatalog) {
        $hits = @($apps | Where-Object { [string]$_.name -match $v.match })
        $vAds = @($ads | Where-Object { [string]$_.description -match $v.adapter })
        foreach ($a in $vAds) { [void]$claimed.Add([string]$a.description) }
        if (-not $hits.Count -and -not $vAds.Count) { continue }
        $out.Add([ordered]@{
            id = $v.id; name = $v.name; verdict = $v.verdict; reason = $v.reason
            installed = [bool]$hits.Count; active = [bool](@($vAds | Where-Object { [string]$_.status -eq 'Up' }).Count)
            programs = @($hits | ForEach-Object { [string]$_.name } | Select-Object -Unique)
        })
    }
    foreach ($a in $ads) {
        $d = [string]$a.description
        if ($claimed.Contains($d) -or [string]$a.status -ne 'Up' -or $d -notmatch $script:GenericTunnelPattern) { continue }
        [void]$claimed.Add($d)
        $out.Add([ordered]@{
            id = 'unknown'; name = $d; verdict = 'unknown'; installed = $false; active = $true; programs = @()
            reason = 'A VPN or tunnel is connected, but the toolkit has no facts about it. Check which app made it and who owns that company.'
        })
    }
    return $out.ToArray()
}

# One line for the dashboard summary: the worst verdict wins.
function Get-VpnTrustSummary($Findings) {
    $f = @($Findings)
    $bad = @($f | Where-Object { $_.verdict -eq 'avoid' })
    if ($bad.Count) { return [ordered]@{ level = 'warn'; text = "Not recommended: $(@($bad | ForEach-Object { $_.name }) -join ', '). See why below." } }
    $unk = @($f | Where-Object { $_.verdict -eq 'unknown' })
    if ($unk.Count) { return [ordered]@{ level = 'info'; text = 'A VPN the toolkit does not know is connected. Check who makes it.' } }
    if ($f.Count) { return [ordered]@{ level = 'good'; text = "Your VPN looks trustworthy: $(@($f | ForEach-Object { $_.name }) -join ', ')." } }
    return [ordered]@{ level = 'none'; text = 'No VPN found on this PC.' }
}
