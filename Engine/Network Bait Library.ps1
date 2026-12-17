<#
  Network Bait Library.ps1 - pure decisions for network bait (Master Build Plan, Phase 4).
  No side effects. Watch Mode opens the listeners; setup adds one firewall rule (admin).

  Network bait is a few fake services on this PC that no device in a normal home ever needs:
  a printer port, a camera stream, a router admin page, remote desktop, a file server and telnet.
  Only something that is looking around your network connects to them.

  Rules from the plan:
    - Home networks only. The check is here, in code.
    - Dumb on purpose: accept, record who and when, close. Nothing the other side sends is read.
    - Firewall scope: local subnet only. Never reachable from the internet.
    - Touching bait only raises an alert. Nothing is ever sent back to the device.
#>

$script:NetworkBaitRuleName = 'PC Security Toolkit Network Bait'
$script:NetworkBaitCatalog = @(
    [ordered]@{ id = 'printer'; port = 9100; name = 'Fake network printer';     why = 'Nothing should send print jobs to this PC.' },
    [ordered]@{ id = 'camera';  port = 554;  name = 'Fake security camera';     why = 'Nothing should ask this PC for a camera stream.' },
    [ordered]@{ id = 'router';  port = 8081; name = 'Fake router admin page';   why = 'Nothing should look for a router admin page on this PC.' },
    [ordered]@{ id = 'remote';  port = 3389; name = 'Fake remote desktop';      why = 'Windows Home has no remote desktop server, so nobody should knock here.' },
    [ordered]@{ id = 'files';   port = 21;   name = 'Fake file server (FTP)';   why = 'Nothing in a normal home uses FTP on this PC.' },
    [ordered]@{ id = 'telnet';  port = 23;   name = 'Fake telnet login';        why = 'Telnet is only used by attack tools and very old gear.' }
)

function Test-NetworkBaitAllowed([string]$Label) {
    if ($Label -eq 'Home') { return @{ Ok = $true; Why = '' } }
    $l = if ($Label) { $Label } else { 'Public' }
    return @{ Ok = $false; Why = "Network bait only runs on a network you labelled Home. This one is $l, so the bait is switched off here." }
}

# Which bait to open: skip a port another program already uses (it may be real).
function Select-NetworkBait([int[]]$BusyPorts, [string[]]$Disabled) {
    return @($script:NetworkBaitCatalog | Where-Object { @($BusyPorts) -notcontains $_.port -and @($Disabled) -notcontains $_.id })
}

# Is this connection worth an alert? Not from this PC, not from a device the user trusted.
function Get-NetworkBaitVerdict([string]$RemoteIp, [string[]]$OwnIps, [string]$RemoteMac, [string[]]$TrustedMacs) {
    $ip = ([string]$RemoteIp) -replace '^::ffff:', ''
    if (-not $ip -or $ip -in '127.0.0.1', '::1' -or @($OwnIps) -contains $ip) { return @{ Alert = $false; Why = 'this PC'; Ip = $ip } }
    $mac = ([string]$RemoteMac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($mac -and @($TrustedMacs | ForEach-Object { ([string]$_ -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() }) -contains $mac) { return @{ Alert = $false; Why = 'trusted device'; Ip = $ip } }
    return @{ Alert = $true; Why = ''; Ip = $ip }
}

# Plain words for the alert. $Device: what Home Network knows (Name, Maker, Type), or $null.
# Microsoft's virtual network cards (Hyper-V, WSL, Docker Desktop, Windows Sandbox) use 00-15-5D.
# A knock from one of those comes from a virtual machine on THIS PC, not from your home network.
function Test-LocalVirtualMac([string]$Mac) {
    return ((([string]$Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()) -like '00155D*')
}

function Get-NetworkBaitAlertText($Bait, [string]$Ip, [string]$Mac, $Device) {
    if (Test-LocalVirtualMac $Mac) {
        return @{
            Severity = 'Medium'
            Title    = "a virtual machine on this PC ($Ip) touched the $($Bait.name.ToLower())"
            Why      = "$($Bait.why) The knock came from a virtual machine running on this PC (WSL, Docker Desktop, Hyper-V or Windows Sandbox), hardware address $Mac. Going offline would not stop it, so this is not a High alert."
            Fix      = 'If you were testing or ran a network scanner inside WSL or Docker, use "This was me". If not, check what runs in WSL (wsl -l -v) and Docker Desktop, and stop anything you do not recognise.'
        }
    }
    $who = if ($Device -and $Device.Name) { "'$($Device.Name)'" } elseif ($Device -and $Device.Maker -and $Device.Maker -ne 'Unknown maker') { "a $($Device.Maker) device" } else { 'a device' }
    return @{
        Severity = 'High'
        Title = "$who at $Ip touched the $($Bait.name.ToLower())"
        Why   = "$($Bait.why) Something on your home network is looking around. Address $Ip$(if ($Mac) { ", hardware address $Mac" })."
        Fix   = 'If it was you (for example a network app like Fing on your phone), use "This was me". If not: change your Wi-Fi password, check your router''s device list, and save an evidence report.'
    }
}

# Elevated setup: one inbound allow rule for the bait ports, local subnet only.
function Get-NetworkBaitSetupScript([int[]]$Ports) {
    $p = @($Ports | Where-Object { $_ -gt 0 -and $_ -lt 65536 } | Sort-Object -Unique)
    if (-not $p.Count) { return '' }
    $n = "'" + $script:NetworkBaitRuleName + "'"
    return (@(
        '# PC Security Toolkit - let devices on your home network reach the network bait (and nothing else)',
        "Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
        "New-NetFirewallRule -DisplayName $n -Group 'PC Security Toolkit Network Bait' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $($p -join ',') -RemoteAddress LocalSubnet -Profile Any | Out-Null",
        "Write-Host 'Network bait can now be reached from your own network only (never from the internet).' -ForegroundColor Green") -join "`r`n")
}

function Get-NetworkBaitRemoveScript {
    $n = "'" + $script:NetworkBaitRuleName + "'"
    return (@('# PC Security Toolkit - remove the network bait firewall rule',
              "Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
              "Write-Host 'Network bait firewall rule removed.' -ForegroundColor Green") -join "`r`n")
}
