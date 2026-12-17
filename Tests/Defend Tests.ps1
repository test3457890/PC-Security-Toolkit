# Defend Tests.ps1 - pure tests for Engine\Defend Library.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Defend Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Defend Library.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function Test-ParsesClean([string]$Code) {
    $t = $null; $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($Code, [ref]$t, [ref]$e)
    return (@($e).Count -eq 0)
}

Write-Host '== which buttons on which network ==' -ForegroundColor Cyan
$ids = { param($l) @(Get-DefendActions $l | ForEach-Object { $_.id }) }
foreach ($l in 'Home', 'School', 'Work', 'Public') {
    Assert ((& $ids $l) -contains 'offline' -and (& $ids $l) -contains 'block' -and (& $ids $l) -contains 'evidence') "PC-protecting buttons offered on $l"
}
Assert ((& $ids 'School') -contains 'reportit' -and (& $ids 'Work') -contains 'reportit') 'Report to IT on School and Work'
Assert (-not ((& $ids 'Home') -contains 'reportit') -and -not ((& $ids 'Public') -contains 'reportit')) 'no Report to IT on Home or Public'
Assert (((& $ids '') -join ',') -eq ((& $ids 'Public') -join ',')) 'unlabelled network treated as Public'
Assert (((& $ids 'Nonsense') -join ',') -eq ((& $ids 'Public') -join ',')) 'unknown label treated as Public'
Assert (-not (Test-DefendAllowed 'reportit' 'Public')) 'code refuses Report to IT on Public'
Assert (-not (Test-DefendAllowed 'scan' 'Home')) 'no scanning or attack buttons exist at all'
$adminIds = @(Get-DefendActions 'Home' | Where-Object { $_.admin } | ForEach-Object { $_.id })
Assert ($adminIds -contains 'block' -and $adminIds -contains 'reset' -and -not ($adminIds -contains 'offline') -and -not ($adminIds -contains 'evidence')) 'admin needed only where Windows requires it'

Write-Host '== countdown ==' -ForegroundColor Cyan
$t0 = [datetime]'2026-12-17T10:00:00'
$s = Get-CountdownState $t0 $t0
Assert ($s.Remaining -eq 30 -and -not $s.Done) 'starts at 30 seconds'
$s = Get-CountdownState $t0 $t0.AddSeconds(12.4)
Assert ($s.Remaining -eq 18 -and -not $s.Done) 'counts down (rounds up)'
$s = Get-CountdownState $t0 $t0.AddSeconds(30)
Assert ($s.Remaining -eq 0 -and $s.Done) 'done at 30 seconds'
$s = Get-CountdownState $t0 $t0.AddSeconds(95)
Assert ($s.Remaining -eq 0 -and $s.Done) 'never negative'
Assert (Test-OfflineOffer 'Spy' 'High') 'High spying alert offers airplane mode'
Assert (Test-OfflineOffer 'Bait' 'High') 'High bait alert offers airplane mode'
Assert (-not (Test-OfflineOffer 'Spy' 'Medium')) 'Medium alert does not start a countdown'
Assert (-not (Test-OfflineOffer 'Camera' 'High')) 'camera alert does not start a countdown'

Write-Host '== Wi-Fi profiles ==' -ForegroundColor Cyan
Assert (Test-DefendProfileName 'TAMU Hotel-GUEST') 'normal name accepted'
Assert (Test-DefendProfileName "Bob's Cafe") 'apostrophe accepted'
Assert (-not (Test-DefendProfileName 'evil" & calc')) 'double quote refused'
Assert (-not (Test-DefendProfileName "bad`nname")) 'line break refused'
Assert (-not (Test-DefendProfileName '')) 'empty refused'
Assert (-not (Test-DefendProfileName ('x' * 65))) 'over 64 characters refused'
Assert (-not (Test-DefendProfileName ' padded')) 'leading space refused'
$profiles = @(
    [pscustomobject]@{ Name = 'HomeNet';            Open = $false; Auto = $true },
    [pscustomobject]@{ Name = 'Scottsdale Airport'; Open = $true;  Auto = $true },
    [pscustomobject]@{ Name = 'Hotel Manual';       Open = $true;  Auto = $false },
    [pscustomobject]@{ Name = 'bad"name';           Open = $true;  Auto = $true },
    [pscustomobject]@{ Name = "Bob's Cafe";         Open = $true;  Auto = $true })
$risky = Find-OpenAutoProfiles $profiles
Assert ($risky.Count -eq 2 -and $risky -contains 'Scottsdale Airport' -and $risky -contains "Bob's Cafe") 'finds only open auto-join networks with safe names'
$fs = Get-ForgetNetworkScript @('Scottsdale Airport', "Bob's Cafe", 'bad"name')
Assert ($fs -match 'netsh wlan delete profile name="Scottsdale Airport"' -and $fs -match "Bob's Cafe" -and $fs -notmatch 'bad"name') 'forget script names only safe profiles'
Assert (Test-ParsesClean $fs) 'forget script is valid PowerShell (apostrophe escaped)'
$ms = Get-ManualJoinScript $risky
Assert ($ms -match 'connectionmode=manual' -and ([regex]::Matches($ms, 'set profileparameter')).Count -eq 2) 'manual-join script covers each network'
Assert (Test-ParsesClean $ms) 'manual-join script is valid PowerShell'
Assert ((Get-ForgetNetworkScript @('bad"x')) -eq '') 'nothing safe -> no script'
Assert ($fs -notmatch '(?i)delete profile name=\*|i=\*') 'never forgets every network at once'

Write-Host '== address blocks ==' -ForegroundColor Cyan
$gw = @('192.168.1.1'); $own = @('192.168.1.23')
Assert ((Test-BlockableAddress '203.0.113.7' $gw $own).Ok) 'internet address can be blocked'
Assert ((Test-BlockableAddress ' 192.168.1.50 ' $gw $own).Address -eq '192.168.1.50') 'spaces trimmed'
Assert ((Test-BlockableAddress '2001:db8::5' $gw $own).Ok) 'IPv6 address can be blocked'
Assert (-not (Test-BlockableAddress '192.168.1.1' $gw $own).Ok) 'router refused'
Assert ((Test-BlockableAddress '192.168.1.1' $gw $own).Why -match 'Go offline') 'router refusal points to Go offline'
Assert (-not (Test-BlockableAddress '192.168.1.23' $gw $own).Ok) 'this PC refused'
Assert (-not (Test-BlockableAddress '127.0.0.1' $gw $own).Ok) 'loopback refused'
Assert (-not (Test-BlockableAddress '::1' $gw $own).Ok) 'IPv6 loopback refused'
Assert (-not (Test-BlockableAddress '0.0.0.0' $gw $own).Ok) 'any-address refused'
Assert (-not (Test-BlockableAddress '239.255.255.250' $gw $own).Ok) 'multicast refused'
Assert (-not (Test-BlockableAddress '203.0.113.0/24' $gw $own).Ok) 'ranges refused (one device at a time)'
Assert (-not (Test-BlockableAddress "1.2.3.4'; Remove-Item C:\" $gw $own).Ok) 'injection text refused'
Assert (-not (Test-BlockableAddress 'example.com' $gw $own).Ok) 'names refused'
$bs = Get-BlockAddressScript '203.0.113.7'
Assert ($bs -match "-Direction Outbound -RemoteAddress '203.0.113.7' -Action Block" -and $bs -match "-Direction Inbound") 'blocks both directions'
Assert ($bs -match "Toolkit Defend Block 203.0.113.7") 'rule name says who made it'
Assert (Test-ParsesClean $bs) 'block script is valid PowerShell'
$us = Get-UnblockAllScript
Assert ($us -match "Toolkit Defend Block \*" -and (Test-ParsesClean $us)) 'undo removes only Defend rules'

Write-Host '== hosts reset ==' -ForegroundColor Cyan
$hosts = @(
    '# my notes', '127.0.0.1 localhost', '0.0.0.0 windowsupdate.com', '1.2.3.4 bank.example',
    '# >>> PC Security Toolkit Chinese AI block >>>', '0.0.0.0 deepseek.com', '# <<< PC Security Toolkit Chinese AI block <<<',
    '   ', '5.6.7.8 paypal.example',
    '# >>> PC Security Toolkit Family Plan >>>', '0.0.0.0 game.example', '# <<< PC Security Toolkit Family Plan <<<') -join "`r`n"
$c = Get-CleanHostsText $hosts
Assert ($c.Ok) 'clean hosts built'
Assert ($c.Removed.Count -eq 4 -and $c.Removed -contains '1.2.3.4 bank.example' -and $c.Removed -contains '0.0.0.0 windowsupdate.com') 'removes every redirect outside toolkit sections'
Assert ($c.Text -match '0\.0\.0\.0 deepseek\.com' -and $c.Text -match '0\.0\.0\.0 game\.example') 'keeps the AI block and Family Plan'
Assert ($c.Sections.Count -eq 2) 'reports which toolkit sections were kept'
Assert ($c.Text -notmatch 'bank\.example|paypal\.example|windowsupdate') 'redirects gone from the new text'
Assert ($c.Text.StartsWith('# Copyright (c) 1993-2009 Microsoft Corp.')) 'starts with the Windows default header'
$plain = Get-CleanHostsText "1.1.1.1 a.example`r`n"
Assert ($plain.Ok -and $plain.Removed.Count -eq 1 -and $plain.Text -notmatch 'a\.example') 'file with no toolkit sections'
$broken = Get-CleanHostsText ("1.1.1.1 a.example`r`n# >>> PC Security Toolkit Family Plan >>>`r`n0.0.0.0 x.example")
Assert (-not $broken.Ok -and $broken.Text -match 'a\.example') 'unclosed toolkit section: leaves the file alone'
$dock = Get-CleanHostsText (@('# Added by Docker Desktop', '192.168.1.26 host.docker.internal', '# kube comment', '127.0.0.1 kubernetes.docker.internal',
    '6.6.6.6 login.bank.example', '# End of section', '9.9.9.9 other.example') -join "`r`n")
Assert ($dock.Ok -and $dock.Text -match 'host\.docker\.internal' -and $dock.Text -match 'kubernetes\.docker\.internal' -and $dock.Sections -contains 'Docker Desktop') 'keeps Docker Desktop names'
Assert ($dock.Removed -contains '6.6.6.6 login.bank.example' -and $dock.Removed -contains '9.9.9.9 other.example' -and $dock.Text -notmatch 'bank\.example') 'a fake Docker section cannot hide a bank redirect'
$rs = Get-NetworkResetScript $c.Text 'C:\Fake Backups'
Assert ($rs -match 'ResetServerAddresses' -and $rs -match 'winhttp reset proxy' -and $rs -match 'Copy-Item') 'reset script: DNS, proxy and a hosts backup'
Assert (Test-ParsesClean $rs) 'reset script is valid PowerShell'
$b64 = [regex]::Match($rs, "FromBase64String\('([^']+)'\)").Groups[1].Value
Assert ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) -eq $c.Text) 'reset script writes exactly the clean text'
Assert ($rs -notmatch 'Disable-|Stop-Service|Set-Service') 'reset never touches services'

Write-Host '== evidence report ==' -ForegroundColor Cyan
$events = @(
    [pscustomobject]@{ Time = '2026-12-17T10:01:00'; Type = 'Spy'; Severity = 'High'; Title = 'Another device claims to be your router'; Why = 'ARP'; Data = @{ Kind = 'GatewaySpoof'; Data = @{ Ip = '192.168.1.66' } } },
    [pscustomobject]@{ Time = '2026-12-17T10:02:00'; Type = 'Connection'; Severity = 'Medium'; Title = 'evil.exe: unsigned'; Why = 'x'; Data = [pscustomobject]@{ Process = 'evil.exe'; Path = 'C:\Users\Fake\Downloads\evil.exe'; RemoteAddress = '203.0.113.7' } },
    [pscustomobject]@{ Time = '2026-12-17T10:03:00'; Type = 'Connection'; Severity = 'Info'; Title = 'chrome.exe -> US'; Why = ''; Data = @{ Path = 'C:\Program Files\Chrome\chrome.exe'; RemoteAddress = '142.250.1.1' } })
$hash = { param($p) if ($p -like '*evil.exe') { 'ABC123' } else { $null } }
$r = New-EvidenceReport $events 'FAKE-PC' 'HomeNet' 'Home' $t0 $hash
Assert ($r.Events.Count -eq 2) 'only High and Medium alerts go in the report'
Assert ($r.Addresses -contains '203.0.113.7' -and $r.Addresses -contains '192.168.1.66' -and -not ($r.Addresses -contains '142.250.1.1')) 'addresses from serious alerts only'
Assert ($r.Files.Count -eq 1 -and $r.Files[0].Sha256 -eq 'ABC123') 'program file fingerprinted'
Assert ($r.Note -match 'does not prove who' -and $r.Note -match 'never identifies a person') 'no legal claims; country is not a person'
$txt = Format-EvidenceText $r
Assert ($txt -match 'ABC123  C:\\Users\\Fake\\Downloads\\evil\.exe' -and $txt -match '\[High\] Another device') 'text report readable'
$none = New-EvidenceReport @() 'FAKE-PC' 'Cafe' '' $t0 $hash
Assert ($none.NetworkType -eq 'Public' -and (Format-EvidenceText $none) -match 'No High or Medium alerts') 'empty report says so'
$it = Format-ITReport $r
Assert ($it -match 'Hello IT' -and $it -match '203\.0\.113\.7' -and $it -notmatch 'Downloads') 'IT report lists alerts, leaves out personal file paths'
Assert ((Get-EventPaths 'C:\Windows\notepad.exe').Count -eq 1 -and (Get-EventPaths 'not a path').Count -eq 0) 'path finder'

Write-Host '== library has no side effects ==' -ForegroundColor Cyan
$src = Get-Content -LiteralPath (Join-Path $root 'Engine\Defend Library.ps1') -Raw
$code = ($src -split "`n" | Where-Object { $_ -notmatch "^\s*#|^\s*'|^\s*`"" }) -join "`n"
Assert ($code -notmatch '(?m)^\s*(netsh|New-NetFirewallRule|Remove-NetFirewallRule|Set-DnsClientServerAddress|Start-Process|Set-ItemProperty)\b') 'library never runs a change itself'
Assert ($src -notmatch '[^\x00-\x7F]') 'library is ASCII only'

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures Defend test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll Defend tests passed." -ForegroundColor Green
