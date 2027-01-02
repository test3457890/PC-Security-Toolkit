# Honeypot Policy Tests.ps1 - pure tests for Engine\Honeypot Policy.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Honeypot Policy Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Honeypot Policy.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

$docs = 'X:\Users\fake\Documents'; $desk = 'X:\Users\fake\Desktop'; $sys = 'C:\WINDOWS\system32'
$fakeHashes = @{ 'Honeypot Alert.ps1' = ('A' * 64); 'Honeypot Policy.ps1' = ('b' * 64); 'Phone Home Policy.ps1' = ('C' * 64) }
$paths = @{ documents = $docs; desktop = $desk; engineDir = 'X:\App\Engine'; stateFile = 'X:\Data\PC Security Toolkit\Honeypots\State\honeypots.json'; userSid = 'S-1-5-21-1-2-3-1001'; userId = 'PC\fake'; system32 = $sys
            programData = 'X:\Data'; requestDir = 'X:\App\Logs\PC'; configDir = 'X:\App\Config'; sourceHashes = $fakeHashes }

Write-Host '== Catalog ==' -ForegroundColor Cyan
$cat = @(Get-HoneypotCatalog $docs $desk)
Assert ($cat.Count -eq 3) 'three kinds of honeypot'
Assert ((@($cat | ForEach-Object { $_.id }) -join ',') -eq 'files,registry,account') 'ids'
$files = @(Get-HoneypotDecoyFiles $docs $desk)
Assert ($files.Count -eq 9) 'nine decoy files'
$names = @($files | ForEach-Object { [IO.Path]::GetFileName($_.path) })
foreach ($want in 'bank-statements', 'passport', 'chrome-passwords-export', 'id_rsa', 'wallet-recovery') { Assert (@($names | Where-Object { $_ -match [regex]::Escape($want) }).Count -eq 1) "bait: $want" }
Assert (@($names | Where-Object { $_ -notmatch '\.txt$' }).Count -eq 0) 'every decoy ends in .txt (no thumbnails or previews read them)'
Assert (@($files | Where-Object { $_.path -like ([IO.Path]::Combine($docs, '!0000*')) }).Count -eq 1) 'ransomware canary sorts first at the top of Documents'
Assert (@($files | Where-Object { $_.content -match '\{RANDOM\}' }).Count -ge 4) 'fake credentials get random values at setup'
Assert (@($files | Where-Object { $_.content -match '(?i)BEGIN (RSA|OPENSSH) PRIVATE KEY|\b\d{3}-\d{2}-\d{4}\b' }).Count -eq 0) 'no real-looking key or SSN in any decoy'
# Synced folders: the cloud copy would leave the PC, so decoys go to a local folder instead.
$envs = @{ OneDrive = 'C:\Users\Fake\OneDrive'; OneDriveConsumer = 'C:\Users\Fake\OneDrive' }
$roots = Get-HoneypotSyncRoots $envs 'C:\Users\Fake'
Assert ($roots -contains 'C:\Users\Fake\OneDrive' -and $roots -contains 'C:\Users\Fake\Dropbox') 'sync roots from OneDrive variables and common folders'
Assert (Test-HoneypotSyncedPath 'C:\Users\Fake\OneDrive\Documents' $roots) 'OneDrive Documents is synced'
Assert (Test-HoneypotSyncedPath 'D:\Sync\OneDrive - Contoso\Desktop' @()) 'business OneDrive folder recognised by name'
Assert (-not (Test-HoneypotSyncedPath 'C:\Users\Fake\Documents' $roots)) 'local Documents is not synced'
Assert (-not (Test-HoneypotSyncedPath 'C:\Users\Fake\OneDriveBackupNotes' $roots)) 'a folder merely starting with OneDrive is not synced'
$sf = @(Get-HoneypotDecoyFiles 'C:\Users\Fake\OneDrive\Documents' 'C:\Users\Fake\OneDrive\Desktop' 'C:\Users\Fake' $roots)
Assert (@($sf | Where-Object { Test-HoneypotSyncedPath $_.path $roots }).Count -eq 0) 'synced Documents and Desktop: no decoy in a synced folder'
Assert ($sf.Count -eq 9 -and @($sf | Where-Object { $_.path -like 'C:\Users\Fake\Old Backups (do not delete)\*' }).Count -eq 8) 'decoys moved to a local folder in the profile'
$lf = @(Get-HoneypotDecoyFiles 'C:\Users\Fake\Documents' 'C:\Users\Fake\Desktop' 'C:\Users\Fake' $roots)
Assert (@($lf | Where-Object { $_.path -eq 'C:\Users\Fake\Desktop\wallet-recovery-words.txt' }).Count -eq 1) 'local Desktop still gets its decoy'
$legacy = Get-HoneypotLegacyPaths $docs $desk
Assert ($legacy.Count -eq 4) 'legacy paths for clean removal'
Assert (@($files | Where-Object { $_.content -notmatch 'Decoy file placed by PC Security Toolkit' }).Count -eq 0) 'every decoy says it is a decoy'
Assert (@($files | Where-Object { $_.path -notlike "$docs\*" -and $_.path -notlike "$desk\*" }).Count -eq 0) 'decoys only in Documents and Desktop'

Write-Host '== Event query ==' -ForegroundColor Cyan
$q = @(Get-HoneypotEventQuery -FilePaths @("$docs\a.txt", "$docs\it's.txt") -UserSid 'S-1-5-21-9')
Assert ($q.Count -eq 2) 'two queries (access, failed logon)'
Assert ($q[0] -match 'EventID=4663') 'access query uses 4663'
Assert ($q[0] -match [regex]::Escape("X:\Users\fake\Documents\a.txt")) 'lists decoy file'
Assert ($q[0] -match '&apos;') 'quote in a path is escaped'
Assert ($q[0] -match [regex]::Escape('\REGISTRY\USER\S-1-5-21-9\Software\SimonTatham')) 'registry decoy in kernel form'
Assert ($q[1] -match 'EventID=4625' -and $q[1] -match 'admin_backup') 'logon query targets decoy account only'

Write-Host '== Task XML ==' -ForegroundColor Cyan
$xml = Get-HoneypotTaskXml -Queries $q -UserId 'PC\fake' -Command 'C:\WINDOWS\system32\conhost.exe' -Arguments '--headless x -RecordId $(RecordId)'
$doc = [xml]$xml
Assert ($null -ne $doc.Task) 'task XML parses'
$sub = [xml]$doc.Task.Triggers.EventTrigger.Subscription
Assert (@($sub.QueryList.Query.Select).Count -eq 2) 'subscription parses with two selects'
Assert ($doc.Task.Triggers.EventTrigger.ValueQueries.Value.'#text' -eq 'Event/System/EventRecordID') 'passes only the record id'
Assert ($doc.Task.Principals.Principal.RunLevel -eq 'HighestAvailable') 'runs elevated (needed to read the Security log and block)'
Assert ($doc.Task.Actions.Exec.Arguments -notmatch 'ObjectName|TargetUserName|IpAddress') 'no attacker-controlled text on the command line'
$u = [xml](Get-HoneypotUndoTaskXml -UserId 'PC\fake' -Command 'c.exe' -Arguments '-Undo')
Assert ($u.Task.Settings.AllowStartOnDemand -eq 'true') 'undo task runs on demand only'

Write-Host '== Setup and remove scripts ==' -ForegroundColor Cyan
$setup = Get-HoneypotSetupScript $paths
$err = $null; [void][Management.Automation.PSParser]::Tokenize($setup, [ref]$err)
Assert (@($err).Count -eq 0) 'setup script parses'
Assert ($setup -match '0CCE921D' -and $setup -match '0CCE921E' -and $setup -match '0CCE9215') 'audit by GUID (works in any Windows language)'
Assert ($setup -match 'Inclusion Setting') 'saves old audit settings first'
Assert ($setup -match 'Disable-LocalUser') 'decoy account disabled'
Assert ($setup -match 'RandomNumberGenerator') 'decoy password is random'
$setupOtherLines = @($setup -split "`r`n" | Where-Object { $_ -notmatch "^if \(\(Get-FileHash -LiteralPath 'X:\\Data\\PC Security Toolkit\\Honeypots\\Engine\\" })
Assert (($setupOtherLines -join "`n") -notmatch 'Remove-Item|Stop-Process|Format-|del ') 'setup deletes and kills nothing (except a copy that failed its hash check)'

Write-Host '== Locked alert script (no admin task runs a user-writable file) ==' -ForegroundColor Cyan
$sx = [xml](([regex]::Match($setup, "(?s)\`$taskXml = @'\r\n(.*?)\r\n'@")).Groups[1].Value)
$ux = [xml](([regex]::Match($setup, "(?s)\`$undoXml = @'\r\n(.*?)\r\n'@")).Groups[1].Value)
$lockedAlert = 'X:\Data\PC Security Toolkit\Honeypots\Engine\Honeypot Alert.ps1'
foreach ($pair in @(@('alert', $sx), @('undo', $ux))) {
    $a = [string]$pair[1].Task.Actions.Exec.Arguments
    Assert ($a.Contains("-File `"$lockedAlert`"")) "$($pair[0]) task runs the locked copy"
    Assert (-not $a.Contains('X:\App\Engine')) "$($pair[0]) task never runs a file from the toolkit folder"
    Assert ($a.Contains('-StateDir "X:\Data\PC Security Toolkit\Honeypots\State"') -and $a.Contains('-RequestDir "X:\App\Logs\PC"') -and $a.Contains('-ConfigDir "X:\App\Config"')) "$($pair[0]) task gets its folders"
}
foreach ($n in 'Honeypot Alert.ps1', 'Honeypot Policy.ps1', 'Phone Home Policy.ps1') {
    Assert ($setup.Contains("Copy-Item -LiteralPath 'X:\App\Engine\$n' -Destination 'X:\Data\PC Security Toolkit\Honeypots\Engine\$n' -Force")) "copies $n to the locked folder"
    Assert ($setup.Contains("-ne '$($fakeHashes[$n].ToUpperInvariant())'")) "checks $n against the hash shown when you clicked"
}
$lockAt = $setup.IndexOf('Set-Acl -LiteralPath $dir'); $copyAt = $setup.IndexOf('Copy-Item -LiteralPath ''X:\App\Engine\Honeypot Alert.ps1'''); $regAt = $setup.IndexOf('Register-ScheduledTask')
Assert ($lockAt -gt 0 -and $lockAt -lt $copyAt -and $copyAt -lt $regAt) 'locks the folder, then copies, then registers the tasks'
Assert ($setup.Contains("`$dir = 'X:\Data\PC Security Toolkit'")) 'locks the whole PC Security Toolkit folder in ProgramData'
Assert ($setup -match 'SetAccessRuleProtection\(\$true, \$false\)' -and $setup -match "SetOwner\(\(New-Object Security\.Principal\.SecurityIdentifier 'S-1-5-32-544'\)\)") 'fresh protected ACL owned by Administrators'
Assert ($setup -match "/reset /T") 'resets anything planted inside before arming'
Assert ($setup.Contains("@('S-1-5-32-545', 'ReadAndExecute')") -and -not ($setup -match "S-1-5-32-545', '(Modify|FullControl|Write)")) 'Users can only read'
$badHashes = $fakeHashes.Clone(); $badHashes['Honeypot Alert.ps1'] = ''
$p2 = $paths.Clone(); $p2.sourceHashes = $badHashes
$threw = $false; try { $null = Get-HoneypotSetupScript $p2 } catch { $threw = $true }
Assert $threw 'refuses to build a setup without the hash of every copied file'
Assert ($setup.Contains("Copy-Item -LiteralPath 'X:\App\Logs\PC\honeypot quarantine.json'")) 'brings old blocks along so they can still be undone'
. (Join-Path $root 'Engine\Family Schedule.ps1')
Assert (((Get-LockedFolderLines) -join "`n") -ceq ((Get-ScheduleLockLines) -join "`n")) 'Family Schedule locks its folder the same way'
Assert ($setup -match 'NotContentIndexed') 'decoys left out of Windows Search'
# The registry part of the setup, run with stand-ins: the real registry is never touched.
$from = $setup.IndexOf('# 3. Decoy saved password'); $part = $setup.Substring($from, $setup.IndexOf('# 4. Decoy account') - $from)
foreach ($case in @(@{ name = 'no such session yet'; there = $false; proxy = $null; writes = $true }, @{ name = 'your own session with that name'; there = $true; proxy = 'mine'; writes = $false }, @{ name = 'your own session without a password'; there = $true; proxy = $null; writes = $false }, @{ name = 'the decoy from last time'; there = $true; proxy = 'decoy-not-a-real-password'; writes = $true })) {
    $wrote = & {
        function Test-Path { $case.there }
        function Get-ItemProperty { if ($case.there) { [pscustomobject]@{ ProxyPassword = $case.proxy } } }
        function New-Item { 'write' }
        function Set-ItemProperty { 'write' }
        function Get-Acl { New-Object Security.AccessControl.RegistrySecurity }
        function Set-Acl { 'write' }
        function Write-Host { }
        $state = @{}
        & ([scriptblock]::Create("$part`n`$null = `$state; if (`$state.registry) { 'recorded' }"))
    }
    Assert ([bool]$wrote -eq $case.writes) "registry decoy, $($case.name): $(if ($case.writes) { 'placed' } else { 'left alone' })"
}
$remove = Get-HoneypotRemoveScript $paths
$err = $null; [void][Management.Automation.PSParser]::Tokenize($remove, [ref]$err)
Assert (@($err).Count -eq 0) 'remove script parses'
Assert ($remove -match 'Unregister-ScheduledTask' -and $remove -match 'Remove-LocalUser') 'remove takes away tasks and account'
Assert ($remove -match 'auditpol\.exe /set') 'remove restores auditing'
Assert ($remove -notmatch 'Remove-Item -LiteralPath .X:\\Users\\fake\\Documents. ') 'never removes Documents itself'
Assert ($remove -match "\^\\\{\[0-9A-Fa-f-\]\{36\}\\\}\$") 'only restores well-formed audit GUIDs'
Assert ($remove.Contains("Remove-Item -LiteralPath 'X:\Data\PC Security Toolkit\Honeypots\Engine' -Recurse")) 'remove takes away the locked script copy'
Assert (-not $remove.Contains("Remove-Item -LiteralPath 'X:\Data\PC Security Toolkit\Honeypots\State'")) 'remove keeps the alert history and block list'

Write-Host '== Verdicts ==' -ForegroundColor Cyan
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\Old Backups (do not delete)\passwords-2025.xlsx.txt"; processName = 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe' } $sys
Assert ($v.ignore) 'Defender scanning is ignored'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = 'C:\Users\fake\AppData\Local\Temp\MsMpEng.exe' } $sys
Assert (-not $v.ignore) 'fake MsMpEng outside Defender folder is NOT ignored'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = "$sys\SearchProtocolHost.exe" } $sys
Assert ($v.ignore) 'Windows Search is ignored'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = 'C:\Users\fake\AppData\Local\Microsoft\OneDrive\OneDrive.exe' } $sys
Assert ($v.ignore) 'OneDrive syncing is ignored'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = 'C:\Users\fake\AppData\Local\Microsoft\OneDrive\25.1.0\OneDrive.exe' } $sys
Assert ($v.ignore) 'OneDrive in a version folder is ignored'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = 'C:\Users\fake\AppData\Local\Microsoft\OneDrive\evil\sub\OneDrive.exe' } $sys
Assert (-not $v.ignore) 'OneDrive.exe in an odd subfolder is NOT ignored'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = 'C:\Users\fake\Downloads\OneDrive.exe' } $sys
Assert (-not $v.ignore) 'OneDrive.exe in Downloads is NOT ignored'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\crypto-wallet-seed-backup.txt"; processName = 'C:\Users\fake\AppData\Roaming\stealer.exe' } $sys
Assert ((-not $v.ignore) -and $v.severity -eq 'HIGH') 'unknown program opening a decoy is HIGH'
Assert ($v.quarantine.type -eq 'program' -and $v.quarantine.value -like '*stealer.exe') 'offers to block that program'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = 'C:\Windows\explorer.exe' } $sys
Assert ((-not $v.ignore) -and $null -eq $v.quarantine) 'explorer (you opening it) alerts but is never blocked'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = "$docs\x.txt"; processName = "$sys\notepad.exe" } $sys
Assert ($null -eq $v.quarantine) 'Windows system programs are never blocked'
$v = Get-HoneypotVerdict @{ kind = '4663'; objectName = '\REGISTRY\USER\S-1\Software\SimonTatham\PuTTY\Sessions\prod-db-server'; processName = 'D:\x\grabber.exe' } $sys
Assert ($v.summary -match 'registry') 'registry touch explained'
$v = Get-HoneypotVerdict @{ kind = '4625'; targetUser = 'admin_backup'; ipAddress = '192.168.1.77' } $sys
Assert ($v.severity -eq 'HIGH' -and $v.quarantine.type -eq 'ip' -and $v.quarantine.value -eq '192.168.1.77') 'network sign-in attempt: block that device'
$v = Get-HoneypotVerdict @{ kind = '4625'; targetUser = 'admin_backup'; ipAddress = '127.0.0.1' } $sys
Assert ($v.severity -eq 'MEDIUM' -and $null -eq $v.quarantine) 'local attempt: alert, no IP block'
$v = Get-HoneypotVerdict @{ kind = '4625'; targetUser = 'admin_backup'; ipAddress = '-' } $sys
Assert ($null -eq $v.quarantine) 'no IP: no block'

Write-Host '== Quarantine safety ==' -ForegroundColor Cyan
Assert (Test-QuarantineIp '192.168.1.77') 'LAN IPv4 ok'
Assert (Test-QuarantineIp 'fe80::1') 'IPv6 ok'
foreach ($bad in '127.0.0.1', '::1', '0.0.0.0', '255.255.255.255', '192.168.1.0/24', '10.0.0.1-10.0.0.9', 'any', '', '1.2.3.4; netsh') { Assert (-not (Test-QuarantineIp $bad)) "refuses '$bad'" }
Assert ((Get-QuarantineRuleName @{ type = 'ip'; value = '192.168.1.77' }) -eq 'Toolkit Quarantine IP 192.168.1.77') 'IP rule name starts with Toolkit (Recovery Mode can remove it)'
Assert ((Get-QuarantineRuleName @{ type = 'program'; value = 'C:\x\bad"app.exe' }) -eq 'Toolkit Quarantine App bad_app.exe') 'odd characters cleaned from rule name'

Write-Host '== Model choice ==' -ForegroundColor Cyan
foreach ($n in 'qwen2.5-coder:7b', 'qwen3:8b', 'deepseek-r1:7b', 'yi:6b', 'glm4:9b', 'internlm2', 'minicpm-v', 'QWEN3:4b') { Assert (Test-ChineseModelName $n) "$n is Chinese-made" }
foreach ($n in 'gemma3:1b', 'llama3.2:3b', 'phi4:14b', 'mistral:7b', 'granite3.1-dense', 'nomic-embed-text') { Assert (-not (Test-ChineseModelName $n)) "$n is not" }
$installed = @('qwen2.5-coder:7b', 'nomic-embed-text:latest', 'qwen3:8b', 'gemma3:1b', 'gemma:2b')
Assert ((Select-ReviewModel $installed '') -eq 'gemma3:1b') 'picks Gemma on this PC'
Assert ((Select-ReviewModel $installed 'qwen3:8b') -eq 'gemma3:1b') 'ignores a preferred Chinese model'
Assert ((Select-ReviewModel $installed 'gemma:2b') -eq 'gemma:2b') 'honours a preferred allowed model'
Assert ($null -eq (Select-ReviewModel @('qwen3:8b', 'nomic-embed-text') '')) 'only Chinese or embedding models: none'

Write-Host '== Countdown ==' -ForegroundColor Cyan
Assert ((Get-CountdownSeconds $null) -eq 60) 'default 60 s'
Assert ((Get-CountdownSeconds @{ countdown = 5 }) -eq 15) 'at least 15 s'
Assert ((Get-CountdownSeconds @{ countdown = 9999 }) -eq 600) 'at most 10 min'
Assert ((Get-CountdownSeconds @{ countdown = 'x' }) -eq 60) 'junk gives default'

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All honeypot policy tests passed.' -ForegroundColor Green
