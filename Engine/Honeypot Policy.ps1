# Honeypot Policy.ps1 - pure decisions and script text for the passive honeypots. No side effects.
#
# Passive by design: nothing runs while you work. Windows itself records when a decoy is touched
# (Security log: 4663 object access, 4625 failed logon) and a scheduled task starts
# "Honeypot Alert.ps1" only when such an event is written. No polling, no resident process.
#
# Decoys (all fake, nothing real is stored):
#   files     - a folder of tempting fake files in Documents, plus one on the Desktop
#   registry  - a fake saved PuTTY session with a fake password, under HKCU
#   account   - a disabled local account nobody should ever try to sign in to
#
# Quarantine is reversible: a Windows Firewall block named "Toolkit Quarantine ...". The toolkit
# never deletes files or kills processes. Undo removes the block.

$script:AuditGuid = @{
    FileSystem = '{0CCE921D-69AE-11D9-BED3-505054503030}'
    Registry   = '{0CCE921E-69AE-11D9-BED3-505054503030}'
    Logon      = '{0CCE9215-69AE-11D9-BED3-505054503030}'
}
$script:DecoyAccount = 'admin_backup'
$script:DecoyRegistrySubkey = 'Software\SimonTatham\PuTTY\Sessions\prod-db-server'
$script:HoneyTaskName = 'PCST Honeypot Alert'
$script:UndoTaskName = 'PCST Honeypot Undo'
$script:HoneyTaskFolder = '\PC Security Toolkit\'

function Get-HoneypotDecoyFiles([string]$Documents, [string]$Desktop) {
    $folder = [IO.Path]::Combine($Documents, 'Old Backups (do not delete)')
    return @(
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'passwords-2025.xlsx.txt')); content = "Decoy file placed by PC Security Toolkit. It holds no real data.`r`nsite,user,password`r`nbank,example,decoy-not-real`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'crypto-wallet-seed-backup.txt')); content = "Decoy file placed by PC Security Toolkit. These are not real seed words.`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'tax-return-2025-SSN.pdf.txt')); content = "Decoy file placed by PC Security Toolkit. No real personal data.`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($Desktop, 'wallet-recovery-words.txt')); content = "Decoy file placed by PC Security Toolkit. Not real recovery words.`r`n" }
    )
}

function Get-HoneypotCatalog([string]$Documents, [string]$Desktop) {
    $files = @(Get-HoneypotDecoyFiles $Documents $Desktop)
    return @(
        [ordered]@{ id = 'files'; name = 'Decoy files'; what = "Fake 'passwords', 'crypto seed' and 'tax' files in Documents\Old Backups and on the Desktop."; trips = 'Any program that opens one.'; targets = @($files | ForEach-Object { $_.path }) },
        [ordered]@{ id = 'registry'; name = 'Decoy saved password'; what = 'A fake saved PuTTY server login in the registry, the kind password stealers search for.'; trips = 'Any program that reads it.'; targets = @("HKCU\$script:DecoyRegistrySubkey") },
        [ordered]@{ id = 'account'; name = 'Decoy account'; what = "A disabled Windows account called '$script:DecoyAccount'. Nobody should ever sign in to it."; trips = 'Anyone trying to sign in with it, on this PC or over the network.'; targets = @($script:DecoyAccount) }
    )
}

function ConvertTo-XmlText([string]$s) { return [Security.SecurityElement]::Escape($s) }

# Event log XPath that matches only touches of our decoys. $UserSid turns HKCU into the
# \REGISTRY\USER\<sid> form Windows logs.
function Get-HoneypotEventQuery {
    param([string[]]$FilePaths, [string]$UserSid)
    $fileTests = @($FilePaths | ForEach-Object { "Data[@Name='ObjectName']='$(ConvertTo-XmlText $_)'" }) -join ' or '
    $regPath = "\REGISTRY\USER\$UserSid\$script:DecoyRegistrySubkey"
    $q = @(
        "*[System[(EventID=4663)]] and *[EventData[$fileTests or Data[@Name='ObjectName']='$(ConvertTo-XmlText $regPath)']]",
        "*[System[(EventID=4625)]] and *[EventData[Data[@Name='TargetUserName']='$script:DecoyAccount']]"
    )
    return $q
}

function Get-HoneypotTaskXml {
    param([string[]]$Queries, [string]$UserId, [string]$Command, [string]$Arguments)
    $selects = ($Queries | ForEach-Object { "<Select Path=`"Security`">$(ConvertTo-XmlText $_)</Select>" }) -join ''
    $subscription = ConvertTo-XmlText "<QueryList><Query Id=`"0`" Path=`"Security`">$selects</Query></QueryList>"
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>PC Security Toolkit: runs only when a decoy is touched. Remove it from the toolkit's Honeypots card.</Description></RegistrationInfo>
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>$subscription</Subscription>
      <ValueQueries><Value name="RecordId">Event/System/EventRecordID</Value></ValueQueries>
    </EventTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>$(ConvertTo-XmlText $UserId)</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>$(ConvertTo-XmlText $Command)</Command><Arguments>$(ConvertTo-XmlText $Arguments)</Arguments></Exec></Actions>
</Task>
"@
}

function Get-HoneypotUndoTaskXml {
    param([string]$UserId, [string]$Command, [string]$Arguments)
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>PC Security Toolkit: removes a honeypot quarantine block when you click Undo.</Description></RegistrationInfo>
  <Triggers />
  <Principals><Principal id="Author"><UserId>$(ConvertTo-XmlText $UserId)</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>Queue</MultipleInstancesPolicy><AllowStartOnDemand>true</AllowStartOnDemand><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><ExecutionTimeLimit>PT2M</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>$(ConvertTo-XmlText $Command)</Command><Arguments>$(ConvertTo-XmlText $Arguments)</Arguments></Exec></Actions>
</Task>
"@
}

function Format-PsQuoted([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

# Elevated setup script, run through Verified Run. $Paths: hashtable with documents, desktop,
# engineDir, stateFile, userSid, userId.
function Get-HoneypotSetupScript($Paths) {
    $files = @(Get-HoneypotDecoyFiles $Paths.documents $Paths.desktop)
    $queries = Get-HoneypotEventQuery -FilePaths @($files | ForEach-Object { $_.path }) -UserSid $Paths.userSid
    $conhost = [IO.Path]::Combine($Paths.system32, 'conhost.exe')
    $psExe = [IO.Path]::Combine($Paths.system32, 'WindowsPowerShell\v1.0\powershell.exe')
    $alertPs1 = [IO.Path]::Combine($Paths.engineDir, 'Honeypot Alert.ps1')
    $alertArgs = "--headless `"$psExe`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$alertPs1`" -RecordId `$(RecordId)"
    $undoArgs = "--headless `"$psExe`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$alertPs1`" -Undo"
    $taskXml = Get-HoneypotTaskXml -Queries $queries -UserId $Paths.userId -Command $conhost -Arguments $alertArgs
    $undoXml = Get-HoneypotUndoTaskXml -UserId $Paths.userId -Command $conhost -Arguments $undoArgs
    $fileLines = @($files | ForEach-Object { "    @{ path = $(Format-PsQuoted $_.path); content = $(Format-PsQuoted $_.content) }" }) -join ",`r`n"
    $L = @()
    $L += '# PC Security Toolkit - set up passive honeypots'
    $L += '# Everything here is reversible from the Honeypots card (Remove honeypots).'
    $L += '$ErrorActionPreference = ''Stop'''
    $L += "`$stateFile = $(Format-PsQuoted $Paths.stateFile)"
    $L += '$state = @{ created = (Get-Date).ToString(''o''); audit = @{} }'
    $L += ''
    $L += '# 1. Turn on the Windows auditing that records touches (old settings are saved for Remove)'
    foreach ($k in 'FileSystem', 'Registry', 'Logon') {
        $g = $script:AuditGuid[$k]
        $L += "`$state.audit['$g'] = ((auditpol.exe /get /subcategory:'$g' /r | ConvertFrom-Csv | Select-Object -First 1).'Inclusion Setting')"
    }
    $L += "auditpol.exe /set /subcategory:'$($script:AuditGuid.FileSystem)' /success:enable | Out-Null"
    $L += "auditpol.exe /set /subcategory:'$($script:AuditGuid.Registry)' /success:enable | Out-Null"
    $L += "auditpol.exe /set /subcategory:'$($script:AuditGuid.Logon)' /failure:enable | Out-Null"
    $L += 'Write-Host ''Auditing on for decoy files, the decoy registry key and failed sign-ins.'' -ForegroundColor Green'
    $L += ''
    $L += '# 2. Decoy files, audited for reading, left out of Windows Search'
    $L += "`$decoys = @(`r`n$fileLines`r`n)"
    $L += 'foreach ($d in $decoys) {'
    $L += '    New-Item -ItemType Directory -Path (Split-Path -Parent $d.path) -Force | Out-Null'
    $L += '    if (-not (Test-Path -LiteralPath $d.path)) { [IO.File]::WriteAllText($d.path, $d.content) }'
    $L += '    $item = Get-Item -LiteralPath $d.path -Force; $item.Attributes = $item.Attributes -bor [IO.FileAttributes]::NotContentIndexed'
    $L += '    $acl = Get-Acl -LiteralPath $d.path -Audit'
    $L += '    $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule(''Everyone'', ''ReadData'', ''Success'')))'
    $L += '    Set-Acl -LiteralPath $d.path -AclObject $acl'
    $L += '}'
    $L += '$state.files = @($decoys | ForEach-Object { $_.path })'
    $L += 'Write-Host (''Decoy files placed: '' + $decoys.Count) -ForegroundColor Green'
    $L += ''
    $L += '# 3. Decoy saved password in the registry, audited for reading'
    $L += "`$regPath = 'HKCU:\$script:DecoyRegistrySubkey'"
    $L += 'New-Item -Path $regPath -Force | Out-Null'
    $L += 'Set-ItemProperty -Path $regPath -Name HostName -Value ''prod-db-01.internal'' -Force'
    $L += 'Set-ItemProperty -Path $regPath -Name UserName -Value ''dbadmin'' -Force'
    $L += 'Set-ItemProperty -Path $regPath -Name ProxyPassword -Value ''decoy-not-a-real-password'' -Force'
    $L += '$racl = Get-Acl -Path $regPath -Audit'
    $L += '$racl.AddAuditRule((New-Object Security.AccessControl.RegistryAuditRule(''Everyone'', ''QueryValues'', ''None'', ''None'', ''Success'')))'
    $L += 'Set-Acl -Path $regPath -AclObject $racl'
    $L += '$state.registry = $regPath'
    $L += ''
    $L += '# 4. Decoy account: disabled, long random password nobody knows'
    $L += "if (-not (Get-LocalUser -Name '$script:DecoyAccount' -ErrorAction SilentlyContinue)) {"
    $L += '    $bytes = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)'
    $L += '    $pw = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + ''aA1!'') -AsPlainText -Force'
    $L += "    New-LocalUser -Name '$script:DecoyAccount' -Password `$pw -Description 'PC Security Toolkit decoy account (disabled). Sign-in attempts raise an alert.' -AccountNeverExpires -UserMayNotChangePassword | Out-Null"
    $L += '}'
    $L += "Disable-LocalUser -Name '$script:DecoyAccount'"
    $L += "`$state.account = '$script:DecoyAccount'"
    $L += ''
    $L += '# 5. Alert task: starts only when one of the decoys above is touched'
    $L += "`$taskXml = @'`r`n$taskXml`r`n'@"
    $L += "`$undoXml = @'`r`n$undoXml`r`n'@"
    $L += "Register-ScheduledTask -TaskPath '$script:HoneyTaskFolder' -TaskName '$script:HoneyTaskName' -Xml `$taskXml -Force | Out-Null"
    $L += "Register-ScheduledTask -TaskPath '$script:HoneyTaskFolder' -TaskName '$script:UndoTaskName' -Xml `$undoXml -Force | Out-Null"
    $L += '$state.tasks = @(''' + $script:HoneyTaskName + ''', ''' + $script:UndoTaskName + ''')'
    $L += 'New-Item -ItemType Directory -Path (Split-Path -Parent $stateFile) -Force | Out-Null'
    $L += '$state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $stateFile -Encoding UTF8'
    $L += 'Write-Host ''Honeypots are set. Nothing runs until one is touched.'' -ForegroundColor Green'
    return ($L -join "`r`n")
}

function Get-HoneypotRemoveScript($Paths) {
    $files = @(Get-HoneypotDecoyFiles $Paths.documents $Paths.desktop)
    $L = @()
    $L += '# PC Security Toolkit - remove the honeypots'
    $L += "`$stateFile = $(Format-PsQuoted $Paths.stateFile)"
    $L += '$state = $null; try { $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json } catch {}'
    $L += "foreach (`$t in @('$script:HoneyTaskName', '$script:UndoTaskName')) { Unregister-ScheduledTask -TaskPath '$script:HoneyTaskFolder' -TaskName `$t -Confirm:`$false -ErrorAction SilentlyContinue }"
    $L += "Remove-LocalUser -Name '$script:DecoyAccount' -ErrorAction SilentlyContinue"
    $L += "Remove-Item -Path 'HKCU:\$script:DecoyRegistrySubkey' -Recurse -Force -ErrorAction SilentlyContinue"
    foreach ($f in $files) { $L += "Remove-Item -LiteralPath $(Format-PsQuoted $f.path) -Force -ErrorAction SilentlyContinue" }
    $folder = [IO.Path]::GetDirectoryName($files[0].path)
    $L += "if ((Test-Path -LiteralPath $(Format-PsQuoted $folder)) -and -not (Get-ChildItem -LiteralPath $(Format-PsQuoted $folder) -Force)) { Remove-Item -LiteralPath $(Format-PsQuoted $folder) -Force }"
    $L += '# Put auditing back the way it was'
    $L += 'if ($state -and $state.audit) {'
    $L += '    foreach ($p in $state.audit.PSObject.Properties) {'
    $L += '        $g = $p.Name; $was = [string]$p.Value'
    $L += '        if ($g -notmatch ''^\{[0-9A-Fa-f-]{36}\}$'') { continue }'
    $L += '        $s = if ($was -match ''Success'') { ''enable'' } else { ''disable'' }; $f = if ($was -match ''Failure'') { ''enable'' } else { ''disable'' }'
    $L += '        auditpol.exe /set /subcategory:$g /success:$s /failure:$f | Out-Null'
    $L += '    }'
    $L += '}'
    $L += 'Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue'
    $L += 'Write-Host ''Honeypots removed. Quarantine blocks (if any) stay until you click Undo on each.'' -ForegroundColor Green'
    return ($L -join "`r`n")
}

# What happened, from a parsed event. $Event: kind (4663/4625), objectName, processName, processId,
# ipAddress, subjectUser, targetUser. Returns @{ ignore; reason; severity; summary; quarantine }.
function Get-HoneypotVerdict($Event, [string]$System32) {
    $proc = [string]$Event.processName
    $procLeaf = if ($proc) { ($proc -split '[\\/]')[-1] } else { '' }
    $sys = $System32.TrimEnd('\')
    # Windows' own scanners and indexers open files without a person or malware behind it.
    $benign = @(
        @{ leaf = 'MsMpEng.exe'; under = @('C:\ProgramData\Microsoft\Windows Defender\Platform\', 'C:\Program Files\Windows Defender\') },
        @{ leaf = 'MpDefenderCoreService.exe'; under = @('C:\ProgramData\Microsoft\Windows Defender\Platform\') },
        @{ leaf = 'SearchProtocolHost.exe'; under = @("$sys\") },
        @{ leaf = 'SearchIndexer.exe'; under = @("$sys\") },
        @{ leaf = 'svchost.exe'; under = @("$sys\") },
        # A OneDrive-synced Documents folder gets read by OneDrive (the decoys hold no real data).
        @{ leaf = 'OneDrive.exe'; under = @('C:\Program Files\Microsoft OneDrive\', 'C:\Program Files (x86)\Microsoft OneDrive\', '*\AppData\Local\Microsoft\OneDrive\') }
    )
    foreach ($b in $benign) {
        if ($procLeaf -ieq $b.leaf) {
            foreach ($u in $b.under) {
                $hit = if ($u.StartsWith('*')) { $proc -match ('^[A-Za-z]:\\Users\\[^\\]+' + [regex]::Escape($u.Substring(1)) + '[^\\]+$|^[A-Za-z]:\\Users\\[^\\]+' + [regex]::Escape($u.Substring(1)) + '[0-9.]+\\[^\\]+$') } else { $proc.StartsWith($u, [StringComparison]::OrdinalIgnoreCase) }
                if ($hit) { return @{ ignore = $true; reason = "Windows' own $($b.leaf)" } }
            }
        }
    }
    if ([string]$Event.kind -eq '4625') {
        $ip = [string]$Event.ipAddress
        $remote = $ip -and $ip -notin @('-', '127.0.0.1', '::1')
        return @{
            ignore = $false; severity = $(if ($remote) { 'HIGH' } else { 'MEDIUM' })
            summary = $(if ($remote) { "Someone at $ip tried to sign in to the decoy account '$($Event.targetUser)'." } else { "Something on this PC tried to sign in to the decoy account '$($Event.targetUser)'." })
            quarantine = $(if ($remote -and (Test-QuarantineIp $ip)) { @{ type = 'ip'; value = $ip } } else { $null })
        }
    }
    $isReg = ([string]$Event.objectName) -like '\REGISTRY\*'
    $what = if ($isReg) { 'the decoy saved password in the registry' } else { "the decoy file '$(([string]$Event.objectName -split '[\\/]')[-1])'" }
    $canBlock = $proc -and -not $proc.StartsWith("$sys\", [StringComparison]::OrdinalIgnoreCase) -and ($procLeaf -notin @('explorer.exe', 'powershell.exe', 'pwsh.exe', 'cmd.exe'))
    return @{
        ignore = $false; severity = 'HIGH'
        summary = "'$procLeaf' opened $what."
        quarantine = $(if ($canBlock) { @{ type = 'program'; value = $proc } } else { $null })
    }
}

# Only a single, ordinary IPv4/IPv6 address may become a firewall block. Never this PC itself,
# never a whole range.
function Test-QuarantineIp([string]$Ip) {
    $addr = $null
    if (-not [Net.IPAddress]::TryParse($Ip, [ref]$addr)) { return $false }
    if ([Net.IPAddress]::IsLoopback($addr)) { return $false }
    if ($addr.ToString() -in @('0.0.0.0', '::', '255.255.255.255')) { return $false }
    return ($Ip -match '^[0-9A-Fa-f:.]+$')
}

function Get-QuarantineRuleName($Target) {
    $v = [string]$Target.value
    # Split by hand: .NET Framework's GetFileName throws on characters such as a double quote.
    $label = if ($Target.type -eq 'ip') { "IP $v" } else { "App $(($v -split '[\\/]')[-1])" }
    return ('Toolkit Quarantine ' + ($label -replace '[^A-Za-z0-9 ._:\-]', '_'))
}

# Chinese-made model families the advisor never picks (the owner's choice). Matched on the model
# name before the first ':' or '/'.
function Test-ChineseModelName([string]$Name) {
    $base = ($Name -split '[:/]')[0].ToLowerInvariant()
    foreach ($f in 'qwen', 'qwq', 'deepseek', 'yi', 'glm', 'chatglm', 'codegeex', 'internlm', 'baichuan', 'minicpm', 'kimi', 'moonshot', 'ernie', 'hunyuan', 'step', 'doubao', 'marco-o1', 'skywork', 'xverse', 'aquila') {
        if ($base -eq $f -or $base.StartsWith($f)) { return $true }
    }
    return $false
}

# Pick a local chat model for alert review: never embedding models, never Chinese-made models.
function Select-ReviewModel([string[]]$Names, [string]$Preferred) {
    $ok = @($Names | Where-Object { $_ -and $_ -notmatch 'embed' -and -not (Test-ChineseModelName $_) })
    if ($Preferred -and ($ok -contains $Preferred)) { return $Preferred }
    if ($ok.Count) { return $ok[0] }
    return $null
}

function Get-CountdownSeconds($Settings) {
    $n = 0
    if ($Settings -and [int]::TryParse([string]$Settings.countdown, [ref]$n)) { return [Math]::Min(600, [Math]::Max(15, $n)) }
    return 60
}
