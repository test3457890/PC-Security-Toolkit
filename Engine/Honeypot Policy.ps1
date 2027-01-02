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

# Folders that a sync app uploads (OneDrive, Dropbox, Google Drive, iCloud). Decoys never go there:
# the cloud copy would leave the PC, and the sync app reads every file. $EnvVars: env name -> value.
function Get-HoneypotSyncRoots([hashtable]$EnvVars, [string]$UserProfile) {
    $roots = @()
    foreach ($n in 'OneDrive', 'OneDriveConsumer', 'OneDriveCommercial') { if ($EnvVars -and $EnvVars[$n]) { $roots += [string]$EnvVars[$n] } }
    if ($UserProfile) { foreach ($d in 'OneDrive', 'Dropbox', 'Google Drive', 'iCloudDrive', 'Box') { $roots += [IO.Path]::Combine($UserProfile, $d) } }
    return @($roots | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
}

function Test-HoneypotSyncedPath([string]$Path, [string[]]$SyncRoots) {
    if (-not $Path) { return $false }
    $p = $Path.TrimEnd('\') + '\'
    foreach ($r in @($SyncRoots)) { if ($r -and $p.StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return ($p -match '(?i)\\(OneDrive( - [^\\]+)?|Dropbox|Google Drive|iCloudDrive)\\')
}

# Where the decoys go. If Documents or the Desktop is synced, the decoys go in a local folder in
# the user profile instead. '{RANDOM}' in content becomes random letters at setup, so fake
# credentials differ on every PC and work nowhere.
function Get-HoneypotDecoyFiles([string]$Documents, [string]$Desktop, [string]$UserProfile = '', [string[]]$SyncRoots = @()) {
    $local = if ($UserProfile) { $UserProfile } else { $Documents }
    $docs = if ($UserProfile -and (Test-HoneypotSyncedPath $Documents $SyncRoots)) { $local } else { $Documents }
    $desk = if ($UserProfile -and (Test-HoneypotSyncedPath $Desktop $SyncRoots)) { $null } else { $Desktop }
    $folder = [IO.Path]::Combine($docs, 'Old Backups (do not delete)')
    $head = 'Decoy file placed by PC Security Toolkit. It holds no real data; nothing here works anywhere.'
    $list = @(
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'passwords-2025.xlsx.txt')); content = "Decoy file placed by PC Security Toolkit. It holds no real data.`r`nsite,user,password`r`nbank,example,decoy-not-real`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'crypto-wallet-seed-backup.txt')); content = "Decoy file placed by PC Security Toolkit. These are not real seed words.`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'tax-return-2025-SSN.pdf.txt')); content = "Decoy file placed by PC Security Toolkit. No real personal data.`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'bank-statements-2025.csv.txt')); content = "$head`r`ndate,description,amount,balance`r`n2025-01-02,DECOY {RANDOM},0.00,0.00`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'passport-and-drivers-license-scan.jpg.txt')); content = "$head`r`nNo ID image or number is stored here. Reference: DECOY-{RANDOM}`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'chrome-passwords-export.csv.txt')); content = "$head`r`nname,url,username,password`r`nemail,https://mail.example.invalid,decoy@example.invalid,{RANDOM}`r`n" },
        [ordered]@{ path = ([IO.Path]::Combine($folder, 'old-server-key (id_rsa).txt')); content = "$head`r`nThis is not a private key. Decoy id {RANDOM}`r`n" },
        # Ransomware usually starts at the top of Documents, in name order; this file sorts first.
        [ordered]@{ path = ([IO.Path]::Combine($docs, '!0000 Read me first (do not delete).txt')); content = "$head`r`nIf this file was opened by a program you do not know, check your PC. Decoy id {RANDOM}`r`n" }
    )
    $wallet = if ($desk) { [IO.Path]::Combine($desk, 'wallet-recovery-words.txt') } else { [IO.Path]::Combine($folder, 'wallet-recovery-words.txt') }
    $list += [ordered]@{ path = $wallet; content = "Decoy file placed by PC Security Toolkit. Not real recovery words.`r`n" }
    return $list
}

# The places earlier versions put decoys, so Remove can clean them up after a move.
function Get-HoneypotLegacyPaths([string]$Documents, [string]$Desktop) {
    $folder = [IO.Path]::Combine($Documents, 'Old Backups (do not delete)')
    return @([IO.Path]::Combine($folder, 'passwords-2025.xlsx.txt'), [IO.Path]::Combine($folder, 'crypto-wallet-seed-backup.txt'),
             [IO.Path]::Combine($folder, 'tax-return-2025-SSN.pdf.txt'), [IO.Path]::Combine($Desktop, 'wallet-recovery-words.txt'))
}
function Get-HoneypotCatalog([string]$Documents, [string]$Desktop, [string]$UserProfile = '', [string[]]$SyncRoots = @()) {
    $files = @(Get-HoneypotDecoyFiles $Documents $Desktop $UserProfile $SyncRoots)
    return @(
        [ordered]@{ id = 'files'; name = 'Decoy files'; what = "Fake passwords, crypto seed, tax, bank, ID scan, browser password export and SSH key files in Documents\Old Backups, a wallet file on the Desktop, and a ransomware early-warning file at the top of Documents. Never in a OneDrive, Dropbox or Google Drive folder."; trips = 'Any program that opens one.'; targets = @($files | ForEach-Object { $_.path }) },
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

# The alert and undo tasks run with the owner's admin rights, so the scripts they start must sit
# where only Administrators and SYSTEM can change them, never in the toolkit's own (user-writable)
# folder. These are the folders under ProgramData; $ProgramData is passed in so tests stay pure.
$script:HoneypotCopiedFiles = @('Honeypot Alert.ps1', 'Honeypot Policy.ps1', 'Phone Home Policy.ps1')
function Get-HoneypotHome([string]$ProgramData) {
    $root = [IO.Path]::Combine($ProgramData, 'PC Security Toolkit')
    $hp = [IO.Path]::Combine($root, 'Honeypots')
    return @{ root = $root; home = $hp; engine = [IO.Path]::Combine($hp, 'Engine'); state = [IO.Path]::Combine($hp, 'State') }
}

# Lines that lock the folder in $dir (and everything under it) to Administrators + SYSTEM (full)
# and Users (read). A fresh, protected ACL with Administrators as owner, so nothing another
# program set up in advance (an extra allow rule, or owning the folder) survives.
function Get-LockedFolderLines {
    return @(
        'function Stop-IfLink($Items) { if (@($Items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw ''The folder for the toolkit''''s protected files is, or contains, a link to another place. Nothing was set up. Delete that link, then try again.'' } }',
        'Stop-IfLink (Get-Item -LiteralPath $dir -Force)',
        '$lockAcl = New-Object Security.AccessControl.DirectorySecurity',
        '$lockAcl.SetAccessRuleProtection($true, $false)',
        'foreach ($r in @(@(''S-1-5-32-544'', ''FullControl''), @(''S-1-5-18'', ''FullControl''), @(''S-1-5-32-545'', ''ReadAndExecute''))) { $lockAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]), $r[1], ''ContainerInherit, ObjectInherit'', ''None'', ''Allow''))) }',
        '$lockAcl.SetOwner((New-Object Security.Principal.SecurityIdentifier ''S-1-5-32-544''))',
        'Set-Acl -LiteralPath $dir -AclObject $lockAcl',
        'Stop-IfLink (@(Get-Item -LiteralPath $dir -Force) + @(Get-ChildItem -LiteralPath $dir -Recurse -Force))',
        'icacls.exe $dir /setowner ''*S-1-5-32-544'' /T /C /Q | Out-Null',
        'if (Get-ChildItem -LiteralPath $dir -Force) { icacls.exe (Join-Path $dir ''*'') /reset /T /C /Q | Out-Null }'
    )
}

# Elevated setup script, run through Verified Run. $Paths: hashtable with documents, desktop,
# engineDir, programData, requestDir, configDir, stateFile, userSid, userId, system32 and
# sourceHashes (file name -> SHA256 of the engine copy the owner is installing).
function Get-HoneypotSetupScript($Paths) {
    $files = @(Get-HoneypotDecoyFiles $Paths.documents $Paths.desktop ([string]$Paths.userProfile) @($Paths.syncRoots))
    $queries = Get-HoneypotEventQuery -FilePaths @($files | ForEach-Object { $_.path }) -UserSid $Paths.userSid
    $conhost = [IO.Path]::Combine($Paths.system32, 'conhost.exe')
    $psExe = [IO.Path]::Combine($Paths.system32, 'WindowsPowerShell\v1.0\powershell.exe')
    $hh = Get-HoneypotHome $Paths.programData
    $alertPs1 = [IO.Path]::Combine($hh.engine, 'Honeypot Alert.ps1')
    $dirArgs = "-StateDir `"$($hh.state)`" -RequestDir `"$($Paths.requestDir)`" -ConfigDir `"$($Paths.configDir)`""
    $alertArgs = "--headless `"$psExe`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$alertPs1`" -RecordId `$(RecordId) $dirArgs"
    $undoArgs = "--headless `"$psExe`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$alertPs1`" -Undo $dirArgs"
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
    $L += '# 0. A locked copy of the alert script. Its task runs with your admin rights, so it must never'
    $L += '#    run a file that other programs can change. The copy is checked against what you clicked.'
    $L += "`$dir = $(Format-PsQuoted $hh.root)"
    $L += "New-Item -ItemType Directory -Path `$dir, $(Format-PsQuoted $hh.engine), $(Format-PsQuoted $hh.state) -Force | Out-Null"
    $L += Get-LockedFolderLines
    foreach ($name in $script:HoneypotCopiedFiles) {
        $sha = [string]$Paths.sourceHashes[$name]
        if ($sha -notmatch '^[0-9A-Fa-f]{64}$') { throw "Missing hash for $name" }
        $src = [IO.Path]::Combine($Paths.engineDir, $name); $dst = [IO.Path]::Combine($hh.engine, $name)
        $L += "Copy-Item -LiteralPath $(Format-PsQuoted $src) -Destination $(Format-PsQuoted $dst) -Force"
        $L += "if ((Get-FileHash -LiteralPath $(Format-PsQuoted $dst) -Algorithm SHA256).Hash -ne '$($sha.ToUpperInvariant())') { Remove-Item -LiteralPath $(Format-PsQuoted $dst) -Force; throw '$name changed after you clicked Set up. Nothing was armed: click Set up honeypots again.' }"
    }
    # Earlier versions kept alert history and blocks in the toolkit's Logs folder; bring them along.
    foreach ($old in 'honeypot alerts.jsonl', 'honeypot quarantine.json') {
        $from = [IO.Path]::Combine($Paths.requestDir, $old); $to = [IO.Path]::Combine($hh.state, $old)
        $L += "if ((Test-Path -LiteralPath $(Format-PsQuoted $from)) -and -not (Test-Path -LiteralPath $(Format-PsQuoted $to))) { Copy-Item -LiteralPath $(Format-PsQuoted $from) -Destination $(Format-PsQuoted $to) }"
    }
    $L += 'Write-Host ''Alert script installed in a folder only administrators can change.'' -ForegroundColor Green'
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
    $L += '    if (-not (Test-Path -LiteralPath $d.path)) { $rb = New-Object byte[] 12; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rb); [IO.File]::WriteAllText($d.path, $d.content.Replace(''{RANDOM}'', (-join ($rb | ForEach-Object { $_.ToString(''x2'') })))) }'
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
    $L += '$regOwn = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue'
    $L += 'if ((Test-Path -Path $regPath) -and $regOwn.ProxyPassword -ne ''decoy-not-a-real-password'') {'
    $L += '    Write-Host ''You already have a PuTTY session with the decoy name, so it was left alone and no registry decoy was placed.'' -ForegroundColor Yellow'
    $L += '} else {'
    $L += 'if (-not (Test-Path -Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }'
    $L += 'Set-ItemProperty -Path $regPath -Name HostName -Value ''prod-db-01.internal'' -Force'
    $L += 'Set-ItemProperty -Path $regPath -Name UserName -Value ''dbadmin'' -Force'
    $L += 'Set-ItemProperty -Path $regPath -Name ProxyPassword -Value ''decoy-not-a-real-password'' -Force'
    $L += '$racl = Get-Acl -Path $regPath -Audit'
    $L += '$racl.AddAuditRule((New-Object Security.AccessControl.RegistryAuditRule(''Everyone'', ''QueryValues'', ''None'', ''None'', ''Success'')))'
    $L += 'Set-Acl -Path $regPath -AclObject $racl'
    $L += '$state.registry = $regPath'
    $L += '}'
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
    $files = @(Get-HoneypotDecoyFiles $Paths.documents $Paths.desktop ([string]$Paths.userProfile) @($Paths.syncRoots))
    $L = @()
    $L += '# PC Security Toolkit - remove the honeypots'
    $L += "`$stateFile = $(Format-PsQuoted $Paths.stateFile)"
    $L += '$state = $null; try { $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json } catch {}'
    $L += "foreach (`$t in @('$script:HoneyTaskName', '$script:UndoTaskName')) { Unregister-ScheduledTask -TaskPath '$script:HoneyTaskFolder' -TaskName `$t -Confirm:`$false -ErrorAction SilentlyContinue }"
    $L += "Remove-LocalUser -Name '$script:DecoyAccount' -ErrorAction SilentlyContinue"
    $L += "Remove-Item -Path 'HKCU:\$script:DecoyRegistrySubkey' -Recurse -Force -ErrorAction SilentlyContinue"
    # Today's list, the places earlier versions used, and whatever setup recorded. A recorded path
    # is only deleted if the file still starts with the decoy header, so nothing real is ever removed.
    $all = @(@($files | ForEach-Object { $_.path }) + @(Get-HoneypotLegacyPaths $Paths.documents $Paths.desktop) | Sort-Object -Unique)
    foreach ($f in $all) { $L += "Remove-Item -LiteralPath $(Format-PsQuoted $f) -Force -ErrorAction SilentlyContinue" }
    $L += 'if ($state -and $state.files) { foreach ($f in @($state.files)) { if ([string]$f -match ''^[A-Za-z]:\\'' -and (Test-Path -LiteralPath $f -PathType Leaf) -and ((Get-Content -LiteralPath $f -TotalCount 1) -like ''Decoy file placed by PC Security Toolkit*'')) { Remove-Item -LiteralPath $f -Force } } }'
    foreach ($folder in @($all | ForEach-Object { [IO.Path]::GetDirectoryName($_) } | Where-Object { $_ -match 'Old Backups \(do not delete\)$' } | Sort-Object -Unique)) {
        $L += "if ((Test-Path -LiteralPath $(Format-PsQuoted $folder)) -and -not (Get-ChildItem -LiteralPath $(Format-PsQuoted $folder) -Force)) { Remove-Item -LiteralPath $(Format-PsQuoted $folder) -Force }"
    }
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
    if ($Paths.programData) {
        # The script copies go; alert history and the block list stay so you can still see them.
        $hh = Get-HoneypotHome $Paths.programData
        $L += "Remove-Item -LiteralPath $(Format-PsQuoted $hh.engine) -Recurse -Force -ErrorAction SilentlyContinue"
    }
    $L += 'Write-Host ''Honeypots removed. Any blocks a honeypot made stay on: Undo them before removing, or use Recovery Mode.'' -ForegroundColor Green'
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

# Chinese- and Russian-made model families are never picked (the owner's choice). Shared matcher in Phone Home Policy.ps1.
. ([IO.Path]::Combine($PSScriptRoot, 'Phone Home Policy.ps1'))
function Test-ChineseModelName([string]$Name) { return (Test-BlockedModelId $Name) }

# Pick a local chat model for alert review: never embedding models, never Chinese- or Russian-made models.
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
