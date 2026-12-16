$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# Pure disposal decision and synthetic current-user browser metadata. No real browser data.
. (Join-Path $root 'Engine/Owner Disposal Policy.ps1')
$evidence = @{}
foreach ($field in @('canonicalPath','ownedScope','notProtected','regularFile','localFixed','safePath','singleLink','noAlternateStreams','safeAttributes','exclusiveAccess','ntfs','verifiedHdd')) { $evidence[$field] = $true }
$good = Get-DisposalDecision $evidence
if (-not $good.eligibleForHddMethodReview -or $good.eraseEnabled) { throw 'Eligibility never enables erase.' }
foreach ($field in @($evidence.Keys)) {
    $evidence[$field] = $false
    $bad = Get-DisposalDecision $evidence
    if ($bad.eligibleForHddMethodReview -or $bad.eraseEnabled -or $field -notin $bad.blockedBy) { throw "Disposal did not block $field" }
    $evidence[$field] = $true
}
Write-Output 'PASS: owner disposal policy fixture.'

# Pure Owner Security Review decisions with synthetic observations only.
. (Join-Path $root 'Engine/Owner Review Policy.ps1')
function Assert-True($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }

# Defender scan outcomes: exit code and MpCmdRun output must agree; everything else is failed.
$clean = "Scan starting...`nScan finished.`nScanning C:\x\Cache found no threats."
$found = "Scan starting...`nScan finished.`nScanning C:\x\Cache found 1 threats.`n<===LIST OF DETECTED THREATS===>`nThreat                  : Virus:DOS/EICAR_Test_File`nResources               : 1 total"
Assert-True ((Get-DefenderScanOutcome -TimedOut $false -ExitCode 0 -Output $clean).state -eq 'no_detections_reported') 'Exit 0 + no threats is clean.'
$d = Get-DefenderScanOutcome -TimedOut $false -ExitCode 2 -Output $found
Assert-True ($d.state -eq 'detections_reported' -and $d.clean -eq $false -and $d.threats[0] -eq 'Virus:DOS/EICAR_Test_File') 'Exit 2 + threat list is a detection with its name.'
# No usable evidence either way: incomplete, never clean, never a detection.
foreach ($case in @(
    @(2, ''),                                                   # exit 2, no evidence
    @(2, 'CmdTool: Failed with hr = 0x80508023. Check C:\x'),     # exit 2 used for an error
    @(0, ''),                                                   # exit 0 without confirmation
    @(1, ''), @(-2147024891, ''), @($null, ''), @('0', ''), @($null, $clean), @('0', $clean))) {
    $o = Get-DefenderScanOutcome -TimedOut $false -ExitCode $case[0] -Output $case[1]
    Assert-True ($o.state -eq 'incomplete' -and $null -eq $o.clean -and $o.threats.Count -eq 0) "Exit $($case[0]) with output '$($case[1])' must be incomplete."
}
# Contradictory error / no-threat / detection signals: ambiguous, never clean, never confirmed.
$err = "`nCmdTool: Failed with hr = 0x80070005"
foreach ($case in @(
    @(2, $clean),                                               # exit 2 but "found no threats"
    @(0, $found),                                               # exit 0 but a detection list
    @(0, ($clean + $err)),                                      # "no threats" plus an error
    @(2, ($found + $err)),                                      # detection plus an error
    @(2, ($found + "`nScanning C:\y found no threats.")),        # detection plus "no threats"
    @(2, ($found + "`nScan was interrupted.")),                 # detection plus interruption
    @(2, "Scanning C:\x found 2 threats."),                     # count but no threat list
    @(2, "Scanning C:\x found 1 threats.`n<===LIST OF DETECTED THREATS===>`nThreat : A`nThreat : B"), # list longer than count
    @(1, $clean), @(3, $found), @($null, $found), @('2', $found))) {
    $o = Get-DefenderScanOutcome -TimedOut $false -ExitCode $case[0] -Output $case[1]
    Assert-True ($o.state -eq 'ambiguous' -and $null -eq $o.clean -and $o.threats.Count -eq 0) "Exit $($case[0]) with output '$($case[1])' must be ambiguous, got $($o.state)."
    Assert-True ($o.message -match 'NOT clean' -and $o.message -match 'NOT a confirmed detection') 'Ambiguous message must say neither clean nor confirmed.'
}
$pathFound = $found + "`nfile                    : C:\x\Cache\error\cancelled\eicar.com"
Assert-True ((Get-DefenderScanOutcome -TimedOut $false -ExitCode 2 -Output $pathFound).state -eq 'detections_reported') 'Words like error in a path are not error markers.'
Assert-True ((Get-DefenderScanOutcome -TimedOut $false -ExitCode 0 -Output "Scanning C:\error\x found no threats.").state -eq 'no_detections_reported') 'A path named error stays clean when Defender agrees.'
$amb = Get-DefenderScanOutcome -TimedOut $false -ExitCode 2 -Output ($found + $err)
Assert-True ($amb.possibleThreats -contains 'Virus:DOS/EICAR_Test_File') 'Ambiguous result keeps threat names only as possible threats.'
$t = Get-DefenderScanOutcome -TimedOut $true -ExitCode 0 -Output $clean
Assert-True ($t.state -eq 'timed_out' -and $null -eq $t.clean) 'Timeout must never be clean.'

# Storage capability: only verified internal HDDs are overwrite candidates, and still disabled.
Assert-True ((Get-DisposalCapability 'HDD' 'SATA').fileOverwrite -eq 'candidate_disabled') 'SATA HDD should be a disabled candidate.'
Assert-True ((Get-DisposalCapability 'HDD' 'USB').fileOverwrite -eq 'unsupported') 'USB-bridged HDD is unverified.'
Assert-True ((Get-DisposalCapability 'SSD' 'NVMe').fileOverwrite -eq 'not_effective') 'SSD overwrite must be reported as not effective.'
Assert-True ((Get-DisposalCapability 'Unspecified' 'SAS').fileOverwrite -eq 'unsupported') 'Unknown media must be unsupported.'
Assert-True ((Get-DisposalCapability 'SSD' 'NVMe').limits -match 'wear') 'SSD disclosure must explain wear levelling.'

# Protected paths are never offered even inside personal folders.
$tk = 'C:\Users\Owner\Downloads\PC Security Toolkit'
$cases = @{
    'C:\Users\Owner\Downloads\PC Security Toolkit\Engine\Recovery.ps1' = 'toolkit_file'
    'C:\Users\Owner\Documents\desktop.ini' = 'system_profile_file'
    'C:\Users\Owner\Documents\repo\.git\config' = 'version_control_data'
    'C:\Users\Owner\OneDrive\Documents\tax.pdf' = 'cloud_synced_copy_likely'
    'C:\Users\Owner\OneDrive - Contoso\Desktop\a.txt' = 'cloud_synced_copy_likely'
    'C:\Users\Owner\Documents\Outlook Files\mail.pst' = 'container_or_backup_file'
}
foreach ($path in $cases.Keys) {
    $r = Test-DisposalProtectedPath -FullPath $path -ToolkitRoot $tk
    Assert-True ($r.protected -and $cases[$path] -in $r.reasons) "Expected $($cases[$path]) for $path"
}
Assert-True (-not (Test-DisposalProtectedPath -FullPath 'C:\Users\Owner\Downloads\old invoice.pdf' -ToolkitRoot $tk).protected) 'Ordinary personal file should not be protected.'
Assert-True (-not (Test-DisposalProtectedPath -FullPath 'C:\Users\Owner\Downloads\PC Security Toolkit Notes.txt' -ToolkitRoot $tk).protected) 'Sibling name prefix must not match toolkit root.'

# Custom cloud-sync roots (OneDrive account folders, Dropbox info.json, etc.) are honoured.
$custom = Test-DisposalProtectedPath -FullPath 'D:\Work Files\Reports\q3.xlsx' -ToolkitRoot $tk -CloudRoots @('D:\Work Files')
Assert-True ($custom.protected -and 'cloud_synced_copy_likely' -in $custom.reasons) 'A custom cloud root must be protected.'
Assert-True (-not (Test-DisposalProtectedPath -FullPath 'D:\Work Files Old\q3.xlsx' -ToolkitRoot $tk -CloudRoots @('D:\Work Files')).protected) 'A sibling of a cloud root must not match by prefix.'
Assert-True ((Test-DisposalProtectedPath -FullPath 'C:\Users\Owner\Dropbox (Personal)\a.txt' -ToolkitRoot $tk).protected) 'Dropbox team naming must be protected.'
Assert-True ((Get-DisposalCapability 'HDD' 'SATA').limits -match 'never claims every copy') 'Disposal must disclaim unrecoverability of every copy.'
Assert-True ((Get-DisposalCapability 'HDD' 'SATA').methods[0] -match 'Rev\. 2') 'HDD method text must cite NIST SP 800-88 Rev. 2.'

# Raw path syntax: anything Windows would reinterpret is refused before resolution.
$syntaxCases = @{
    'C:\Users\Owner\Documents\secret.txt.' = 'trailing_dot_or_space'
    'C:\Users\Owner\Documents\secret.txt ' = 'trailing_dot_or_space'
    'C:\Users\Owner\DOCUME~1\secret.txt' = 'possible_short_name'
    'C:\Users\Owner\Documents\..\..\Public\a.txt' = 'relative_segment'
    '\\?\C:\Users\Owner\Documents\a.txt' = 'network_or_device_path'
    '\\server\share\a.txt' = 'network_or_device_path'
    '//server/share/a.txt' = 'network_or_device_path'
    'C:\Users\Owner\Documents\a.txt:hidden' = 'alternate_stream_syntax'
    'Documents\a.txt' = 'not_absolute_local'
    'C:a.txt' = 'not_absolute_local'
    'C:\Users\Owner\Documents\a*.txt' = 'invalid_characters'
}
foreach ($raw in $syntaxCases.Keys) {
    $issues = @(Test-DisposalPathSyntax $raw)
    Assert-True ($syntaxCases[$raw] -in $issues) "Expected $($syntaxCases[$raw]) for '$raw' (got: $($issues -join ','))"
}
Assert-True (@(Test-DisposalPathSyntax 'C:\Users\Owner\Documents\old invoice (2).pdf').Count -eq 0) 'A normal path must pass syntax checks.'
Assert-True (@(Test-DisposalPathSyntax 'C:\Users\Owner\Documents\v1.2 notes.txt').Count -eq 0) 'Dots inside names are fine.'

# Lab isolation grading: fail closed, checkpoint necessary but never sufficient.
$ready = @{ Name = 'Lab'; ConnectedAdapters = 0; GuestServiceInterface = $false; AutomaticStart = 'Nothing'; EnhancedSession = $false; SharedDevices = @(); SharedDeviceChecks = @('disk', 'optical', 'assigned'); CheckpointCount = 1 }
$r = Get-LabIsolationAssessment $ready
Assert-True $r.meetsMinimum 'Isolated VM with checkpoint should meet the preliminary minimum.'
# Always preliminary: never verified isolated, checkpoint contents never assumed clean.
Assert-True ($r.assessment -ceq 'preliminary' -and $r.verifiedIsolated -eq $false -and $r.checkpointVerified -eq $false) 'Lab assessment must stay preliminary.'
Assert-True (-not $r.ContainsKey('ready')) 'No "ready" verdict is returned.'
Assert-True (@($r.notes | Where-Object { $_ -match 'not verified' -and $_ -match 'checkpoint' }).Count -ge 1) 'Checkpoint contents are reported as unverified.'
Assert-True (@($r.notes | Where-Object { $_ -match 'Preliminary' -and $_ -match 'does not prove' }).Count -eq 1) 'Preliminary limitation note is always present.'
$private = $ready.Clone(); $private.ConnectedAdapters = 1; $private.SwitchTypes = @('Private')
$p = Get-LabIsolationAssessment $private
Assert-True (-not $p.meetsMinimum -and @($p.issues | Where-Object { $_ -match 'Private switch is not proof of isolation' }).Count -eq 1) 'A Private switch is not treated as isolation.'
$failed = Get-LabIsolationAssessment @{ Name = 'Lab' }
Assert-True ($failed.assessment -ceq 'preliminary' -and $failed.verifiedIsolated -eq $false) 'Failed assessments are also preliminary.'
$onlyCheckpoint = @{ Name = 'Lab'; CheckpointCount = 3 }
Assert-True (-not (Get-LabIsolationAssessment $onlyCheckpoint).meetsMinimum) 'A checkpoint alone must never qualify.'
Assert-True ((Get-LabIsolationAssessment $onlyCheckpoint).issues.Count -ge 4) 'Every unknown setting is reported.'
foreach ($change in @(
    @{ ConnectedAdapters = 1; SwitchTypes = @('External') },
    @{ ConnectedAdapters = 1; SwitchTypes = @('Internal') },
    @{ ConnectedAdapters = 2; SwitchTypes = @('Private') },
    @{ ConnectedAdapters = 1; SwitchTypes = @('Unknown') },
    @{ ConnectedAdapters = 1; SwitchTypes = @('private') },
    @{ ConnectedAdapters = $null },
    @{ ConnectedAdapters = '0' },
    @{ ConnectedAdapters = -1 },
    @{ GuestServiceInterface = $true },
    @{ GuestServiceInterface = $null },
    @{ GuestServiceInterface = 'False' },
    @{ AutomaticStart = 'StartIfRunning' },
    @{ AutomaticStart = $null },
    @{ AutomaticStart = '' },
    @{ EnhancedSession = $null },
    @{ EnhancedSession = $true },
    @{ SharedDevices = @('pass-through disk') },
    @{ SharedDevices = @('disk passthrough unknown') },
    @{ SharedDevices = @('assigned devices unknown') },
    @{ SharedDevices = $null },
    @{ SharedDeviceChecks = @('disk', 'optical') },
    @{ SharedDeviceChecks = @() },
    @{ SharedDeviceChecks = $null },
    @{ CheckpointCount = 0 },
    @{ CheckpointCount = $null })) {
    $vm = $ready.Clone(); foreach ($k in $change.Keys) { $vm[$k] = $change[$k] }
    Assert-True (-not (Get-LabIsolationAssessment $vm).meetsMinimum) ("VM should not qualify: " + (($change.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ','))
}

# Shared-device information that is missing entirely (key absent) is unknown, not a pass.
foreach ($drop in @('SharedDevices', 'SharedDeviceChecks')) {
    $vm = $ready.Clone(); $vm.Remove($drop)
    $a = Get-LabIsolationAssessment $vm
    Assert-True (-not $a.meetsMinimum -and @($a.issues | Where-Object { $_ -match 'unavailable or incomplete' }).Count -eq 1) "Missing $drop must be reported as unknown."
}
$unk = $ready.Clone(); $unk.SharedDevices = @('assigned devices unknown')
Assert-True (@((Get-LabIsolationAssessment $unk).issues | Where-Object { $_ -match 'could not be read' -and $_ -match 'assigned devices unknown' }).Count -eq 1) 'Unreadable category is named as unknown.'
Assert-True ((Get-LabIsolationAssessment (Get-AnalysisVmPlanExpectedState)).meetsMinimum) 'The plan''s expected state still meets the preliminary minimum.'

# Code-signing EKU: required, never assumed from a missing extension.
. (Join-Path $root 'Engine/Vendor Verification.ps1')
Assert-True (Test-CodeSigningEku -EkuExtensionCount 1 -Oids @('1.3.6.1.5.5.7.3.3')) 'Code signing EKU accepted.'
Assert-True (Test-CodeSigningEku -EkuExtensionCount 1 -Oids @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.3')) 'Code signing among other usages accepted.'
Assert-True (-not (Test-CodeSigningEku -EkuExtensionCount 0 -Oids @())) 'Certificate without an EKU extension refused.'
Assert-True (-not (Test-CodeSigningEku -EkuExtensionCount 1 -Oids @('1.3.6.1.5.5.7.3.1'))) 'Server-auth-only certificate refused.'
Assert-True (-not (Test-CodeSigningEku -EkuExtensionCount 1 -Oids @('2.5.29.37.0'))) 'anyExtendedKeyUsage alone is not code signing.'
Assert-True (-not (Test-CodeSigningEku -EkuExtensionCount 2 -Oids @('1.3.6.1.5.5.7.3.3'))) 'Duplicate EKU extensions refused.'
# Real certificate objects (synthetic, self-signed, in memory only; never installed).
$rsa = [Security.Cryptography.RSA]::Create(2048)
function New-TestCert([string[]]$Usages, [switch]$NoEku) {
    $req = New-Object Security.Cryptography.X509Certificates.CertificateRequest('CN=PCST EKU test, O=Microsoft Corporation', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    if (-not $NoEku) {
        $col = New-Object Security.Cryptography.OidCollection
        foreach ($u in $Usages) { [void]$col.Add((New-Object Security.Cryptography.Oid($u))) }
        $req.CertificateExtensions.Add((New-Object Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($col, $false)))
    }
    return $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddDays(1))
}
foreach ($case in @(@{ cert = (New-TestCert -NoEku); ok = $false }, @{ cert = (New-TestCert @('1.3.6.1.5.5.7.3.1')); ok = $false }, @{ cert = (New-TestCert @('1.3.6.1.5.5.7.3.3')); ok = $true })) {
    $state = Get-CertificateEkuState -Certificate $case.cert
    Assert-True ((Test-CodeSigningEku -EkuExtensionCount $state.count -Oids $state.oids) -eq $case.ok) ("EKU decision wrong for " + ($state.oids -join ',') + " (extensions: $($state.count))")
}
Assert-True ((Get-Content -LiteralPath (Join-Path $root 'Engine/Vendor Verification.ps1') -Raw) -notmatch '\$hasEku -and') 'The old "no EKU means any purpose" shortcut is gone.'

# Scheduled task definition: every field is compared with what the toolkit registers.
$exp = @{ Execute = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Arguments = @('-NoProfile -NonInteractive -File "C:\T\Engine\Owner Security Review.ps1" -Action ScheduledReview'); UserIds = @('PC\owner','S-1-5-21-1','owner'); Integrity = ('b' * 64) }
$obs = @{ TaskPath = '\'; ActionCount = 1; Execute = $exp.Execute; Arguments = $exp.Arguments[0]; WorkingDirectory = $null; UserId = 'owner'; LogonType = 'Interactive'; RunLevel = 'Limited'; TriggerCount = 1; TriggerKind = 'MSFT_TaskDailyTrigger'; DaysInterval = 7; Integrity = ('b' * 64) }
Assert-True ((Test-ReviewTaskDefinition -Observed $obs -Expected $exp).Count -eq 0) 'Matching task has no issues.'
$changes = @{
    task_path = @{ TaskPath = '\Microsoft\' }; action_count = @{ ActionCount = 2 }; action_executable = @{ Execute = 'C:\Temp\powershell.exe' }
    action_arguments = @{ Arguments = '-File C:\Temp\evil.ps1' }; action_working_directory = @{ WorkingDirectory = 'C:\Temp' }
    principal_user = @{ UserId = 'SYSTEM' }; principal_logon_type = @{ LogonType = 'Password' }; principal_run_level = @{ RunLevel = 'Highest' }
    trigger = @{ TriggerKind = 'MSFT_TaskLogonTrigger' }; trigger_interval = @{ DaysInterval = 2 }
    installation_changed_since_registration = @{ Integrity = ('c' * 64) }
}
foreach ($issue in $changes.Keys) {
    $o = $obs.Clone(); foreach ($k in $changes[$issue].Keys) { $o[$k] = $changes[$issue][$k] }
    Assert-True ((Test-ReviewTaskDefinition -Observed $o -Expected $exp) -contains $issue) "Task change not detected: $issue"
}
$noTag = $obs.Clone(); $noTag.Integrity = $null
Assert-True ((Test-ReviewTaskDefinition -Observed $noTag -Expected $exp) -contains 'installation_changed_since_registration') 'Missing integrity tag detected.'
$noExpected = $exp.Clone(); $noExpected.Integrity = $null; $o2 = $obs.Clone(); $o2.Integrity = $null
Assert-True ((Test-ReviewTaskDefinition -Observed $o2 -Expected $noExpected) -contains 'installation_changed_since_registration') 'Unreadable installation never matches.'
# Installation ACLs.
Assert-True ((Test-InstallAclRules -Rules @(@{ Sid = 'S-1-5-21-9'; Rights = 2032127; Type = 'Allow' }, @{ Sid = 'S-1-5-11'; Rights = 1179817; Type = 'Allow' })).Count -eq 0) 'Owner full control and Authenticated Users read/execute are fine.'
Assert-True ((Test-InstallAclRules -Rules @(@{ Sid = 'S-1-5-11'; Rights = 1245631; Type = 'Allow' })) -contains 'S-1-5-11') 'Authenticated Users Modify is flagged.'
Assert-True ((Test-InstallAclRules -Rules @(@{ Sid = 'S-1-1-0'; Rights = 2; Type = 'Allow' })) -contains 'S-1-1-0') 'Everyone WriteData is flagged.'
Assert-True ((Test-InstallAclRules -Rules @(@{ Sid = 'S-1-5-32-545'; Rights = 0x40000000; Type = 'Allow' })) -contains 'S-1-5-32-545') 'Users GenericWrite is flagged.'
Assert-True ((Test-InstallAclRules -Rules @(@{ Sid = 'S-1-1-0'; Rights = 2; Type = 'Deny' })).Count -eq 0) 'Deny rules are not grants.'
Assert-True ((Test-InstallAclRules -Ancestor -Rules @(@{ Sid = 'S-1-5-11'; Rights = 4; Type = 'Allow' })).Count -eq 0) 'C:\ style create-folder on an ancestor is fine.'
Assert-True ((Test-InstallAclRules -Ancestor -Rules @(@{ Sid = 'S-1-5-11'; Rights = 64; Type = 'Allow' })) -contains 'S-1-5-11') 'DeleteChild on an ancestor is flagged.'
# Allowlist mode: only SYSTEM, Administrators, TrustedInstaller and the current user may modify.
$trusted = Get-InstallTrustedSids @('S-1-5-21-9')
Assert-True ((Test-InstallAclRules -TrustedSids $trusted -Rules @(@{ Sid = 'S-1-5-21-9'; Rights = 2032127; Type = 'Allow' }, @{ Sid = 'S-1-5-18'; Rights = 2032127; Type = 'Allow' }, @{ Sid = 'S-1-5-32-544'; Rights = 2032127; Type = 'Allow' })).Count -eq 0) 'Trusted accounts may hold full control.'
Assert-True ((Test-InstallAclRules -TrustedSids $trusted -Rules @(@{ Sid = 'S-1-5-21-77'; Rights = 1245631; Type = 'Allow' })) -contains 'S-1-5-21-77') 'Another specific user with Modify is flagged.'
Assert-True ((Test-InstallAclRules -TrustedSids $trusted -Rules @(@{ Sid = 'S-1-5-21-77'; Rights = 1179817; Type = 'Allow' })).Count -eq 0) 'Another user with read/execute only is fine.'
Assert-True ((Test-InstallAclRules -TrustedSids $trusted -Rules @(@{ Sid = 'BADNAME\unresolved'; Rights = 2; Type = 'Allow' })) -contains 'BADNAME\unresolved') 'An unresolvable identity with write is flagged.'
Assert-True ((Test-InstallAclRules -TrustedSids $trusted -Rules @(@{ Sid = 'S-1-15-2-1'; Rights = 2; Type = 'Allow' })) -contains 'S-1-15-2-1') 'ALL APPLICATION PACKAGES write is flagged.'
Assert-True ((Test-InstallAclRules -TrustedSids $trusted -Ancestor -Rules @(@{ Sid = 'S-1-5-21-77'; Rights = 524288; Type = 'Allow' })) -contains 'S-1-5-21-77') 'TakeOwnership on an ancestor by another user is flagged.'
Assert-True (Test-InstallOwner 'S-1-5-21-9' $trusted) 'Current user may own the installation.'
Assert-True (Test-InstallOwner 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' $trusted) 'TrustedInstaller may own an ancestor.'
Assert-True (-not (Test-InstallOwner 'S-1-5-21-77' $trusted)) 'Another user may not own the installation.'
Assert-True (-not (Test-InstallOwner 'S-1-3-0' $trusted)) 'CREATOR OWNER is never an owner.'
Assert-True (-not (Test-InstallOwner 'S-1-3-4' $trusted)) 'OWNER RIGHTS is never an owner.'
Assert-True ((Test-InstallAclRules -TrustedSids $trusted -Rules @(@{ Sid = 'S-1-3-4'; Rights = 2032127; Type = 'Allow' })).Count -eq 0) 'OWNER RIGHTS follows the (separately checked) owner.'
Assert-True (-not (Test-InstallOwner '' $trusted)) 'Unknown owner is refused.'
# Task result meanings: only 0x0 is success.
Assert-True ((Get-TaskResultMeaning 0).ok -eq $true) '0x0 is success.'
Assert-True ($null -eq (Get-TaskResultMeaning 0x41303).ok) 'Not yet run is not success.'
foreach ($code in @(1, 0x80070005, 0x800710E0, -2147024891)) { Assert-True ((Get-TaskResultMeaning $code).ok -eq $false) "Code $code is failure." }

# Hash lookup URLs accept only a lowercase SHA-256 and never a path.
Assert-True ((Get-HashLookupUrl ('a' * 64)) -eq ('https://www.virustotal.com/gui/file/' + ('a' * 64))) 'Valid hash URL.'
foreach ($bad in @('', 'C:\x.exe', ('A' * 64), ('a' * 63), (('a' * 64) + '/../x'))) { Assert-True ($null -eq (Get-HashLookupUrl $bad)) "Rejected $bad" }

# Vendor signer subjects (Guest Policy holds the pure matcher used by the Owner server).
. (Join-Path $root 'Engine/Guest Policy.ps1')
Assert-True (Test-VendorSigner -Vendor 'HitmanPro' -Status 'Valid' -Subject 'CN=Sophos Ltd, O=Sophos Ltd, L=Abingdon, C=GB') 'Sophos-signed HitmanPro accepted.'
Assert-True (-not (Test-VendorSigner -Vendor 'HitmanPro' -Status 'NotSigned' -Subject 'CN=Sophos Ltd, O=Sophos Ltd')) 'Unsigned rejected.'
Assert-True (-not (Test-VendorSigner -Vendor 'HitmanPro' -Status 'Valid' -Subject 'CN=Evil, O=Sophos Ltd Fake Co')) 'Look-alike org rejected.'
Assert-True (Test-VendorSigner -Vendor 'Malwarebytes' -Status 'Valid' -Subject 'CN=Malwarebytes Inc, O=Malwarebytes Inc, C=US') 'Malwarebytes accepted.'
Assert-True (-not (Test-VendorSigner -Vendor 'Unknown' -Status 'Valid' -Subject 'O=Microsoft Corporation')) 'Unknown vendor rejected.'
foreach ($bad in @(
    'CN=Evil, O=Evil Corp, O=Sophos Ltd',
    'CN=Evil, O="Sophos Ltd, Fake"',
    'CN=Evil, OU=O=Sophos Ltd',
    'CN=O=Sophos Ltd',
    'CN=Evil, O=sophos ltd',
    'CN=Evil, O=Sophos Ltd\, Fake',
    'CN=Sophos Ltd')) {
    Assert-True (-not (Test-VendorSigner -Vendor 'HitmanPro' -Status 'Valid' -Subject $bad)) "Look-alike subject accepted: $bad"
}
Assert-True (Test-VendorSigner -Vendor 'HitmanPro' -Status 'Valid' -Subject "CN=Sophos Ltd`nO=Sophos Ltd`nL=Abingdon`nC=GB") 'Newline-decoded subject accepted.'
Assert-True (Test-VendorSigner -Vendor 'Malwarebytes' -Status 'Valid' -Subject 'CN="Malwarebytes Inc.", O="Malwarebytes Inc.", C=US') 'Quoted organization accepted.'
Assert-True (-not (Test-VendorSigner -Vendor 'HitmanPro' -Status 'valid' -Subject 'O=Sophos Ltd')) 'Status must be exactly Valid.'
foreach ($status in @('HashMismatch','NotSigned','UnknownError','NotTrusted','')) { Assert-True (-not (Test-VendorSigner -Vendor 'Microsoft' -Status $status -Subject 'O=Microsoft Corporation')) "Status $status rejected." }
$orgs = @(Get-CertificateOrganizations 'CN=A, O="Quote ""Inc""", C=US')
Assert-True ($orgs.Count -eq 1 -and $orgs[0] -eq 'Quote "Inc"') 'Doubled quotes unescaped.'

# Analysis cases: append-only events fold into the current state; bad events are ignored.
$case = [pscustomobject]@{ id = 'abc123def456'; title = 'Invoice attachment'; sha256 = ('a' * 64); sizeBytes = 10; time = '2026-12-01T00:00:00Z' }
$events = @(
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-02T00:00:00Z'; type = 'note'; text = 'Arrived by email.' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-04T00:00:00Z'; type = 'status'; status = 'closed' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-03T00:00:00Z'; type = 'status'; status = 'monitoring' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-03T01:00:00Z'; type = 'detection'; threatId = '2147519003'; threatName = 'Virus:DOS/EICAR_Test_File' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-03T02:00:00Z'; type = 'tool'; tool = 'Sigcheck'; text = 'Unsigned.' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-03T03:00:00Z'; type = 'lookup_authorized' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-05T00:00:00Z'; type = 'status'; status = 'deleted' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-05T00:00:00Z'; type = 'detection'; threatId = '1; rm'; threatName = 'x' },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-05T00:00:00Z'; type = 'note'; text = "bell`a" },
    [pscustomobject]@{ caseId = 'abc123def456'; time = '2026-12-05T00:00:00Z'; type = 'run_sample'; text = 'x' },
    [pscustomobject]@{ caseId = 'other'; time = '2026-12-05T00:00:00Z'; type = 'status'; status = 'open' })
$view = Merge-AnalysisCase -Case $case -Events $events
Assert-True ($view.status -eq 'closed') 'Latest valid status wins regardless of file order.'
Assert-True ($view.notes.Count -eq 1 -and $view.detections.Count -eq 1 -and $view.tools.Count -eq 1 -and $view.lookups.Count -eq 1) 'Valid events are folded.'
Assert-True ($view.ignored -eq 5) "Invalid, unknown and foreign events are ignored (got $($view.ignored))."
Assert-True ((Merge-AnalysisCase -Case $case).status -eq 'open') 'A new case is open.'
Assert-True ((Test-CaseEventText ('x' * 2001)) -eq 'too_long' -and (Test-CaseEventText '  ') -eq 'empty' -and -not (Test-CaseEventText "line one`r`nline two")) 'Case text validation.'
# Analysis VM plan: printed commands produce a VM that meets the minimum lab checks.
$plan = @(Get-AnalysisVmPlan)
Assert-True (($plan -join "`n") -match 'Remove-VMNetworkAdapter') 'Plan removes networking.'
Assert-True (($plan -join "`n") -match "Disable-VMIntegrationService .*'Guest Service Interface'") 'Plan disables host file copy.'
Assert-True (($plan -join "`n") -match 'AutomaticStartAction Nothing') 'Plan disables automatic start.'
Assert-True (($plan -join "`n") -match 'EnableEnhancedSessionMode \$false') 'Plan disables clipboard/device redirection.'
Assert-True (($plan -join "`n") -match 'Checkpoint-VM') 'Plan creates a clean checkpoint.'
Assert-True (-not (($plan -join "`n") -match 'Start-VM|Invoke-Command|Copy-VMFile|Add-VMNetworkAdapter|Connect-VMNetworkAdapter')) 'Plan never starts the VM, copies files or adds networking.'
Assert-True (Get-LabIsolationAssessment (Get-AnalysisVmPlanExpectedState)).meetsMinimum 'Expected plan state meets the lab minimum.'
$threw = $false; try { Get-AnalysisVmPlan -Name "x'; Remove-Item C:\ -Recurse #" } catch { $threw = $true }
Assert-True $threw 'VM name injection is refused.'
Write-Output 'PASS: owner review policy fixtures (Defender outcomes, storage capability, protected paths, lab isolation, hash lookup, vendor signers, analysis cases, VM plan).'
