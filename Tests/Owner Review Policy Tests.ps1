$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# Pure disposal decision and synthetic current-user browser metadata. No real browser data.
. (Join-Path $root 'Engine/Owner Disposal Policy.ps1')
$evidence = @{}
foreach ($field in @('ownedScope','notProtected','regularFile','localFixed','safePath','singleLink','noAlternateStreams','safeAttributes','exclusiveAccess','ntfs','verifiedHdd')) { $evidence[$field] = $true }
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

# Defender scan outcomes: only exit code 0 is reported as clean; everything unknown is a failure.
Assert-True ((Get-DefenderScanOutcome -TimedOut $false -ExitCode 0).state -eq 'no_detections_reported') 'Exit 0 should be no detections.'
Assert-True ((Get-DefenderScanOutcome -TimedOut $false -ExitCode 2).clean -eq $false) 'Exit 2 should be detections.'
foreach ($code in @(1, 3, 5, -1, $null)) {
    $o = Get-DefenderScanOutcome -TimedOut $false -ExitCode $code
    Assert-True ($o.state -eq 'failed' -and $null -eq $o.clean) "Exit $code must be failed, not clean."
}
$t = Get-DefenderScanOutcome -TimedOut $true -ExitCode 0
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

# Lab isolation grading.
$ready = @{ Name = 'Lab'; ConnectedAdapters = 0; GuestServiceInterface = $false; AutomaticStart = 'Nothing'; EnhancedSession = $false; CheckpointCount = 1 }
Assert-True (Get-LabIsolationAssessment $ready).ready 'Isolated VM with checkpoint should be ready.'
$private = $ready.Clone(); $private.ConnectedAdapters = 1; $private.SwitchTypes = @('Private')
Assert-True (Get-LabIsolationAssessment $private).ready 'Private lab switch is allowed with a note.'
foreach ($change in @(
    @{ ConnectedAdapters = 1; SwitchTypes = @('External') },
    @{ ConnectedAdapters = $null },
    @{ GuestServiceInterface = $true },
    @{ GuestServiceInterface = $null },
    @{ AutomaticStart = 'StartIfRunning' },
    @{ EnhancedSession = $null },
    @{ CheckpointCount = 0 })) {
    $vm = $ready.Clone(); foreach ($k in $change.Keys) { $vm[$k] = $change[$k] }
    Assert-True (-not (Get-LabIsolationAssessment $vm).ready) ("VM should not be ready: " + ($change.Keys -join ','))
}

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
Write-Output 'PASS: owner review policy fixtures (Defender outcomes, storage capability, protected paths, lab isolation, hash lookup, vendor signers).'
