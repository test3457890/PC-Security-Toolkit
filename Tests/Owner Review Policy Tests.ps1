$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# Pure disposal decision and synthetic current-user browser metadata. No real browser data.
. (Join-Path $root 'Engine/Owner Disposal Policy.ps1')
$evidence = @{}
foreach ($field in @('ownedScope','regularFile','localFixed','safePath','singleLink','noAlternateStreams','safeAttributes','exclusiveAccess','ntfs','verifiedHdd')) { $evidence[$field] = $true }
$good = Get-DisposalDecision $evidence
if (-not $good.eligibleForHddMethodReview -or $good.eraseEnabled) { throw 'Eligibility never enables erase.' }
foreach ($field in @($evidence.Keys)) {
    $evidence[$field] = $false
    $bad = Get-DisposalDecision $evidence
    if ($bad.eligibleForHddMethodReview -or $bad.eraseEnabled -or $field -notin $bad.blockedBy) { throw "Disposal did not block $field" }
    $evidence[$field] = $true
}
Write-Output 'PASS: owner disposal policy fixture.'
