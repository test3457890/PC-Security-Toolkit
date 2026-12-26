# Training Mode Tests.ps1 - pure fake-data tests for Engine\Training Library.ps1.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Training Mode Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Training Library.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== Training scenario catalog ==' -ForegroundColor Cyan
$catalog = @(Get-TrainingScenarioCatalog)
Assert ($catalog.Count -eq 4) 'four fabricated scenarios present'
Assert ((@($catalog | Where-Object { $_.NetworkLabel -eq 'School/Work' })).Count -eq 1) 'school/work context included'

Write-Host '== Training answer evaluation ==' -ForegroundColor Cyan
$ok = Test-TrainingAnswer -ScenarioId 'mesh-wifi-false-positive' -Classification 'likely_benign' -Action 'mark_this_was_me'
Assert ($ok.Passed -and -not $ok.HostScanPerformed -and -not $ok.RecoveryEnabled) 'mesh roaming answer passes safely'
$bad = Test-TrainingAnswer -ScenarioId 'public-wifi-dual-warning' -Classification 'likely_benign' -Action 'mark_this_was_me'
Assert (-not $bad.Passed -and -not $bad.ClassificationMatch -and -not $bad.ActionMatch) 'public wifi dual signal rejects dismissal'

Write-Host '== Training report formatting ==' -ForegroundColor Cyan
$text = Format-TrainingReportText -ScenarioId 'home-file-bait-alert' -LearnerNotes 'Verify local hashes first.'
Assert ($text -match 'FABRICATED SCAN DATA') 'report watermark present'
Assert ($text -match 'Observed Facts:' -and $text -match 'Hypotheses') 'facts and hypotheses separated'
Assert ($text -match 'never identifies a specific person') 'IP/country disclaimer included'

if ($script:Failures -gt 0) {
    Write-Host "FAILED: $($script:Failures)" -ForegroundColor Red
    exit 1
}
Write-Host 'ALL TRAINING MODE TESTS PASSED' -ForegroundColor Green
exit 0
