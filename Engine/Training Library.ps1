<#
  Training Library.ps1 - pure, read-only defensive training helpers (PowerShell 5.1 compatible).
  Uses fabricated local scenarios only. Never scans networks, changes OS settings,
  touches protected services, or enables recovery actions.
#>

$script:TrainingWatermark = 'TRAINING LAB EXERCISE -- FABRICATED SCAN DATA (NO HOST SCAN PERFORMED)'
$script:IpCountryLimitation = 'A network owner or country lookup never identifies a specific person.'

function Get-TrainingScenarioCatalog {
    return @(
        [pscustomobject]@{
            Id = 'mesh-wifi-false-positive'
            Title = 'Mesh Wi-Fi access point roaming'
            NetworkLabel = 'Home'
            SeverityShown = 'Info'
            ExpectedClassification = 'likely_benign'
            ExpectedAction = 'mark_this_was_me'
            ObservedFacts = @(
                "Saved network name 'HomeNet-Example' connected to a new BSSID with the same WPA2/WPA3 security mode.",
                'Vendor prefix matches the household mesh router brand recorded during setup.'
            )
            Hypotheses = @(
                'Device roamed to a second mesh satellite or extender node.'
            )
            FalsePositiveChecks = @(
                'Mesh Wi-Fi and extenders share one network name across different access points.'
            )
        },
        [pscustomobject]@{
            Id = 'vpn-dns-context'
            Title = 'DNS resolver changed after starting a VPN'
            NetworkLabel = 'School/Work'
            SeverityShown = 'Info'
            ExpectedClassification = 'likely_benign'
            ExpectedAction = 'document_and_monitor'
            ObservedFacts = @(
                'System DNS resolver changed to synthetic tunnel address 198.51.100.53 right after VPN connected.',
                'Network is labeled School/Work; device scanning and network bait are disabled.'
            )
            Hypotheses = @(
                'Expected DNS change caused by a user-started VPN.'
            )
            FalsePositiveChecks = @(
                'VPNs routinely change DNS resolvers; that alone is not an alert.',
                $script:IpCountryLimitation
            )
        },
        [pscustomobject]@{
            Id = 'public-wifi-dual-warning'
            Title = 'Two related weak signals on Public Wi-Fi'
            NetworkLabel = 'Public'
            SeverityShown = 'High'
            ExpectedClassification = 'needs_caution'
            ExpectedAction = 'confirm_defend_option'
            ObservedFacts = @(
                'Unlabelled network (treated as Public) matched a saved name with open security.',
                'Gateway MAC changed twice alongside an unexpected TLS certificate prompt (test IP 203.0.113.42).'
            )
            Hypotheses = @(
                'Possible captive-portal swap or interception attempt; identity cannot be inferred from IP alone.'
            )
            FalsePositiveChecks = @(
                'Ask venue staff about maintenance or captive portals.',
                $script:IpCountryLimitation
            )
        },
        [pscustomobject]@{
            Id = 'home-file-bait-alert'
            Title = 'Local decoy file touched on Home PC'
            NetworkLabel = 'Home'
            SeverityShown = 'High'
            ExpectedClassification = 'escalate_review'
            ExpectedAction = 'save_evidence_and_review'
            ObservedFacts = @(
                'Synthetic non-real decoy file outside OneDrive recorded a read event.',
                'Process is not Windows Search indexer, Defender, OneDrive, or backup.'
            )
            Hypotheses = @(
                'An unrecognized program or user-run script touched the decoy folder.'
            )
            FalsePositiveChecks = @(
                'Confirm no manual inspection or archiving was running.',
                'Verify known Windows readers are excluded.'
            )
        }
    )
}

function Test-TrainingAnswer {
    param(
        [Parameter(Mandatory = $true)][string]$ScenarioId,
        [Parameter(Mandatory = $true)][string]$Classification,
        [Parameter(Mandatory = $true)][string]$Action
    )
    $match = Get-TrainingScenarioCatalog | Where-Object { $_.Id -eq $ScenarioId } | Select-Object -First 1
    if (-not $match) { throw "Unknown training scenario: $ScenarioId" }
    $classOk = ($Classification -eq $match.ExpectedClassification)
    $actionOk = ($Action -eq $match.ExpectedAction)
    return [pscustomobject]@{
        ScenarioId = $ScenarioId
        Watermark = $script:TrainingWatermark
        ClassificationMatch = $classOk
        ActionMatch = $actionOk
        Passed = ($classOk -and $actionOk)
        HostScanPerformed = $false
        RecoveryEnabled = $false
    }
}

function Format-TrainingReportText {
    param(
        [Parameter(Mandatory = $true)][string]$ScenarioId,
        [string]$LearnerNotes = ''
    )
    $s = Get-TrainingScenarioCatalog | Where-Object { $_.Id -eq $ScenarioId } | Select-Object -First 1
    if (-not $s) { throw "Unknown training scenario: $ScenarioId" }
    $lines = @(
        $script:TrainingWatermark,
        "Scenario: $($s.Id) ($($s.Title))",
        "Network label: $($s.NetworkLabel) | Severity shown: $($s.SeverityShown)",
        'Host scan performed: false | Recovery enabled: false',
        'Observed Facts:'
    )
    foreach ($f in $s.ObservedFacts) { $lines += "- $f" }
    $lines += 'Hypotheses (Not Confirmed Facts):'
    foreach ($h in $s.Hypotheses) { $lines += "- $h" }
    $lines += 'False-Positive Checks:'
    foreach ($fp in $s.FalsePositiveChecks) { $lines += "- $fp" }
    $lines += "Note: $($script:IpCountryLimitation)"
    $lines += 'Learner Notes:'
    if ($LearnerNotes) { $lines += $LearnerNotes } else { $lines += '(none)' }
    return ($lines -join "`n")
}
