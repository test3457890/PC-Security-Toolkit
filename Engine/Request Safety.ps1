# Request Safety.ps1 - small checks the local server uses for requests, saved files and snapshots.
# No network, no registry, no changes outside the file path it is given.
# Tested with fake data by Tests\Request Safety Tests.ps1.

# Owner routes that only read, so a plain GET may use them. Everything else needs POST.
$script:OwnerReadRoutes = @(
    '/api/session', '/api/settings', '/api/scan', '/api/cache-sizes', '/api/logs', '/api/my-scripts', '/api/ai-settings',
    '/api/mobile-scan', '/api/hack-check-result', '/api/honeypots', '/api/phone-home', '/api/bloatware', '/api/vpn-status',
    '/api/wifi-devices', '/api/bluetooth-devices', '/api/family-status', '/api/recovery-list'
)
function Test-OwnerMethod([string]$Path, [string]$Method) {
    if ($Method -ceq 'POST') { return $true }
    return ($Method -ceq 'GET' -and $script:OwnerReadRoutes -ccontains $Path)
}

# The ways a private value can appear in text: as typed, inside JSON from a browser, and inside
# JSON from Windows PowerShell 5.1, which also writes ' & < > as \u codes. Longest first.
function Get-RedactionForms([string]$Value) {
    if (-not $Value) { return @() }
    $json = $Value.Replace('\', '\\').Replace('"', '\"')
    $ps = $json.Replace("'", '\u0027').Replace('&', '\u0026').Replace('<', '\u003c').Replace('>', '\u003e')
    return @($Value, $json, $ps | Select-Object -Unique | Sort-Object Length -Descending)
}

# Writes the whole new file first and then swaps it in, so a full disk or a pulled USB stick
# cannot leave half a file behind. Throws when the file could not be saved.
function Write-TextFileSafely([string]$Path, [string]$Text) {
    $tmp = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
        [IO.File]::WriteAllText($tmp, $Text, (New-Object Text.UTF8Encoding($true)))
        if ([IO.File]::Exists($Path)) {
            # Some USB file systems cannot swap files, so copy over the old one there.
            try { [IO.File]::Replace($tmp, $Path, [NullString]::Value) } catch { [IO.File]::Copy($tmp, $Path, $true) }
        } else { [IO.File]::Move($tmp, $Path) }
    } catch {
        throw "$([IO.Path]::GetFileName($Path)) could not be saved. Check free space and that the drive is not write-protected."
    } finally { try { [IO.File]::Delete($tmp) } catch {} }
}

# The Family Plan file holds the parent PIN. A file that exists but cannot be read must keep the
# plan locked; treating it as "no PIN" would open it.
function Get-FamilyFileState([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return @{ damaged = $false; config = $null } }
    $config = $null
    try { $config = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop } catch {}
    if ($config -isnot [System.Management.Automation.PSCustomObject]) { return @{ damaged = $true; config = $null } }
    return @{ damaged = $false; config = $config }
}
# '' when the plan may be changed, else the reason it may not.
function Get-FamilyRefusal($State, [bool]$Unlocked) {
    if ($State.damaged) { return 'The Family Plan file (Config\family settings.json) is damaged, so the plan stays locked and nothing was changed. Put back a good copy, or delete that file to start again.' }
    if ($State.config -and $State.config.pinHash -and -not $Unlocked) { return 'Enter the parent PIN first.' }
    return ''
}

# A snapshot only counts when its file is there and can be read back.
function Test-SnapshotFile([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try { return ([IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop).Format -eq 'PC Security Toolkit snapshot' } catch { return $false }
}
# Start of every elevated change: save a snapshot and stop if that did not work.
# Both arguments are already quoted PowerShell strings.
function Get-SnapshotFirstScript([string]$QuotedRecoveryPath, [string]$QuotedLabel) {
    return (@(
        "`$toolkitRecovery = $QuotedRecoveryPath",
        "Write-Host 'Saving a recovery snapshot first (you can undo this in Recovery Mode)...' -ForegroundColor Cyan",
        '$toolkitSnapshotOk = $false',
        'try {',
        "    `$toolkitSnapshot = [string](& `$toolkitRecovery -Mode Snapshot -Label $QuotedLabel -Quiet | Select-Object -Last 1)",
        "    `$toolkitSnapshotOk = ([IO.File]::ReadAllText(`$toolkitSnapshot) | ConvertFrom-Json -ErrorAction Stop).Format -eq 'PC Security Toolkit snapshot'",
        '} catch { Write-Host $_.Exception.Message -ForegroundColor Red }',
        'if (-not $toolkitSnapshotOk) {',
        "    Write-Host 'The recovery snapshot could not be saved, so nothing was changed. Check free space on the toolkit drive, then try again.' -ForegroundColor Red",
        '    Stop-Transcript | Out-Null',
        '    return',
        '}') -join "`r`n") + "`r`n`r`n"
}
