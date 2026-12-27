<#
  Update Check.ps1 - asks before updating the installed toolkit (Master Build Plan, Phase 0).

  Run:  powershell -NoProfile -ExecutionPolicy Bypass -File "Engine\Update Check.ps1"
        add -LibraryOnly to load the pure functions only (tests do this).

  What it does, in order, and nothing else:
    1. Reads the latest GitHub Release of this project (one web request, nothing about you is sent).
    2. If it is newer than the installed version, ASKS you. No answer = no update.
    3. On yes: downloads the installer and SHA256SUMS.txt into a new empty temp folder, checks the
       installer's SHA-256 against that list (and its signature when signing is switched on),
       and only then starts it. Any mismatch: refuses and deletes the download.
  No automatic updates, no background service, no telemetry.
#>
param([switch]$LibraryOnly, [switch]$CheckOnly, [string]$InstallRecord = '', [string]$TrustedSignerThumbprint = '')

$script:UpdateRepo = 'test3457890/PC-Security-Toolkit'
$script:InstallerAssetName = 'PC Security Toolkit Setup.exe'
$script:SumsAssetName = 'SHA256SUMS.txt'

# ------------------------------------------------------------------------------ pure
# "v1.2.10" > "1.2.9"; pre-release "1.3.0-beta" < "1.3.0". Unknown or dev versions count as 0.0.0.
function ConvertTo-ToolkitVersion([string]$Text) {
    $t = ([string]$Text).Trim() -replace '^[vV]', ''
    $m = [regex]::Match($t, '^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$')
    if (-not $m.Success) { return @{ Ok = $false; Parts = @(0, 0, 0); Pre = 'unknown' } }
    $p = @(1, 2, 3 | ForEach-Object { if ($m.Groups[$_].Success) { [int]$m.Groups[$_].Value } else { 0 } })
    return @{ Ok = $true; Parts = $p; Pre = $m.Groups[4].Value }
}

function Compare-ToolkitVersion([string]$A, [string]$B) {
    $x = ConvertTo-ToolkitVersion $A; $y = ConvertTo-ToolkitVersion $B
    for ($i = 0; $i -lt 3; $i++) { if ($x.Parts[$i] -ne $y.Parts[$i]) { return [Math]::Sign($x.Parts[$i] - $y.Parts[$i]) } }
    if ($x.Pre -eq $y.Pre) { return 0 }
    if (-not $x.Pre) { return 1 }
    if (-not $y.Pre) { return -1 }
    return [Math]::Sign([string]::CompareOrdinal($x.Pre, $y.Pre))
}

# Lines like "<64 hex>  PC Security Toolkit Setup.exe" (sha256sum format; "*" binary marker allowed).
function ConvertFrom-Sha256Sums([string]$Text) {
    $map = @{}
    foreach ($line in ([string]$Text -split "`r?`n")) {
        $m = [regex]::Match($line.Trim(), '^([0-9A-Fa-f]{64})\s+\*?(.+)$')
        if (-not $m.Success) { continue }
        $name = $m.Groups[2].Value.Trim()
        if ($map.ContainsKey($name) -and $map[$name] -ne $m.Groups[1].Value.ToUpperInvariant()) { $map[$name] = 'CONFLICT' } else { $map[$name] = $m.Groups[1].Value.ToUpperInvariant() }
    }
    return $map
}

function Test-InstallerHash([string]$ActualSha256, [hashtable]$Sums, [string]$Name) {
    if (-not $Sums -or -not $Sums.ContainsKey($Name)) { return @{ Ok = $false; Why = "$Name is not listed in SHA256SUMS.txt." } }
    $want = $Sums[$Name]
    if ($want -eq 'CONFLICT') { return @{ Ok = $false; Why = "SHA256SUMS.txt lists $Name twice with different values." } }
    if (([string]$ActualSha256).ToUpperInvariant() -ne $want) { return @{ Ok = $false; Why = "The download does not match its published fingerprint (SHA-256). It may be damaged or changed. Nothing was run." } }
    return @{ Ok = $true; Why = '' }
}

# What to do with a release. $Release: GitHub's JSON (tag_name, draft, prerelease, assets[].name, assets[].browser_download_url).

function Get-ToolkitReleasePreview($Release) {
    $notes = ([string]$Release.body) -replace '[\x00-\x09\x0b-\x1f\u202a-\u202e\u2066-\u2069]', ' '
    if ($notes.Length -gt 600) { $notes = $notes.Substring(0,597) + '...' }
    if (-not $notes.Trim()) { return 'No release notes were provided.' }
    return $notes.Trim()
}

# When a signed install requires signature enforcement, a valid but unrelated signer is not enough.
function Test-ToolkitSigner([bool]$Required, [string]$Expected, [string]$Status, [string]$Actual) {
    if (-not $Required -and -not $Expected) { return @{ Ok = $true; Why = '' } }
    if ($Expected -notmatch '^[0-9A-Fa-f]{40}$') {
        return @{ Ok = $false; Why = 'A trusted publisher certificate fingerprint must be provisioned before signed updates.' }
    }
    if ($Status -ne 'Valid' -or $Actual -ne $Expected) {
        return @{ Ok = $false; Why = 'The download is not signed by the trusted publisher. Nothing was run.' }
    }
    return @{ Ok = $true; Why = '' }
}

function Get-UpdateDecision([string]$Installed, $Release) {
    if (-not $Release -or -not $Release.tag_name) { return @{ Action = 'none'; Message = 'No published release was found. Nothing to update.' } }
    if ($Release.draft -or $Release.prerelease) { return @{ Action = 'none'; Message = 'The newest release is a test version. Staying on yours.' } }
    $latest = ([string]$Release.tag_name) -replace '^[vV]', ''
    if (-not (ConvertTo-ToolkitVersion $latest).Ok) { return @{ Action = 'none'; Message = "The newest release has an unreadable version ($($Release.tag_name)). Staying on yours." } }
    if ((Compare-ToolkitVersion $latest $Installed) -le 0) { return @{ Action = 'none'; Message = "You have the newest version ($Installed)." } }
    $exe = @($Release.assets | Where-Object { $_.name -eq $script:InstallerAssetName }) | Select-Object -First 1
    $sum = @($Release.assets | Where-Object { $_.name -eq $script:SumsAssetName }) | Select-Object -First 1
    if (-not $exe -or -not $sum) { return @{ Action = 'none'; Message = "Version $latest is out, but it has no installer with a fingerprint list, so it will not be used." } }
    foreach ($u in $exe.browser_download_url, $sum.browser_download_url) {
        if ([string]$u -notmatch "^https://github\.com/$([regex]::Escape($script:UpdateRepo))/releases/download/") { return @{ Action = 'none'; Message = 'The release points to a download outside this project. Refused.' } }
    }
    return @{ Action = 'ask'; Latest = $latest; InstallerUrl = $exe.browser_download_url; SumsUrl = $sum.browser_download_url; Message = "Version $latest is available (you have $Installed).`n`n$(Get-ToolkitReleasePreview $Release)`n`nDownload and install it?" }
}

function Get-InstalledToolkitVersion([string]$RecordPath) {
    if (-not $RecordPath -or -not (Test-Path -LiteralPath $RecordPath)) { return '0.0.0' }
    try { $v = [string](Get-Content -LiteralPath $RecordPath -Raw | ConvertFrom-Json).version; if ($v) { return $v } } catch { }
    return '0.0.0'
}

if ($LibraryOnly) { return }

# ------------------------------------------------------------------------------ the one network part
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Windows.Forms
if (-not $InstallRecord) { $InstallRecord = Join-Path (Split-Path -Parent $PSScriptRoot) 'Installer\install.json' }
$installed = Get-InstalledToolkitVersion $InstallRecord
$headers = @{ 'User-Agent' = 'PC-Security-Toolkit-Update-Check'; Accept = 'application/vnd.github+json' }

try { $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$script:UpdateRepo/releases/latest" -Headers $headers -TimeoutSec 20 }
catch {
    if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) {
        $release = $null
    } else {
        Write-Host 'Could not check GitHub. Keeping your installed copy; try again later.'
        return
    }
}
$d = Get-UpdateDecision $installed $release
if ($d.Action -ne 'ask' -or $CheckOnly) { Write-Host $d.Message; return }
if ([System.Windows.Forms.MessageBox]::Show($d.Message, 'PC Security Toolkit update', 'YesNo', 'Question') -ne 'Yes') { Write-Host 'No update. Nothing was downloaded.'; return }

$dir = Join-Path ([IO.Path]::GetTempPath()) ('PCST-update-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$exePath = Join-Path $dir $script:InstallerAssetName
try {
    Invoke-WebRequest -Uri $d.SumsUrl -OutFile (Join-Path $dir $script:SumsAssetName) -Headers $headers -UseBasicParsing -TimeoutSec 60
    Invoke-WebRequest -Uri $d.InstallerUrl -OutFile $exePath -Headers $headers -UseBasicParsing -TimeoutSec 600
    $sums = ConvertFrom-Sha256Sums (Get-Content -LiteralPath (Join-Path $dir $script:SumsAssetName) -Raw)
    $check = Test-InstallerHash (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash $sums $script:InstallerAssetName
    if ($check.Ok) {
        $recordText = Get-Content -LiteralPath $InstallRecord -Raw -ErrorAction SilentlyContinue
        $required = $recordText -match '"signed"\s*:\s*true'
        $sig = Get-AuthenticodeSignature -LiteralPath $exePath
        $actual = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { '' }
        $check = Test-ToolkitSigner $required $TrustedSignerThumbprint ([string]$sig.Status) $actual
    }
    if (-not $check.Ok) { Remove-Item -LiteralPath $dir -Recurse -Force; [void][System.Windows.Forms.MessageBox]::Show($check.Why, 'Update refused', 'OK', 'Warning'); return }
    Start-Process -FilePath $exePath
    Write-Host "The installer for version $($d.Latest) passed its fingerprint check and was started."
} catch {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "The update could not be downloaded: $($_.Exception.Message)"
}
