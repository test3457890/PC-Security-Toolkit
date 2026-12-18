<#
  Android Tools Library.ps1 - pure decisions for "Get Android Tools.ps1". No network, no files.

  Two official downloads are involved, both checked before they are kept:
    - adb (Google's SDK Platform-Tools): from dl.google.com only; adb.exe must carry a valid
      Authenticode signature from Google.
    - AndroidQF (Amnesty International's phone collector): from github.com/mvt-project/androidqf
      only; the file's SHA-256 must match the digest GitHub publishes for that exact release file.
  Anything that does not match is deleted and nothing is installed.
#>

$script:AdbZipUrl = 'https://dl.google.com/android/repository/platform-tools-latest-windows.zip'
$script:AdbWanted = @('adb.exe', 'AdbWinApi.dll', 'AdbWinUsbApi.dll')
$script:QfReleaseApi = 'https://api.github.com/repos/mvt-project/androidqf/releases/latest'

# Only these two places may be downloaded from.
function Test-AndroidToolUrl([string]$Url) {
    return ([string]$Url -match '^https://dl\.google\.com/android/repository/[A-Za-z0-9._-]+\.zip$') -or
           ([string]$Url -match '^https://github\.com/mvt-project/androidqf/releases/download/[^/]+/[A-Za-z0-9._-]+$') -or
           ([string]$Url -eq $script:QfReleaseApi)
}

# Pick the 64-bit Windows AndroidQF program out of a GitHub release. Needs a published SHA-256 digest.
function Get-AndroidQfChoice($Release) {
    if (-not $Release -or -not $Release.tag_name) { return @{ Ok = $false; Why = 'No AndroidQF release was found.' } }
    if ($Release.draft -or $Release.prerelease) { return @{ Ok = $false; Why = 'The newest AndroidQF release is a test version. Not used.' } }
    $a = @($Release.assets | Where-Object { $_.name -match '^androidqf_windows_amd64_[A-Za-z0-9._-]*\.exe$' }) | Select-Object -First 1
    if (-not $a) { return @{ Ok = $false; Why = 'This AndroidQF release has no 64-bit Windows program.' } }
    $m = [regex]::Match([string]$a.digest, '^sha256:([0-9a-fA-F]{64})$')
    if (-not $m.Success) { return @{ Ok = $false; Why = 'GitHub did not publish a SHA-256 for that file, so it cannot be checked. Not downloaded.' } }
    if (-not (Test-AndroidToolUrl $a.browser_download_url)) { return @{ Ok = $false; Why = 'The release points outside the AndroidQF project. Refused.' } }
    return @{ Ok = $true; Name = $a.name; Url = $a.browser_download_url; Sha256 = $m.Groups[1].Value.ToUpperInvariant(); Size = [long]$a.size; Version = ([string]$Release.tag_name) }
}

# Where a download may END UP after redirects (GitHub hands release files to its own file servers).
function Test-FinalDownloadHost([string]$Kind, [string]$Url) {
    $u = $null
    if (-not [Uri]::TryCreate([string]$Url, [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https') { return $false }
    $h = $u.Host.ToLowerInvariant()
    switch ($Kind) {
        'adb' { return $h -eq 'dl.google.com' }
        'api' { return $h -eq 'api.github.com' }
        'qf'  { return ($h -in 'github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com', 'github-releases.githubusercontent.com') }
        default { return $false }
    }
}
function Test-DownloadHash([string]$Actual, [string]$Expected) {
    return ((-not [string]::IsNullOrWhiteSpace($Actual)) -and ([string]$Actual).ToUpperInvariant() -eq ([string]$Expected).ToUpperInvariant())
}

# $Sig: what Get-AuthenticodeSignature returns (Status, SignerCertificate.Subject).
function Test-GoogleSignature($Sig) {
    if (-not $Sig -or [string]$Sig.Status -ne 'Valid') { return @{ Ok = $false; Why = 'adb.exe does not carry a valid signature, so it is not kept.' } }
    $subject = [string]$Sig.SignerCertificate.Subject
    if ($subject -notmatch '(^|,\s*)(CN|O)=Google (LLC|Inc\.?)(,|$)') { return @{ Ok = $false; Why = "adb.exe is signed, but not by Google ($subject), so it is not kept." } }
    return @{ Ok = $true; Why = '' }
}

# Files to take out of the platform-tools zip: the three adb needs, and nothing else.
function Get-AdbZipPlan([string[]]$EntryNames) {
    $plan = @()
    foreach ($w in $script:AdbWanted) {
        $e = @($EntryNames | Where-Object { $_ -eq "platform-tools/$w" }) | Select-Object -First 1
        if (-not $e) { return @{ Ok = $false; Why = "$w was not in the download."; Entries = @() } }
        $plan += $e
    }
    return @{ Ok = $true; Why = ''; Entries = $plan }
}

# What to say about the Linux (WSL) part, which this setup never installs by itself.
function Get-MvtAdvice([string[]]$Distros) {
    $real = @($Distros | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -and $_ -notmatch '^docker-desktop' })
    if ($real.Count) { return "Linux for MVT: found ($($real -join ', ')). The check installs MVT inside it the first time, after asking." }
    return 'Linux for MVT: not set up. When you run the Android check, it tells you the one step (wsl --install, as administrator, then restart). This setup does not change Windows features for you.'
}

# Smart App Control blocks unsigned programs. AndroidQF's Windows file is published unsigned.
function Get-QfSigningNote([string]$AssetName) {
    if ($AssetName -match 'unsigned') { return 'AndroidQF''s Windows file is unsigned. If Smart App Control is on, Windows will block it and there is no Run anyway. Leave Smart App Control on and run the Android check on another PC.' }
    return ''
}

# Smart App Control state from the Windows policy value (0 = off, 1 = on, 2 = evaluation mode, anything else = unknown).
function Get-SacStateName($Value) {
    if ($null -eq $Value) { return 'unknown' }
    switch ([string]$Value) { '1' { return 'on' } '2' { return 'evaluation' } '0' { return 'off' } default { return 'unknown' } }
}

# Reads it (read-only, no admin). Returns 'on', 'evaluation', 'off' or 'unknown'.
function Get-SacState {
    try { return Get-SacStateName (Get-ItemPropertyValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'VerifiedAndReputablePolicyState' -ErrorAction Stop) } catch { return 'unknown' }
}

# Plain-words warning for the Android check. Empty when nothing needs saying.
function Get-SacAndroidWarning([string]$State) {
    switch ($State) {
        'on' { return 'Smart App Control is ON on this PC. AndroidQF''s Windows file is unsigned, so Windows will block it and there is no Run anyway. Leave Smart App Control on (turning it off cannot be undone without resetting Windows) and run the Android check on another PC, or on this one if Smart App Control is off there.' }
        'evaluation' { return 'Smart App Control is in evaluation mode on this PC. It may block AndroidQF''s unsigned Windows file. If Windows blocks it, run the Android check on another PC.' }
        'unknown' { return 'Could not tell whether Smart App Control is on. If Windows blocks AndroidQF (it is unsigned), run the Android check on another PC.' }
        default { return '' }
    }
}
