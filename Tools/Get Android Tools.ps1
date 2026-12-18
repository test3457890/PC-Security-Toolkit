<#
  Get Android Tools.ps1 - one step to get the tools for the Android spyware check.

  Downloads (after you say yes, and only these two):
    1. adb  (Google's SDK Platform-Tools, about 8 MB)   from dl.google.com
         keeps adb.exe, AdbWinApi.dll, AdbWinUsbApi.dll in Tools\adb  - adb.exe must be signed by Google
    2. AndroidQF (Amnesty International, about 10 MB)   from github.com/mvt-project/androidqf
         keeps the 64-bit Windows program in Tools\androidqf  - SHA-256 must match GitHub's published value
  A file that does not check out is deleted. Nothing is installed in Windows, no admin rights, nothing
  runs. The Linux part (WSL + MVT) is not touched; the Android check explains it when needed.
  Writes Tools\androidqf\manifest.json with the sources and hashes. Re-run any time to update.

  Run:  powershell -NoProfile -ExecutionPolicy Bypass -File "Tools\Get Android Tools.ps1"
        -Yes   skip the question (you already agreed)       -LibraryOnly   load the functions only
#>
param([switch]$Yes, [switch]$LibraryOnly)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$ToolsDir = $PSScriptRoot
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Engine\Android Tools Library.ps1')
if ($LibraryOnly) { return }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$headers = @{ 'User-Agent' = 'PC-Security-Toolkit-Android-Tools'; Accept = 'application/vnd.github+json' }

Write-Host 'Android tools for the spyware check' -ForegroundColor Cyan
Write-Host ''
Write-Host '  1. adb (Google Platform-Tools), about 8 MB, from dl.google.com'
Write-Host '  2. AndroidQF (Amnesty International), about 10 MB, from github.com/mvt-project/androidqf'
Write-Host '  Nothing is contacted until you type YES. Each file is checked after it arrives and deleted if it does not match.'
if (-not $Yes) { if ((Read-Host 'Contact those two sites and download the files into the toolkit''s Tools folder? Type YES') -ne 'YES') { Write-Host 'Nothing was contacted or downloaded.'; return } }

# Now (after YES) ask GitHub which AndroidQF release is current and what its published SHA-256 is.
if (-not (Test-AndroidToolUrl $script:QfReleaseApi)) { throw 'Internal check failed.' }
$release = Invoke-RestMethod -Uri $script:QfReleaseApi -Headers $headers -TimeoutSec 30
$qf = Get-AndroidQfChoice $release
if (-not $qf.Ok) { throw $qf.Why }
Write-Host "  AndroidQF $($qf.Version), $([math]::Round($qf.Size / 1MB, 1)) MB, SHA-256 must be $($qf.Sha256.Substring(0, 16))..."
$note = Get-QfSigningNote $qf.Name; if ($note) { Write-Host "  Note: $note" -ForegroundColor Yellow }
$work = Join-Path ([IO.Path]::GetTempPath()) ('pcst-android-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$manifest = [ordered]@{ Downloaded = (Get-Date).ToString('s'); Tools = @() }
try {
    # ---- adb
    $zip = Join-Path $work 'platform-tools.zip'
    Write-Host "`nDownloading adb..." -ForegroundColor Cyan
    $resp = Invoke-WebRequest -Uri $script:AdbZipUrl -OutFile $zip -PassThru -Headers @{ 'User-Agent' = $headers['User-Agent'] } -UseBasicParsing -TimeoutSec 300
    if (-not (Test-FinalDownloadHost 'adb' "$($resp.BaseResponse.ResponseUri.AbsoluteUri)")) { throw 'The adb download ended up on a site that is not dl.google.com. It was deleted and nothing was installed.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $za = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $plan = Get-AdbZipPlan @($za.Entries | ForEach-Object { $_.FullName })
        if (-not $plan.Ok) { throw $plan.Why }
        $stage = Join-Path $work 'adb'; New-Item -ItemType Directory -Path $stage | Out-Null
        foreach ($name in $plan.Entries) { [IO.Compression.ZipFileExtensions]::ExtractToFile($za.GetEntry($name), (Join-Path $stage (Split-Path $name -Leaf)), $true) }
    } finally { $za.Dispose() }
    foreach ($name in $script:AdbWanted) {
        $sig = Test-GoogleSignature (Get-AuthenticodeSignature -LiteralPath (Join-Path $stage $name))
        if (-not $sig.Ok) { throw ("$name : " + $sig.Why) }
    }
    $adbDir = Join-Path $ToolsDir 'adb'; New-Item -ItemType Directory -Path $adbDir -Force | Out-Null
    foreach ($f in Get-ChildItem -LiteralPath $stage -File) { Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $adbDir $f.Name) -Force }
    Write-Host '  adb and its two helper files are signed by Google and are in Tools\adb' -ForegroundColor Green
    $manifest.Tools += [ordered]@{ Name = 'adb'; Source = $script:AdbZipUrl; Sha256 = (Get-FileHash -LiteralPath (Join-Path $adbDir 'adb.exe') -Algorithm SHA256).Hash; Check = 'Authenticode: Google (all three files)' }

    # ---- AndroidQF
    Write-Host 'Downloading AndroidQF...' -ForegroundColor Cyan
    $exe = Join-Path $work $qf.Name
    $resp2 = Invoke-WebRequest -Uri $qf.Url -OutFile $exe -PassThru -Headers @{ 'User-Agent' = $headers['User-Agent'] } -UseBasicParsing -TimeoutSec 600
    if (-not (Test-FinalDownloadHost 'qf' "$($resp2.BaseResponse.ResponseUri.AbsoluteUri)")) { throw 'The AndroidQF download ended up on a site that is not GitHub. It was deleted and nothing was installed.' }
    $h = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    if (-not (Test-DownloadHash $h $qf.Sha256)) { throw 'AndroidQF does not match the SHA-256 GitHub published for it. It was deleted and nothing was installed.' }
    $qfDir = Join-Path $ToolsDir 'androidqf'; New-Item -ItemType Directory -Path $qfDir -Force | Out-Null
    Get-ChildItem -LiteralPath $qfDir -Filter 'androidqf*.exe' -ErrorAction SilentlyContinue | Remove-Item -Force
    Copy-Item -LiteralPath $exe -Destination (Join-Path $qfDir $qf.Name) -Force
    Write-Host "  AndroidQF $($qf.Version) matches its published SHA-256 and is in Tools\androidqf" -ForegroundColor Green
    $manifest.Tools += [ordered]@{ Name = "AndroidQF $($qf.Version)"; Source = $qf.Url; Sha256 = $h; Check = 'SHA-256 equals the digest GitHub publishes' }
    $manifest | ConvertTo-Json -Depth 4 | Out-File (Join-Path $qfDir 'manifest.json') -Encoding utf8
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host ''
Write-Host (Get-MvtAdvice @((wsl.exe -l -q 2>$null) -replace "`0", ''))
$sacWarn = Get-SacAndroidWarning (Get-SacState); if ($sacWarn) { Write-Host $sacWarn -ForegroundColor Yellow }
Write-Host 'Done. Start the Android spyware check from the toolkit when you have a phone to check.' -ForegroundColor Green
