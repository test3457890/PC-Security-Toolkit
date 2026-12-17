# Android Spyware Check.ps1 - checks your own Android phone for signs of known spyware
# (Pegasus, Predator and others) with Amnesty International's tools:
#   1. AndroidQF collects read-only data from the phone over USB debugging (no root, no app install
#      from a store, nothing on the phone is changed).
#   2. MVT (Mobile Verification Toolkit) checks that collection inside WSL (Linux on Windows).
#
# Why this stays within Google's rules: it only uses USB debugging, Google's official developer
# feature, which you switch on yourself and approve on the phone. No root, no unlocked bootloader.
# This window runs as you, not as administrator.
param([string]$ToolkitRoot = (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)))

$Host.UI.RawUI.WindowTitle = 'PC Security Toolkit - Android spyware check'
function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c }
function Stop-Here([string]$t) { Say ''; Say $t 'Yellow'; Read-Host 'Press Enter to close' | Out-Null; exit }

Say '=================================================================' Cyan
Say '  Android spyware check (Amnesty International AndroidQF + MVT)' Cyan
Say '=================================================================' Cyan
Say 'Nothing on the phone is changed. You approve the connection on the phone itself.'
Say ''

# 0. Tools first (no admin needed): if AndroidQF is missing, offer to fetch it and adb for you.
#    It downloads only from Google (adb) and Amnesty's AndroidQF page on GitHub, checks both, and asks YES first.
$qfDir0 = Join-Path $ToolkitRoot 'Tools\androidqf'
$haveQf = [bool](Get-ChildItem -LiteralPath $qfDir0 -Recurse -Filter 'androidqf*.exe' -ErrorAction SilentlyContinue) -or [bool](Get-Command androidqf -ErrorAction SilentlyContinue)
$getter = Join-Path $ToolkitRoot 'Tools\Get Android Tools.ps1'
if (-not $haveQf -and (Test-Path -LiteralPath $getter)) {
    Say 'The Android tools (AndroidQF and adb) are not in the toolkit yet.' Yellow
    Say 'This step can get them from their official sources and check them. It asks before downloading.'
    if ((Read-Host 'Get them now? [y/n]') -match '^[Yy]') { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $getter }
    Say ''
}
$adbDir0 = Join-Path $ToolkitRoot 'Tools\adb'
if (Test-Path -LiteralPath (Join-Path $adbDir0 'adb.exe')) { $env:PATH = "$adbDir0;$env:PATH" }
# 0b. Smart App Control (read-only check). AndroidQF's Windows file is unsigned, so with Smart App Control ON
#     Windows blocks it and there is no Run anyway. Say so now instead of failing later. Never turned off here.
$libPath = Join-Path $ToolkitRoot 'Engine\Android Tools Library.ps1'
if (Test-Path -LiteralPath $libPath) {
    . $libPath
    $sacState = Get-SacState
    $sacWarn = Get-SacAndroidWarning $sacState
    if ($sacState -eq 'on') { Stop-Here $sacWarn }
    if ($sacWarn) { Say $sacWarn Yellow; Say '' }
}
# 1. WSL with a Linux distro is required for MVT.
$distros = @((wsl.exe -l -q 2>$null) -replace "`0", '' | Where-Object { $_.Trim() })
if (-not $distros) { Stop-Here 'WSL (Linux on Windows) is not set up. Open PowerShell as administrator, run:  wsl --install  then restart and try again.' }

# 2. AndroidQF (Amnesty's collector). You download it yourself from its official page.
$qfDir = Join-Path $ToolkitRoot 'Tools\androidqf'
$qf = Get-ChildItem -LiteralPath $qfDir -Recurse -Filter 'androidqf*.exe' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $qf) { $c = Get-Command androidqf -ErrorAction SilentlyContinue; if ($c) { $qf = $c.Source } }
if (-not $qf) {
    New-Item -ItemType Directory -Path $qfDir -Force | Out-Null
    Say 'AndroidQF is not in the toolkit yet.' Yellow
    Say ''
    Say '  1. Open the official page:  https://github.com/mvt-project/androidqf/releases/latest'
    Say '     (only from that page - it is Amnesty International''s own project)'
    Say '  2. Download the Windows file (its name has "windows" and "amd64" in it).'
    Say "  3. Put it in:  $qfDir"
    Say '     If Windows asks, keep the file. If Smart App Control blocks it, leave Smart App Control on'
    Say '     and run this check on another PC instead.'
    Stop-Here 'Then start the Android spyware check again from the toolkit.'
}

Say 'Before you start, on the phone:' White
Say '  - Settings > About phone > tap "Build number" 7 times (turns on Developer options).'
Say '  - Settings > System > Developer options > USB debugging: ON.'
Say '  - Plug the phone in, unlock it and tap "Allow" on the USB debugging question.'
Say ''
Say 'AndroidQF will ask you some questions. Safe answers:' White
Say '  - Backup / SMS: choose NONE (no messages are needed for the spyware check).'
Say '  - Download APKs: choose to download only apps that are NOT from the Play Store, or all.'
Say '  - Remove trusted keys at the end: YES is fine (the phone forgets this PC).'
Say ''
if ((Read-Host 'Ready? [y/n]') -notmatch '^[Yy]') { Stop-Here 'OK, nothing was done.' }

# 3. Collect.
$outWin = Join-Path $ToolkitRoot ("Reports\Android spyware check {0}" -f (Get-Date -Format 'yyyy-MM-dd HH-mm'))
$collect = Join-Path $outWin 'collection'
New-Item -ItemType Directory -Path $collect -Force | Out-Null
$start = Get-Date
Push-Location -LiteralPath $collect
try { & $qf } finally { Pop-Location }

# AndroidQF writes into the folder it runs in (or next to itself), as a folder or a .zip.
$found = @(foreach ($d in @($collect, (Split-Path -Parent $qf)) | Select-Object -Unique) {
    Get-ChildItem -LiteralPath $d -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $start.AddSeconds(-5) -and ($_.Name -eq 'acquisition.json' -or $_.Name -like '*.zip' -or $_.Name -like '*.zip.age') }
}) | Sort-Object LastWriteTime -Descending
if (-not $found) { Stop-Here 'No collection was made (was the phone unlocked and USB debugging allowed?). Scroll up for the reason.' }
$pick = $found | Where-Object { $_.Name -eq 'acquisition.json' } | Select-Object -First 1
if ($pick) { $src = $pick.DirectoryName } else {
    $pick = $found[0]
    if ($pick.Name -like '*.age') { Stop-Here "The collection was saved encrypted ($($pick.Name)) because a key.txt was next to AndroidQF. Send it to the expert who gave you that key; it can't be checked here." }
    $src = $pick.FullName
}
Say ''
Say "Collection saved: $src" Green

# 4. Make sure MVT (needs Python 3.11+) is installed inside WSL.
$hasMvt = (wsl.exe -e bash -lc 'export PATH="$HOME/.local/bin:$PATH"; command -v mvt-android >/dev/null && echo yes') -eq 'yes'
if (-not $hasMvt) {
    $pyOk = (wsl.exe -e python3 -c 'import sys; print(sys.version_info >= (3, 11))' 2>$null) -eq 'True'
    if (-not $pyOk) { Stop-Here 'MVT needs Python 3.11 or newer inside WSL, and this Linux has an older one. Updating Ubuntu (sudo do-release-upgrade) fixes that.' }
    Say ''
    Say 'MVT is not installed in WSL yet. Installing it runs these official commands inside Linux:' White
    Say '  sudo apt-get update; sudo apt-get install -y pipx; pipx install mvt'
    Say 'Linux may ask for your Linux (WSL) password.'
    if ((Read-Host 'Install MVT now? [y/n]') -notmatch '^[Yy]') { Stop-Here "OK. The collection is kept in $outWin" }
    wsl.exe -e bash -lc 'sudo apt-get update && sudo apt-get install -y pipx && pipx ensurepath && pipx install mvt'
    $hasMvt = (wsl.exe -e bash -lc 'export PATH="$HOME/.local/bin:$PATH"; command -v mvt-android >/dev/null && echo yes') -eq 'yes'
    if (-not $hasMvt) { Stop-Here 'MVT did not install. Scroll up for the error.' }
}

# 5. Check inside WSL.
$toLinux = { param($p) (wsl.exe -e wslpath -a ($p -replace '\\', '/')).Trim() }
$sh = & $toLinux (Join-Path $PSScriptRoot 'android-spyware-check.sh')
wsl.exe -e bash $sh (& $toLinux $src) (& $toLinux (Join-Path $outWin 'results'))

Say ''
Say "Results are saved in: $outWin" Green
Say 'The "collection" folder holds private details about your phone (app list, settings, logs).' Yellow
Say 'Keep it if you need an expert to look; otherwise delete it when you are done.' Yellow
Say 'Remember: Settings > System > Developer options > USB debugging: OFF.' Yellow
Read-Host 'Press Enter to close' | Out-Null
