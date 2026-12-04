# Apple Spyware Check.ps1 - checks your own iPhone/iPad backup for signs of known spyware
# (Pegasus, Predator and others) with Amnesty International's Mobile Verification Toolkit (MVT).
#
# Why this stays within Apple's rules: it only reads a normal backup that you made yourself
# with Apple's own Apple Devices app (or iTunes). Nothing is installed on the phone, nothing
# on the phone is changed, and no jailbreak is involved.
#
# MVT does not officially support Windows itself, so it runs inside WSL (Linux on Windows).
# This window runs as you, not as administrator.
param([string]$ToolkitRoot = (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)))

$Host.UI.RawUI.WindowTitle = 'PC Security Toolkit - Apple spyware check'
function Say([string]$t, [string]$c = 'Gray') { Write-Host $t -ForegroundColor $c }
function Stop-Here([string]$t) { Say ''; Say $t 'Yellow'; Read-Host 'Press Enter to close' | Out-Null; exit }

Say '=================================================================' Cyan
Say '  iPhone / iPad spyware check (Amnesty International MVT)' Cyan
Say '=================================================================' Cyan
Say 'This reads a backup of your device that you made with Apple Devices or iTunes.'
Say 'Nothing on the phone is changed. Best results: an ENCRYPTED backup made today.'
Say ''

# 1. WSL with a Linux distro is required.
$distros = @((wsl.exe -l -q 2>$null) -replace "`0", '' | Where-Object { $_.Trim() })
if (-not $distros) {
    Stop-Here "WSL (Linux on Windows) is not set up. Open PowerShell as administrator, run:  wsl --install  then restart and try again."
}

# 2. Find backups (Apple Devices app, iTunes, and the toolkit's own Backups folder).
$roots = @(
    (Join-Path $env:USERPROFILE 'Apple\MobileSync\Backup'),
    (Join-Path $env:APPDATA 'Apple Computer\MobileSync\Backup'),
    (Join-Path $ToolkitRoot 'Backups\iPad and iPhone')
)
$backups = @(foreach ($r in $roots) {
    if (Test-Path -LiteralPath $r) {
        Get-ChildItem -LiteralPath $r -Directory -ErrorAction SilentlyContinue | Where-Object {
            (Test-Path -LiteralPath (Join-Path $_.FullName 'Manifest.db')) -or (Test-Path -LiteralPath (Join-Path $_.FullName 'Manifest.plist'))
        }
    }
}) | Sort-Object LastWriteTime -Descending

if (-not $backups) {
    Say 'No iPhone/iPad backup was found on this PC.' Yellow
    Say ''
    Say 'Make one first:'
    Say '  1. Install the free "Apple Devices" app from the Microsoft Store.'
    Say '  2. Plug in the iPhone/iPad, unlock it and tap "Trust This Computer".'
    Say '  3. In Apple Devices: General > "Back up all of the data on your iPhone to this PC".'
    Say '  4. Tick "Encrypt local backup" and choose a password you will remember'
    Say '     (Apple cannot recover it). Then click "Back Up Now" and wait until it finishes.'
    Stop-Here 'Then start the spyware check again from the toolkit.'
}

Say 'Backups found:' White
for ($i = 0; $i -lt $backups.Count; $i++) {
    Say ("  [{0}] {1}  (last changed {2:g})" -f ($i + 1), $backups[$i].FullName, $backups[$i].LastWriteTime)
}
$pick = Read-Host "Which backup? (1-$($backups.Count), Enter = 1)"
if (-not $pick) { $pick = 1 }
if (-not ($pick -as [int]) -or [int]$pick -lt 1 -or [int]$pick -gt $backups.Count) { Stop-Here 'That is not one of the numbers above.' }
$backup = $backups[[int]$pick - 1].FullName

# 3. Make sure MVT (needs Python 3.11+) is installed inside WSL.
$hasMvt = (wsl.exe -e bash -lc 'export PATH="$HOME/.local/bin:$PATH"; command -v mvt-ios >/dev/null && echo yes') -eq 'yes'
if (-not $hasMvt) {
    $pyOk = (wsl.exe -e python3 -c 'import sys; print(sys.version_info >= (3, 11))' 2>$null) -eq 'True'
    if (-not $pyOk) {
        Stop-Here 'MVT needs Python 3.11 or newer inside WSL, and this Linux has an older one. Updating Ubuntu (sudo do-release-upgrade) or installing a newer Ubuntu from the Microsoft Store fixes that.'
    }
    Say ''
    Say 'MVT is not installed in WSL yet. Installing it runs these official commands inside Linux:' White
    Say '  sudo apt-get update; sudo apt-get install -y pipx; pipx install mvt'
    Say 'Linux may ask for your Linux (WSL) password.'
    if ((Read-Host 'Install MVT now? [y/n]') -notmatch '^[Yy]') { Stop-Here 'OK, nothing was installed.' }
    wsl.exe -e bash -lc 'sudo apt-get update && sudo apt-get install -y pipx && pipx ensurepath && pipx install mvt'
    $hasMvt = (wsl.exe -e bash -lc 'export PATH="$HOME/.local/bin:$PATH"; command -v mvt-ios >/dev/null && echo yes') -eq 'yes'
    if (-not $hasMvt) { Stop-Here 'MVT did not install. Scroll up for the error.' }
}

# 4. Run the check inside WSL. Results go to the toolkit's Reports folder.
$outWin = Join-Path $ToolkitRoot ("Reports\Apple spyware check {0}" -f (Get-Date -Format 'yyyy-MM-dd HH-mm'))
New-Item -ItemType Directory -Path $outWin -Force | Out-Null
$toLinux = { param($p) (wsl.exe -e wslpath -a ($p -replace '\\', '/')).Trim() }
$sh = & $toLinux (Join-Path $PSScriptRoot 'apple-spyware-check.sh')
$bk = & $toLinux $backup
$out = & $toLinux $outWin
wsl.exe -e bash $sh $bk $out

Say ''
Say "Results are saved in: $outWin" Green
Read-Host 'Press Enter to close' | Out-Null
