# Android Tools Tests.ps1 - pure tests for Tools\Get Android Tools.ps1 (library only). No network, no downloads.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Android Tools Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Android Tools Library.ps1')
$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
$good = 'a' * 64
function New-Rel([string]$Tag = 'v1.8.3', [string]$Name = 'androidqf_windows_amd64_1.8.3_unsigned.exe', [string]$Digest = "sha256:$good", [string]$Url = 'https://github.com/mvt-project/androidqf/releases/download/v1.8.3/androidqf_windows_amd64_1.8.3_unsigned.exe', [switch]$Pre) {
    [pscustomobject]@{ tag_name = $Tag; draft = $false; prerelease = [bool]$Pre; assets = @(
        [pscustomobject]@{ name = 'androidqf_linux_amd64_1.8.3'; digest = "sha256:$('b' * 64)"; size = 1; browser_download_url = 'https://github.com/mvt-project/androidqf/releases/download/v1.8.3/androidqf_linux_amd64_1.8.3' },
        [pscustomobject]@{ name = $Name; digest = $Digest; size = 10800000; browser_download_url = $Url }) }
}

Write-Host '== where downloads may come from ==' -ForegroundColor Cyan
Assert (Test-AndroidToolUrl $script:AdbZipUrl) 'Google platform-tools URL allowed'
Assert (Test-AndroidToolUrl $script:QfReleaseApi) 'AndroidQF release API allowed'
foreach ($bad in 'http://dl.google.com/android/repository/platform-tools-latest-windows.zip', 'https://dl.google.com.evil.example/android/repository/a.zip', 'https://github.com/someone-else/androidqf/releases/download/v1/a.exe', 'https://example.com/adb.zip', 'https://dl.google.com/android/repository/../x.zip') { Assert (-not (Test-AndroidToolUrl $bad)) "refused: $bad" }

Write-Host '== AndroidQF choice ==' -ForegroundColor Cyan
$c = Get-AndroidQfChoice (New-Rel)
Assert ($c.Ok -and $c.Name -like 'androidqf_windows_amd64*' -and $c.Sha256 -eq $good.ToUpperInvariant() -and $c.Version -eq 'v1.8.3') 'picks the 64-bit Windows file with its published SHA-256'
Assert (-not (Get-AndroidQfChoice $null).Ok) 'no release -> refused'
Assert (-not (Get-AndroidQfChoice (New-Rel -Pre)).Ok) 'pre-release -> refused'
Assert (-not (Get-AndroidQfChoice (New-Rel -Digest '')).Ok) 'no published SHA-256 -> refused (cannot be checked)'
Assert (-not (Get-AndroidQfChoice (New-Rel -Digest 'sha256:zzz')).Ok) 'malformed digest -> refused'
Assert (-not (Get-AndroidQfChoice (New-Rel -Url 'https://evil.example/a.exe')).Ok) 'download link outside the project -> refused'
Assert (-not (Get-AndroidQfChoice (New-Rel -Name 'androidqf_windows_arm64_1.8.3.exe')).Ok) 'wrong program (not 64-bit Windows) -> refused'

Write-Host '== where a download may end up ==' -ForegroundColor Cyan
Assert ((Test-FinalDownloadHost 'adb' 'https://dl.google.com/android/repository/platform-tools_r37_windows.zip') -and -not (Test-FinalDownloadHost 'adb' 'https://github.com/x/y.zip')) 'adb must end on dl.google.com'
Assert ((Test-FinalDownloadHost 'qf' 'https://release-assets.githubusercontent.com/github-production-release-asset/1/2') -and (Test-FinalDownloadHost 'qf' 'https://objects.githubusercontent.com/a')) 'AndroidQF may end on GitHub file servers'
foreach ($bad in 'http://dl.google.com/a.zip', 'https://evil.example/a.zip', 'https://github.com.evil.example/a', 'ftp://dl.google.com/a') { Assert (-not (Test-FinalDownloadHost 'adb' $bad) -and -not (Test-FinalDownloadHost 'qf' $bad)) "refused end point: $bad" }
Assert (-not (Test-FinalDownloadHost 'other' 'https://dl.google.com/a')) 'unknown kind refused'
Assert ((Test-FinalDownloadHost 'api' 'https://api.github.com/repos/mvt-project/androidqf/releases/latest') -and -not (Test-FinalDownloadHost 'api' 'https://github.com/x') -and -not (Test-FinalDownloadHost 'api' 'https://evil.example/x')) 'the release lookup may only end on api.github.com'
Write-Host '== checks on what was downloaded ==' -ForegroundColor Cyan
Assert (Test-DownloadHash $good.ToUpperInvariant() $good) 'matching SHA-256 passes (any case)'
Assert (-not (Test-DownloadHash ('c' * 64) $good)) 'different SHA-256 refused'
Assert (-not (Test-DownloadHash '' $good)) 'empty hash refused'
$g = [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US' } }
Assert ((Test-GoogleSignature $g).Ok) 'valid Google signature passes'
$o = [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Evil Corp, O=Evil Corp, C=US' } }
Assert (-not (Test-GoogleSignature $o).Ok) 'valid signature from someone else refused'
$u = [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null }
Assert (-not (Test-GoogleSignature $u).Ok) 'unsigned adb.exe refused'
$n = [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=NotGoogle Imposters, O=NotGoogleLLC' } }
Assert (-not (Test-GoogleSignature $n).Ok) 'a name that only contains "Google" refused'
$gi = [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Google Imposters Ltd, O=Google Imposters Ltd, C=US' } }
Assert (-not (Test-GoogleSignature $gi).Ok) 'a signer whose name only STARTS with Google is refused'
$gx = [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=GoogleUpdate, O=Someone Else' } }
Assert (-not (Test-GoogleSignature $gx).Ok) 'CN=GoogleUpdate (not Google LLC) is refused'
Assert ((Get-AdbZipPlan @('platform-tools/adb.exe', 'platform-tools/AdbWinApi.dll', 'platform-tools/AdbWinUsbApi.dll', 'platform-tools/fastboot.exe', '../evil.exe')).Entries.Count -eq 3) 'only the three adb files are taken from the zip'
Assert (-not (Get-AdbZipPlan @('platform-tools/adb.exe')).Ok) 'a zip missing a needed file refused'
Assert (-not (Get-AdbZipPlan @('platform-tools/../adb.exe', 'x/adb.exe', 'platform-tools/AdbWinApi.dll', 'platform-tools/AdbWinUsbApi.dll')).Ok) 'look-alike paths are not accepted'

Write-Host '== plain words ==' -ForegroundColor Cyan
Assert ((Get-MvtAdvice @('docker-desktop')) -match 'not set up' -and (Get-MvtAdvice @('docker-desktop')) -match 'wsl --install') 'Docker''s Linux does not count as Linux for MVT'
Assert ((Get-MvtAdvice @('Ubuntu', 'docker-desktop')) -match 'found \(Ubuntu\)') 'a real distro is found'
Assert ((Get-QfSigningNote 'androidqf_windows_amd64_1.8.3_unsigned.exe') -match 'Smart App Control' -and -not (Get-QfSigningNote 'androidqf_windows_amd64_1.8.3.exe')) 'Smart App Control warning only for the unsigned file'

Write-Host '== the downloader and the check ==' -ForegroundColor Cyan
$tool = Get-Content -LiteralPath (Join-Path $root 'Tools\Get Android Tools.ps1') -Raw
$iAsk = $tool.IndexOf("Read-Host 'Contact those two sites")
Assert ($iAsk -gt 0 -and $iAsk -lt $tool.IndexOf("Save-SafeDownload 'api'") -and $iAsk -lt $tool.IndexOf("Save-SafeDownload 'adb'")) 'it asks YES before it contacts GitHub or Google at all'
$iVerify = $tool.IndexOf('Test-DownloadHash'); $iCopy = $tool.IndexOf('Install-FileSafely $f.FullName')
Assert ($iVerify -gt 0 -and $iCopy -gt $iVerify) 'nothing is copied into Tools until BOTH downloads have been checked'
Assert ($tool -notmatch 'Invoke-RestMethod') 'no unchecked web request is left in the downloader'
$iNew = $tool.IndexOf('Install-FileSafely $exe'); $iOld = $tool.IndexOf('Where-Object { $_.Name -ne $qf.Name } | Remove-Item')
Assert ($iNew -gt 0 -and $iOld -gt $iNew) 'the old AndroidQF is removed only AFTER the new one is in place'
Assert ($tool -notmatch 'Copy-Item -LiteralPath \$f\.FullName') 'adb files are swapped in safely too (copy beside, then move)'
Assert (([regex]::Matches($tool, 'Test-GoogleSignature')).Count -ge 1 -and $tool -match 'foreach \(\$name in \$script:AdbWanted\)') 'all three adb files are checked for a Google signature'
$iSave = $tool.IndexOf('function Save-SafeDownload'); $body = $tool.Substring($iSave, [Math]::Min(1600, $tool.Length - $iSave))
Assert ($body -match 'AllowAutoRedirect = \$false' -and $body.IndexOf('Test-FinalDownloadHost') -lt $body.IndexOf('HttpWebRequest]::Create')) 'every redirect hop is checked BEFORE it is requested (no automatic redirects)'
Assert ($tool -match "Save-SafeDownload 'adb'" -and $tool -match "Save-SafeDownload 'qf'" -and $tool -notmatch 'Invoke-WebRequest') 'both downloads go through the hop-checked download'
Assert ($tool -match "\-ne 'YES'") 'anything but YES downloads nothing'
Assert ($tool -notmatch '(?i)Start-Process|Invoke-Expression|\biex\b|Set-ExecutionPolicy|wsl --install\s*\||New-NetFirewall|reg add') 'it never runs what it downloads or changes Windows'
$chk = Get-Content -LiteralPath (Join-Path $root 'Engine\Android Spyware Check.ps1') -Raw
Assert ($chk -match "Read-Host 'Get them now\? \[y/n\]'" -and $chk.IndexOf('Get Android Tools.ps1') -lt $chk.IndexOf('# 1. WSL')) 'the Android check offers the downloader first, before the Linux step'
Write-Host '== Smart App Control warning ==' -ForegroundColor Cyan
Assert ((Get-SacStateName 1) -eq 'on' -and (Get-SacStateName '1') -eq 'on') 'policy value 1 = on'
Assert ((Get-SacStateName 2) -eq 'evaluation') 'policy value 2 = evaluation'
Assert ((Get-SacStateName 0) -eq 'off') 'policy value 0 = off'
Assert ((Get-SacStateName $null) -eq 'unknown' -and (Get-SacStateName 7) -eq 'unknown') 'missing or odd value = unknown'
Assert ((Get-SacAndroidWarning 'on') -match 'ON' -and (Get-SacAndroidWarning 'on') -match 'another PC' -and (Get-SacAndroidWarning 'on') -match 'Leave Smart App Control on') 'ON: says it is blocked, never says to turn it off'
Assert ((Get-SacAndroidWarning 'off') -eq '') 'OFF: nothing to say'
Assert ((Get-SacAndroidWarning 'evaluation') -match 'evaluation' -and (Get-SacAndroidWarning 'unknown') -match 'Could not tell') 'evaluation and unknown get a softer warning'
$allWarn = (@('on','evaluation','off','unknown') | ForEach-Object { Get-SacAndroidWarning $_ }) -join ' | '
Assert ($allWarn -notmatch '(?i)turn(ing)? (it )?off now|disable smart app control|Set-MpPreference|VerifiedAndReputable') 'no warning tells anyone to switch it off'
Assert ((Get-SacState) -in 'on','evaluation','off','unknown') 'the live check returns a known answer (read-only)'
$chk2 = Get-Content -LiteralPath (Join-Path $root 'Engine\Android Spyware Check.ps1') -Raw
Assert ($chk2 -match "\`$sacState -eq 'on'\) \{ Stop-Here" -and $chk2.IndexOf('Get-SacState') -lt $chk2.IndexOf('# 1. WSL')) 'the Android check stops early, before the Linux step, when Smart App Control is on'
Assert ($chk2 -notmatch '(?i)Set-ItemProperty|reg add|Set-MpPreference') 'the check never changes the setting'
foreach ($f in 'Engine\Android Tools Library.ps1', 'Tools\Get Android Tools.ps1', 'Tests\Android Tools Tests.ps1') {
    $s = Get-Content -LiteralPath (Join-Path $root $f) -Raw; $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$e)
    Assert (@($e).Count -eq 0 -and $s -notmatch '[^\x00-\x7F]') "$f parses and is ASCII"
}
if ($script:Failures -gt 0) { Write-Host "`n$script:Failures Android tools test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll Android tools tests passed." -ForegroundColor Green
