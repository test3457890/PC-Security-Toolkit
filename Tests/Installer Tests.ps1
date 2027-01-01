# Installer Tests.ps1 - pure tests for Phase 0 (installer, install steps, update check).
# Fake data only: no network, no install, nothing on this PC changes.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Installer Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Update Check.ps1') -LibraryOnly
. (Join-Path $root 'Installer\Uninstall Steps.ps1') -DefineOnly

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== version compare ==' -ForegroundColor Cyan
Assert ((Compare-ToolkitVersion 'v1.2.10' '1.2.9') -eq 1) '1.2.10 is newer than 1.2.9 (not text order)'
Assert ((Compare-ToolkitVersion '1.2' '1.2.0') -eq 0) '1.2 equals 1.2.0'
Assert ((Compare-ToolkitVersion '1.3.0-beta' '1.3.0') -eq -1) 'a beta is older than the release'
Assert ((Compare-ToolkitVersion '2.0.0' '10.0.0') -eq -1) '2 is older than 10'
Assert ((Compare-ToolkitVersion '0.0.0-dev' '0.0.1') -eq -1) 'a dev build is older than any release'
Assert (-not (ConvertTo-ToolkitVersion 'latest; rm -rf').Ok) 'nonsense version is rejected'

Write-Host '== SHA256SUMS parsing ==' -ForegroundColor Cyan
$h1 = 'a' * 64; $h2 = 'B' * 64
$sums = ConvertFrom-Sha256Sums "$h1  PC Security Toolkit Setup.exe`r`n# comment`n$h2 *other.zip`nnot a line"
Assert ($sums['PC Security Toolkit Setup.exe'] -eq $h1.ToUpperInvariant()) 'reads name with spaces'
Assert ($sums['other.zip'] -eq $h2) 'reads binary-marker lines'
Assert ($sums.Count -eq 2) 'ignores junk lines'
$dup = ConvertFrom-Sha256Sums "$h1  x.exe`n$h2  x.exe"
Assert ((Test-InstallerHash $h1 $dup 'x.exe').Ok -eq $false) 'two different fingerprints for one file -> refused'

Write-Host '== mismatch refusal ==' -ForegroundColor Cyan
Assert ((Test-InstallerHash $h1.ToUpperInvariant() $sums 'PC Security Toolkit Setup.exe').Ok) 'matching hash passes (any case)'
$bad = Test-InstallerHash ('c' * 64) $sums 'PC Security Toolkit Setup.exe'
Assert ((-not $bad.Ok) -and $bad.Why -match 'Nothing was run') 'wrong hash is refused'
Assert (-not (Test-InstallerHash $h1 $sums 'missing.exe').Ok) 'unlisted file is refused'
Assert (-not (Test-InstallerHash $h1 @{} 'PC Security Toolkit Setup.exe').Ok) 'empty list is refused'

Write-Host '== trusted publisher ==' -ForegroundColor Cyan
# Made-up fingerprints. No real certificate or key is used.
$p1 = '0123456789ABCDEF' * 4; $p2 = 'FEDCBA9876543210' * 4; $other = '00112233445566778899AABBCCDDEEFF' * 2
$none = @{ Ok = $true; Prints = @() }; $one = @{ Ok = $true; Prints = @($p1) }; $two = @{ Ok = $true; Prints = @($p1, $p2) }
Assert ((Test-ToolkitSigner $false $none 'NotSigned' '').Ok) 'unsigned copy, signing not set up -> fingerprint list only, as before'
Assert (-not (Test-ToolkitSigner $true $none 'Valid' $p1).Ok) 'signed copy without a trusted publisher -> refused'
Assert ((Test-ToolkitSigner $true $one 'Valid' $p1).Ok) 'trusted publisher passes'
Assert ((Test-ToolkitSigner $true $one 'Valid' $p1.ToLowerInvariant()).Ok) 'trusted publisher passes (any case)'
Assert ((Test-ToolkitSigner $true $two 'Valid' $p2).Ok) 'the replacement certificate passes too'
Assert (-not (Test-ToolkitSigner $true $one 'Valid' $other).Ok) 'valid signature of another publisher -> refused'
foreach ($st in 'NotSigned', 'HashMismatch', 'NotTrusted', 'UnknownError', '') { Assert (-not (Test-ToolkitSigner $true $one $st $p1).Ok) "signature status '$st' -> refused" }
Assert (-not (Test-ToolkitSigner $false $one 'NotSigned' '').Ok) 'once a publisher is set up, an unsigned update is refused for every copy'
Assert (-not (Test-ToolkitSigner $false @{ Ok = $false; Prints = @() } 'NotSigned' '').Ok) 'damaged publisher list -> refused, even for an unsigned copy'
Assert (-not (Test-ToolkitSigner $false $null 'Valid' $p1).Ok) 'no publisher list -> refused'
Assert ((Get-CertificateSha256 ([Text.Encoding]::ASCII.GetBytes('abc'))) -eq 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD') 'certificate fingerprint is SHA-256'
Assert ((Get-CertificateSha256 $null) -eq '') 'no certificate -> no fingerprint'
$shipped = Join-Path $root 'Engine\Trusted Publisher.json'
$tp = Join-Path ([IO.Path]::GetTempPath()) ('pcst-pub-test-' + [guid]::NewGuid().ToString('N') + '.json')
try {
    Assert (-not (Get-TrustedPublishers $tp).Ok) 'missing publisher list is unusable'
    foreach ($good in "[]", "[`"$p1`"]", "[`"$p1`",`"$p2`"]") {
        "{`"certificateSha256`":$good}" | Out-File $tp -Encoding utf8
        $n = ([regex]::Matches($good, '[0-9A-F]{64}')).Count
        $t = Get-TrustedPublishers $tp
        Assert ($t.Ok -and @($t.Prints).Count -eq $n) "reads a list of $n"
    }
    $bads = [ordered]@{
        'empty file' = ''; 'not JSON' = 'hello'; 'no list' = '{}'; 'null' = '{"certificateSha256":null}'; 'text instead of a list' = "{`"certificateSha256`":`"$p1`"}"
        'too short' = '{"certificateSha256":["ABC"]}'; 'SHA-1' = "{`"certificateSha256`":[`"$('0123456789' * 4)`"]}"; 'placeholder' = "{`"certificateSha256`":[`"$('0' * 64)`"]}"
        'line break after it' = "{`"certificateSha256`":[`"$p1\n`"]}"; 'one good, one bad' = "{`"certificateSha256`":[`"$p1`",`"x`"]}"; 'number' = '{"certificateSha256":[1]}'
        'three' = "{`"certificateSha256`":[`"$p1`",`"$p2`",`"$other`"]}"; 'two objects' = "[{`"certificateSha256`":[`"$p1`"]},{`"certificateSha256`":[]}]"
    }
    foreach ($k in $bads.Keys) { $bads[$k] | Out-File $tp -Encoding utf8; Assert (-not (Get-TrustedPublishers $tp).Ok) "unusable list: $k" }
    Remove-Item -LiteralPath $tp
    Assert (Test-SignatureRequired $tp) 'no install record -> signature required'
    foreach ($r in @(@('{"signed":false}', $false), @('{"signed":true}', $true), @('{"version":"1.0.0"}', $true), @('{"signed":"false"}', $true), @('{"signed":0}', $true), @('{"signed":null}', $true), @('{"signed":fal', $true), @('', $true))) {
        $r[0] | Out-File $tp -Encoding utf8
        Assert ((Test-SignatureRequired $tp) -eq $r[1]) "install record $($r[0]) -> signature required: $($r[1])"
    }
} finally { Remove-Item -LiteralPath $tp -Force -ErrorAction SilentlyContinue }
Assert ((Get-TrustedPublishers $shipped).Ok) 'the shipped publisher list is readable'
$preview = Get-ToolkitReleasePreview @{body=('x' * 700)}
Assert ($preview.Length -eq 600) 'release preview bounded'
Write-Host '== update decision ==' -ForegroundColor Cyan
function New-FakeRelease([string]$Tag, [string]$Base = 'https://github.com/test3457890/PC-Security-Toolkit/releases/download/v9', [switch]$Pre, [switch]$NoSums) {
    $a = @([pscustomobject]@{ name = 'PC Security Toolkit Setup.exe'; browser_download_url = "$Base/PC.Security.Toolkit.Setup.exe" })
    if (-not $NoSums) { $a += [pscustomobject]@{ name = 'SHA256SUMS.txt'; browser_download_url = "$Base/SHA256SUMS.txt" } }
    return [pscustomobject]@{ tag_name = $Tag; draft = $false; prerelease = [bool]$Pre; assets = $a }
}
Assert ((Get-UpdateDecision '1.0.0' $null).Action -eq 'none') 'no release -> nothing'
Assert ((Get-UpdateDecision '1.0.0' (New-FakeRelease 'v1.0.0')).Action -eq 'none') 'same version -> nothing'
Assert ((Get-UpdateDecision '1.1.0' (New-FakeRelease 'v1.0.0')).Action -eq 'none') 'older release -> nothing'
$ask = Get-UpdateDecision '1.0.0' (New-FakeRelease 'v1.1.0')
Assert ($ask.Action -eq 'ask' -and $ask.Message -match '\?$') 'newer release -> ASK (never silent)'
Assert ((Get-UpdateDecision '1.0.0' (New-FakeRelease 'v1.1.0' -Pre)).Action -eq 'none') 'pre-release ignored'
Assert ((Get-UpdateDecision '1.0.0' (New-FakeRelease 'v1.1.0' -NoSums)).Action -eq 'none') 'no SHA256SUMS -> refused'
Assert ((Get-UpdateDecision '1.0.0' (New-FakeRelease 'v1.1.0' -Base 'https://evil.example/x')).Action -eq 'none') 'download outside this project -> refused'
Assert ((Get-UpdateDecision '1.0.0' (New-FakeRelease 'v1.1.0' -Base 'https://github.com/someone-else/PC-Security-Toolkit/releases/download/v9')).Action -eq 'none') 'download from another repo -> refused'

Write-Host '== install record ==' -ForegroundColor Cyan
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('pcst-inst-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Assert ((Get-InstalledToolkitVersion (Join-Path $tmp 'none.json')) -eq '0.0.0') 'no record -> 0.0.0'
    '{"version":"1.4.2"}' | Out-File (Join-Path $tmp 'r.json') -Encoding utf8
    Assert ((Get-InstalledToolkitVersion (Join-Path $tmp 'r.json')) -eq '1.4.2') 'reads the installed version'
    $steps = @(Get-InstallSteps $tmp '1.0.0' $false)
    Assert ($steps.Count -ge 2 -and @($steps | Where-Object { -not $_.Name -or -not $_.Do -or -not $_.Undo }).Count -eq 0) 'every install step has a name, Do and Undo'
    New-Item -ItemType Directory -Path (Join-Path $tmp 'Installer') | Out-Null
    & $steps[0].Do
    Assert ((Get-InstalledToolkitVersion (Get-InstallRecordPath $tmp)) -eq '1.0.0') 'install record step writes the version (temp folder)'
    & $steps[0].Undo
    Assert (-not (Test-Path (Get-InstallRecordPath $tmp))) 'its Undo removes it'
    $fail = @([ordered]@{ Name = 'a'; Do = { New-Item -ItemType File -Path (Join-Path $tmp 'a.txt') | Out-Null }.GetNewClosure(); Undo = { Remove-Item (Join-Path $tmp 'a.txt') }.GetNewClosure() },
              [ordered]@{ Name = 'b'; Do = { throw 'boom' }; Undo = { } })
    $ok = Invoke-InstallSteps $fail 6>$null
    Assert ((-not $ok) -and -not (Test-Path (Join-Path $tmp 'a.txt'))) 'a failing step undoes the steps before it'
} finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }

Write-Host '== data folders and uninstall plan ==' -ForegroundColor Cyan
$data = @(Get-InstallDataFolders)
Assert (@($data | Where-Object { $_ -match '^(Engine|Installer)' -or $_ -eq 'Tools' -or $_ -eq '' }).Count -eq 0) 'program folders (Engine, Installer, Tools root) are never made writable'
$keep = @(Get-UninstallDataPlan 'C:\PF\PCST' 'C:\Users\x\AppData\Local\PC Security Toolkit' $false '2026-12-17 1200')
Assert (@($keep | Where-Object Action -eq 'delete').Count -eq 0 -and @($keep | Where-Object { $_.To -match 'Kept after uninstall' }).Count -eq 4) 'default uninstall keeps your Logs, Reports, Config and Backups'
$rm = @(Get-UninstallDataPlan 'C:\PF\PCST' 'C:\Users\x\AppData\Local\PC Security Toolkit' $true 'x')
Assert (@($rm | Where-Object Action -eq 'move').Count -eq 0 -and @($rm | Where-Object { $_.Path -eq 'C:\Users\x\AppData\Local\PC Security Toolkit' }).Count -eq 1) '"Remove my settings and logs" deletes them'

Write-Host '== installer script (.iss) ==' -ForegroundColor Cyan
$iss = Get-Content -LiteralPath (Join-Path $root 'Installer\PC Security Toolkit.iss') -Raw
$ex = [regex]::Match($iss, 'Excludes:\s*"([^"]+)"').Groups[1].Value -split ','
foreach ($must in '\.git', '\Reports\*', '\Dist\*', '\Tools\GeoIP\*', '\Logs\*', '\Config\*', '\Backups\*', '\Tests\*') { Assert ($ex -contains $must) "installer never ships $must" }
Assert ($iss -match '(?m)^DefaultDirName=\{autopf\}\\PC Security Toolkit' -and $iss -match '(?m)^PrivilegesRequired=admin') 'per-machine install to Program Files'
foreach ($s in 'Start Here', 'Watch Mode', 'Network Rescue', 'Recovery Mode') { Assert ($iss -match [regex]::Escape("{group}\$s")) "Start menu shortcut: $s" }
foreach ($m in [regex]::Matches($iss, 'Filename: "\{app\}\\([^"]+)"')) { Assert (Test-Path -LiteralPath (Join-Path $root $m.Groups[1].Value)) "shortcut target exists: $($m.Groups[1].Value)" }
Assert ($iss -match 'Install Steps\.ps1' -and $iss -match 'Uninstall Steps\.ps1' -and $iss -match 'RemoveUserData') 'runs install steps, uninstall steps, and offers "Remove my settings and logs"'
Assert ($iss -match 'MB_DEFBUTTON2') 'keeping your data is the default answer'
Assert ($iss -notmatch 'Trusted') 'the installer script does not change the trusted publisher'

Write-Host '== one-file installer keeps your data on update ==' -ForegroundColor Cyan
$cmdSrc = Get-Content -LiteralPath (Join-Path $root 'Install-PC-Security-Toolkit.cmd') -Raw
$keepList = [regex]::Match($cmdSrc, '\$preserveDirs = @\(([^)]*)\)').Groups[1].Value
foreach ($d in (Get-InstallDataFolders)) { Assert ($keepList -match [regex]::Escape("'$d'")) "update keeps: $d" }
Assert ($keepList -notmatch "'Engine'|'Installer'|'Docs'") 'update never keeps (and so never freezes) program folders'
Write-Host '== workflow and code rules ==' -ForegroundColor Cyan
$wf = Get-Content -LiteralPath (Join-Path $root '.github\workflows\build-installer.yml') -Raw
Assert ($wf -match '(?m)^permissions:\s*\r?\n\s+contents: read') 'build workflow is read-only'
Assert (@([regex]::Matches($wf, 'uses:\s*\S+@([0-9a-f]+)\b') | Where-Object { $_.Groups[1].Value.Length -ne 40 }).Count -eq 0 -and $wf -match 'uses:') 'actions pinned by commit SHA'
Assert ($wf -notmatch '(?i)gh release|create-release|action-gh-release|softprops') 'never publishes a GitHub Release'
Assert ($wf -match "vars\.SIGNING_ENABLED == 'true'") 'signing step only when SIGNING_ENABLED is true'
Assert ($wf -match 'Get-TrustedPublishers' -and $wf -match '(?s)Get-TrustedPublishers.*exit 1') 'signing stops when no trusted publisher is set up'
$uc = Get-Content -LiteralPath (Join-Path $root 'Engine\Update Check.ps1') -Raw
Assert (@([regex]::Matches($uc, 'https://[^\s"''/]+') | ForEach-Object { $_.Value -replace '\\\.', '.' } | Sort-Object -Unique) -join ',' -eq 'https://api.github.com,https://github.com') 'Update Check talks to GitHub only'
Assert ($uc -match "MessageBox\]::Show\(\`$d\.Message" -and $uc.IndexOf('MessageBox]::Show($d.Message') -lt $uc.IndexOf('Invoke-WebRequest')) 'asks before any download'
foreach ($f in 'Engine\Update Check.ps1', 'Installer\Install Steps.ps1', 'Installer\Uninstall Steps.ps1', 'Tests\Installer Smoke Test.ps1') {
    $src = Get-Content -LiteralPath (Join-Path $root $f) -Raw
    $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$e)
    Assert (@($e).Count -eq 0 -and $src -notmatch '[^\x00-\x7F]') "$f parses and is ASCII"
}
Assert ((Get-Content -LiteralPath (Join-Path $root 'Tests\Installer Smoke Test.ps1') -Raw) -match "GITHUB_ACTIONS -ne 'true'") 'the real install test refuses to run outside GitHub'

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures installer test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll installer tests passed." -ForegroundColor Green
