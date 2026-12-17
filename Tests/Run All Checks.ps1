# Run All Checks.ps1 - runs on this PC the same checks GitHub runs, so a result can be verified
# independently of GitHub's machines. Changes nothing on the PC: every suite it runs uses fake data.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Run All Checks.ps1"
#   ... -SkipPython      skip the Python suite (about 8 minutes)
#
# What each GitHub job means here:
#   powershell-policy          -> every "Tests/*.ps1" step listed in guest-checks.yml (read from the file,
#                                 so this list never goes out of date)
#   guest-http (ubuntu, windows) -> the Python suite: python -m unittest discover -s Tests -p "test_*.py"
#                                 The same command on both. (A macOS job ran it too until 2026-12-17; it was
#                                 dropped because the toolkit is Windows-first and GitHub's Mac runners kept stalling.)
#   (extra) Engine syntax      -> every Engine/*.ps1 parses, the page's JavaScript passes node --check,
#                                 and Engine/*.ps1 and Tests/*.ps1 are ASCII only (Build Plan rule).
param([switch]$SkipPython)
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Name, [bool]$Ok, [string]$Detail, [timespan]$Took) {
    $results.Add([pscustomobject]@{ Check = $Name; Result = $(if ($Ok) { 'PASS' } else { 'FAIL' }); Seconds = [int]$Took.TotalSeconds; Detail = $Detail })
    Write-Host ('  {0}  {1}' -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Name) -ForegroundColor $(if ($Ok) { 'Green' } else { 'Red' })
}

Write-Host 'PowerShell suites (the GitHub "powershell-policy" job)' -ForegroundColor Cyan
$wf = Get-Content -LiteralPath (Join-Path $root '.github\workflows\guest-checks.yml') -Encoding UTF8
$suites = @($wf | ForEach-Object { if ($_ -match "run: '& `"\./(Tests/[^`"]+\.ps1)`"'") { $Matches[1] } } | Select-Object -Unique)
if (-not $suites.Count) { Add-Result 'read guest-checks.yml' $false 'No PowerShell test steps found in the workflow.' ([timespan]::Zero) }
foreach ($s in $suites) {
    $t = [Diagnostics.Stopwatch]::StartNew()
    $out = powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root $s) 2>&1 | Out-String
    $ok = ($LASTEXITCODE -eq 0) -and ($out -notmatch '\bFAIL\b')
    $fail = (($out -split "`r?`n") | Where-Object { $_ -match '\bFAIL\b' } | Select-Object -First 3) -join ' / '
    Add-Result $s $ok $fail $t.Elapsed
}

Write-Host 'Engine syntax' -ForegroundColor Cyan
$t = [Diagnostics.Stopwatch]::StartNew(); $bad = @()
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $root 'Engine') -Filter '*.ps1') {
    $e = $null; [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$e)
    if (@($e).Count) { $bad += "$($f.Name): $($e[0].Message)" }
}
Add-Result 'Engine/*.ps1 parse' (-not $bad.Count) ($bad -join ' / ') $t.Elapsed
$t = [Diagnostics.Stopwatch]::StartNew()
$nonAscii = @(Select-String -Path (Join-Path $root 'Engine\*.ps1'), (Join-Path $root 'Tests\*.ps1') -Pattern '[^\x00-\x7F]' | ForEach-Object { "$($_.Filename):$($_.LineNumber)" })
Add-Result 'ASCII-only .ps1 files' (-not $nonAscii.Count) (($nonAscii | Select-Object -First 5) -join ', ') $t.Elapsed
$t = [Diagnostics.Stopwatch]::StartNew()
if (Get-Command node -ErrorAction SilentlyContinue) {
    $html = [IO.File]::ReadAllText((Join-Path $root 'Engine\Live Toolkit.html'))
    $js = ([regex]::Matches($html, '(?s)<script>(.*?)</script>') | ForEach-Object { $_.Groups[1].Value }) -join "`n"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('pcst-check-' + [guid]::NewGuid().ToString('N') + '.js')
    [IO.File]::WriteAllText($tmp, $js)
    $nodeOut = node --check $tmp 2>&1 | Out-String; $ok = $LASTEXITCODE -eq 0
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    Add-Result 'Live Toolkit.html JavaScript (node --check)' $ok (($nodeOut -split "`r?`n" | Where-Object { $_ -match 'Error' } | Select-Object -First 1)) $t.Elapsed
} else { Add-Result 'Live Toolkit.html JavaScript (node --check)' $false 'Node.js is not installed.' $t.Elapsed }

if (-not $SkipPython) {
    Write-Host 'Python suite (the GitHub "guest-http" job on ubuntu and windows; takes about 8 minutes)' -ForegroundColor Cyan
    $t = [Diagnostics.Stopwatch]::StartNew()
    $py = (Get-Command python -ErrorAction SilentlyContinue)
    if (-not $py) { Add-Result 'python -m unittest (guest-http)' $false 'Python is not installed.' $t.Elapsed }
    else {
        $out = python -m unittest discover -s Tests -p "test_*.py" 2>&1 | Out-String
        $ran = [regex]::Match($out, 'Ran (\d+) tests').Groups[1].Value
        $tail = (($out -split "`r?`n") | Where-Object { $_ -match '^(OK|FAILED)' } | Select-Object -Last 1)
        $first = (($out -split "`r?`n") | Where-Object { $_ -match '^(FAIL|ERROR): ' } | Select-Object -First 3) -join ' / '
        Add-Result "python -m unittest (guest-http): $ran tests, $tail" ($LASTEXITCODE -eq 0) $first $t.Elapsed
    }
}

$failed = @($results | Where-Object Result -eq 'FAIL')
Write-Host ''
$results | Format-Table Result, Seconds, Check -AutoSize | Out-Host
foreach ($f in $failed) { if ($f.Detail) { Write-Host "$($f.Check): $($f.Detail)" -ForegroundColor Red } }
if ($failed.Count) { Write-Host "$($failed.Count) check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "All $($results.Count) checks passed on this PC." -ForegroundColor Green
