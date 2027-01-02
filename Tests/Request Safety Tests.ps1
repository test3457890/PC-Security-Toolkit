# Request Safety Tests.ps1 - tests for Engine\Request Safety.ps1 and the Ollama cloud check.
# Fake data only; writes only in a new temp folder.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Request Safety Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Request Safety.ps1')
. (Join-Path $root 'Engine\Phone Home Policy.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== Methods ==' -ForegroundColor Cyan
Assert (Test-OwnerMethod '/api/scan' 'GET') 'reading with GET is allowed'
Assert (Test-OwnerMethod '/api/family-lock' 'POST') 'changing with POST is allowed'
foreach ($p in '/api/family-lock', '/api/execute', '/api/clean-caches', '/api/unknown', '/API/SCAN') { Assert (-not (Test-OwnerMethod $p 'GET')) "GET $p is refused" }
foreach ($m in 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'get', '') { Assert (-not (Test-OwnerMethod '/api/scan' $m)) "method '$m' is refused" }

Write-Host '== Private values ==' -ForegroundColor Cyan
foreach ($name in "Bob's & Ann's <WiFi>", 'Cafe "5G"', 'back\slash', 'plain') {
    $json = @{ n = $name } | ConvertTo-Json -Compress
    foreach ($form in (Get-RedactionForms $name)) { $json = [regex]::Replace($json, [regex]::Escape($form), 'HIDDEN', 'IgnoreCase') }
    Assert ($json -eq '{"n":"HIDDEN"}') "hidden inside JSON: $name"
}
Assert (@(Get-RedactionForms '').Count -eq 0) 'nothing to hide gives nothing'
Assert (@(Get-RedactionForms 'plain').Count -eq 1) 'a plain name has one form'

Write-Host '== Cloud models ==' -ForegroundColor Cyan
foreach ($n in 'gpt-oss:120b-cloud', 'x:cloud', 'X:CLOUD') { Assert (Test-OllamaCloudModel @{ name = $n }) "$n is a cloud model" }
Assert (Test-OllamaCloudModel ([pscustomobject]@{ name = 'mine:latest'; remote_host = 'https://ollama.com:443' })) 'a copied cloud model is found by its remote host'
Assert (Test-OllamaCloudModel ([pscustomobject]@{ name = 'mine:latest'; remote_model = 'gpt-oss:120b' })) 'a copied cloud model is found by its remote model'
foreach ($n in 'gemma3:1b', 'cloudy:7b', 'llama3.2', 'nextcloud') { Assert (-not (Test-OllamaCloudModel @{ name = $n })) "$n runs on this PC" }

$dir = Join-Path ([IO.Path]::GetTempPath()) ('PCST request safety ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    Write-Host '== Saving files ==' -ForegroundColor Cyan
    $f = Join-Path $dir 'new folder\settings [1].json'
    Write-TextFileSafely $f '{"a":1}'
    Assert ([IO.File]::ReadAllText($f) -eq '{"a":1}') 'creates the folder and the file'
    Write-TextFileSafely $f '{"a":2}'
    Assert ([IO.File]::ReadAllText($f) -eq '{"a":2}') 'replaces the old file'
    Assert (@(Get-ChildItem -LiteralPath (Split-Path $f) -Force).Count -eq 1) 'leaves no temporary file'
    $hold = [IO.File]::Open($f, 'Open', 'Read', 'None')
    $message = ''
    try { Write-TextFileSafely $f '{"a":3}' } catch { $message = $_.Exception.Message } finally { $hold.Dispose() }
    if ($env:OS -eq 'Windows_NT') {
        Assert ($message -match '^settings \[1\]\.json could not be saved\. ') 'a file in use gives a clear error'
        Assert ([IO.File]::ReadAllText($f) -eq '{"a":2}') 'a failed save keeps the old file'
        Assert (@(Get-ChildItem -LiteralPath (Split-Path $f) -Force).Count -eq 1) 'a failed save leaves no temporary file'
    }

    Write-Host '== Family Plan file ==' -ForegroundColor Cyan
    $f = Join-Path $dir 'family settings.json'
    Assert ((Get-FamilyRefusal (Get-FamilyFileState $f) $false) -eq '') 'no file: open, no PIN yet'
    foreach ($bad in '', '{"pinHash":"a', '[]', '"x"', 'null', '5') {
        [IO.File]::WriteAllText($f, $bad)
        Assert ((Get-FamilyRefusal (Get-FamilyFileState $f) $true) -match 'damaged') "damaged file stays locked: '$bad'"
    }
    [IO.File]::WriteAllText($f, '{"pinHash":"a","pinSalt":"b"}')
    Assert ((Get-FamilyRefusal (Get-FamilyFileState $f) $false) -match 'PIN') 'PIN set: locked'
    Assert ((Get-FamilyRefusal (Get-FamilyFileState $f) $true) -eq '') 'PIN entered: open'

    Write-Host '== Snapshot file ==' -ForegroundColor Cyan
    $f = Join-Path $dir 'snap.json'
    Assert (-not (Test-SnapshotFile $f)) 'missing file is not a snapshot'
    Assert (-not (Test-SnapshotFile '')) 'no path is not a snapshot'
    [IO.File]::WriteAllText($f, '{"Format":"PC Secur')
    Assert (-not (Test-SnapshotFile $f)) 'half-written file is not a snapshot'
    [IO.File]::WriteAllText($f, '{"Format":"PC Security Toolkit snapshot"}')
    Assert (Test-SnapshotFile $f) 'complete file is a snapshot'
} finally { Remove-Item -LiteralPath $dir -Recurse -Force }

if ($script:Failures) { Write-Host "$($script:Failures) check(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All Request Safety checks passed.' -ForegroundColor Green
