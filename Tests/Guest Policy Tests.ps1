$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# Parse all PowerShell sources without executing OS-changing code.
Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' | ForEach-Object {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors.Count) { throw "Parse errors in $($_.FullName): $($errors -join '; ')" }
}
. (Join-Path $root 'Engine/Guest Policy.ps1')
if ((ConvertFrom-GuestJson '{"authorized":true}').authorized -ne $true) { throw 'Valid object must parse.' }
foreach ($invalid in @('[]', '[{"authorized":true}]', 'null', 'true', '42', '"text"', '{broken')) {
    $rejected = $false
    try { ConvertFrom-GuestJson $invalid | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Non-object or malformed JSON must be rejected.' }
}
if ($null -ne (Get-ObservedFlag $null)) { throw 'Missing flag must be unknown.' }
if ((Get-ObservedFlag 0) -ne $false -or (Get-ObservedFlag 1) -ne $true) { throw 'Observed flags do not match.' }
if ($null -ne (Get-ObservedFirewall @())) { throw 'Unreadable firewall must be unknown.' }
$profiles = @('Domain','Private','Public') | ForEach-Object { [pscustomobject]@{ Name = $_; Enabled = 'True' } }
if ((Get-ObservedFirewall $profiles) -ne $true) { throw 'All enabled profiles expected true.' }
$profiles[0].Enabled = 'False'
if ((Get-ObservedFirewall $profiles) -ne $false) { throw 'Disabled profile expected false.' }
if ($null -ne (Get-ObservedFirewall @($profiles[0]))) { throw 'Partial profile query must be unknown.' }
$profiles[0].Enabled = 'NotConfigured'
if ($null -ne (Get-ObservedFirewall $profiles)) { throw 'Unrecognized state must be unknown.' }
function Assert-Decision($path, $method, $consent, $expected) {
    $actual = Get-GuestRequestDecision -Path $path -Method $method -Consented $consent
    if ($actual.Status -ne $expected) { throw "$method $path returned $($actual.Status), expected $expected" }
}
$source = Get-Content -LiteralPath (Join-Path $root 'Engine/Toolkit Server.ps1') -Raw
$routes = [regex]::Matches($source, "'(/api/[^']+)'\s*\{") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$allowed = @('/api/settings','/api/session','/api/consent','/api/scan','/api/cache-sizes','/api/shutdown')
foreach ($route in $routes) {
    if ($route -in $allowed) { continue }
    foreach ($consent in @($true, $false)) {
        foreach ($method in @('GET','POST','PUT','DELETE')) { Assert-Decision $route $method $consent 403 }
    }
}
Assert-Decision '/api/scan' 'GET' $false 409
Assert-Decision '/api/scan' 'GET' $true 200
Assert-Decision '/api/cache-sizes' 'GET' $false 409
Assert-Decision '/api/cache-sizes' 'GET' $true 200
Assert-Decision '/api/scan' 'POST' $true 405
Assert-Decision '/api/shutdown' 'GET' $true 405
Assert-Decision '/api/shutdown' 'POST' $false 200
Assert-Decision '/api/settings' 'POST' $true 405
Assert-Decision '/api/not-a-route' 'GET' $true 403
# Reopening an existing local server: only the exact same declared mode.
if (-not (Test-ToolkitReuse -RequestedMode 'guest' -ObservedMode 'guest' -StatusCode 200)) { throw 'Same guest mode should be reused.' }
foreach ($case in @(@('guest','owner',200), @('guest','',200), @('guest','Guest',200), @('guest','guest ',200), @('guest','guest',500), @('owner','guest',200), @('Owner','owner',200), @('', '', 200))) {
    if (Test-ToolkitReuse -RequestedMode $case[0] -ObservedMode $case[1] -StatusCode $case[2]) { throw "Must not reuse: $($case -join '/')" }
}
if ($source -notmatch "Test-ToolkitReuse -RequestedMode") { throw 'Server must check the declared mode before reopening.' }
if ($source -notmatch "X-Toolkit-Mode") { throw 'Server must declare its mode.' }
# Check integration placement in the server without starting its listener.
$gate = $source.IndexOf('$decision = Get-GuestRequestDecision')
$dispatch = $source.IndexOf('switch ($path)')
if ($gate -lt 0 -or $gate -gt $dispatch) { throw 'Guest policy must run before dispatch.' }
if ($source -notmatch 'if \(-not \$decision.Allowed\).*continue') { throw 'Denied requests must exit before dispatch.' }
Write-Output 'PASS: PowerShell parsing, all legacy route denials, consent and method policy. No OS actions executed.'

# Synthetic current-user browser metadata. No real browser files read.
. (Join-Path $root 'Engine/Browser Inventory.ps1')
$fixture = Join-Path ([IO.Path]::GetTempPath()) ("PCST-fixture-" + [guid]::NewGuid().ToString('N'))
try {
    $profile = Join-Path $fixture 'Google\Chrome\User Data\Default'
    New-Item -ItemType Directory -Path (Join-Path $profile 'Network'),(Join-Path $profile 'Cache'),(Join-Path $profile 'Extensions') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $profile 'Network\Cookies'),'PRIVATE-FIXTURE')
    $rows = @(Get-ToolkitBrowserInventory -LocalRoot $fixture -RoamingRoot $fixture)
    $browser = @($rows | Where-Object { $_.browser -eq 'Chrome' })[0]
    if ($browser.profiles -ne 1 -or $browser.cookieStores -ne 1 -or $browser.cacheFolders -ne 1) { throw 'Browser fixture counts mismatch.' }
    if (($rows | ConvertTo-Json -Depth 5) -match 'PRIVATE-FIXTURE|targets') { throw 'Guest browser metadata leaked fixture content or targets.' }
    $ownerRows = @(Get-ToolkitBrowserInventory -LocalRoot $fixture -RoamingRoot $fixture -IncludeScanTargets)
    if (@(($ownerRows | Where-Object { $_.browser -eq 'Chrome' }).targets).Count -ne 1) { throw 'Owner cache target missing.' }
} finally { if (Test-Path -LiteralPath $fixture) { Remove-Item -LiteralPath $fixture -Recurse -Force } }
Write-Output 'PASS: guest browser inventory fixtures.'
