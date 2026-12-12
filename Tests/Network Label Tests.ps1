# Network Label Tests.ps1 - pure tests for Engine\Network Label Library.ps1. Fake data only; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Network Label Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Network Label Library.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}

Write-Host '== Network key ==' -ForegroundColor Cyan
$k = Get-NetworkKey 'MyHomeWiFi' 'aa-bb-cc-dd-ee-ff'
Assert ($k -eq 'MyHomeWiFi|AABBCCDDEEFF') 'name plus normalised gateway MAC'
Assert ((Get-NetworkKey 'MyHomeWiFi' 'AA:BB:CC:DD:EE:FF') -eq $k) 'colon and dash MAC forms match'
Assert ($null -eq (Get-NetworkKey 'MyHomeWiFi' $null)) 'no gateway MAC: no key'
Assert ($null -eq (Get-NetworkKey 'MyHomeWiFi' '00-00-00-00-00-00')) 'empty MAC: no key'
Assert ($null -eq (Get-NetworkKey $null 'aa-bb-cc-dd-ee-ff')) 'no profile name: no key'

Write-Host '== Label ==' -ForegroundColor Cyan
$labels = @{ $k = 'Home'; 'School WiFi|112233445566' = 'School' }
Assert ((Resolve-NetworkLabel $k $labels 'Private') -eq 'Home') 'labelled home network'
Assert ((Resolve-NetworkLabel 'Cafe|AABBCCDDEEFF' $labels 'Public') -eq 'Public') 'unlabelled network is Public'
Assert ((Resolve-NetworkLabel $null $labels 'Private') -eq 'Public') 'unknown network is Public'
$twin = Get-NetworkKey 'MyHomeWiFi' '02-11-22-33-44-55'
Assert ((Resolve-NetworkLabel $twin $labels 'Private') -eq 'Public') 'same Wi-Fi name, different gateway (evil twin or spoofing): Public'
Assert ((Resolve-NetworkLabel $k $labels 'DomainAuthenticated') -eq 'Work') 'company domain network is never Home'
Assert ((Resolve-NetworkLabel $k @{ $k = 'Bogus' } 'Private') -eq 'Public') 'invalid stored label: Public'

Write-Host '== Feature rules ==' -ForegroundColor Cyan
Assert (Test-NetworkFeatureAllowed 'DeviceScan' 'Home') 'device scan on Home'
foreach ($l in 'School', 'Work', 'Public') {
    Assert (-not (Test-NetworkFeatureAllowed 'DeviceScan' $l)) "no device scan on $l"
    Assert (-not (Test-NetworkFeatureAllowed 'NetworkBait' $l)) "no network bait on $l"
    Assert (-not (Test-NetworkFeatureAllowed 'RouterCheck' $l)) "no router checks on $l"
    Assert (Test-NetworkFeatureAllowed 'SpyCheck' $l) "spy check on $l"
    Assert (Test-NetworkFeatureAllowed 'Defend' $l) "defend buttons on $l"
}
Assert (-not (Test-NetworkFeatureAllowed 'Unknown' 'Home')) 'unknown feature is refused'

Write-Host '== Store (temp file) ==' -ForegroundColor Cyan
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("netlabel-test-{0}.json" -f [guid]::NewGuid())
try {
    Assert ((Import-NetworkLabels $tmp).Count -eq 0) 'missing file: no labels'
    Set-NetworkLabel $k 'Home' $tmp
    Set-NetworkLabel 'School WiFi|112233445566' 'School' $tmp
    $back = Import-NetworkLabels $tmp
    Assert ($back[$k] -eq 'Home' -and $back['School WiFi|112233445566'] -eq 'School') 'labels saved and read back'
    $threw = $false; try { Set-NetworkLabel $k 'Party' $tmp } catch { $threw = $true }
    Assert $threw 'invalid label refused'
    $threw = $false; try { Set-NetworkLabel $null 'Home' $tmp } catch { $threw = $true }
    Assert $threw 'network without a key cannot be labelled'
} finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures Network Label test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll Network Label tests passed." -ForegroundColor Green
