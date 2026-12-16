# Read-only evidence of which Windows integrations exist on this machine.
# Changes nothing: no scan, no task, no VM, no setting. Prints JSON for the CI log.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine/Browser Inventory.ps1')
. (Join-Path $root 'Engine/Owner Review Policy.ps1')
function Try-Get([scriptblock]$Block) { try { & $Block } catch { 'unavailable: ' + $_.Exception.Message.Split([Environment]::NewLine)[0] } }

$mp = Try-Get { $s = Get-MpComputerStatus -ErrorAction Stop; @{ amService = $s.AMServiceEnabled; realTime = $s.RealTimeProtectionEnabled; signatureAgeDays = $s.AntivirusSignatureAge; tamperProtected = $s.IsTamperProtected } }
$defenderCli = Try-Get {
    $candidates = @(Get-ChildItem (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform') -Directory -ErrorAction Stop | Sort-Object Name -Descending | Select-Object -First 1 | ForEach-Object { Join-Path $_.FullName 'MpCmdRun.exe' }) + (Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe')
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c) { $sig = Get-AuthenticodeSignature -LiteralPath $c; return @{ path = $c; signature = [string]$sig.Status; microsoftSigner = ($sig.SignerCertificate.Subject -match "O=Microsoft Corporation") } } }
    'not found'
}
$firewall = Try-Get { @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { @{ name = $_.Name; enabled = [string]$_.Enabled } }) }
$consent = @{}
foreach ($cap in @('webcam','microphone','location')) {
    $key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap"
    $consent[$cap] = Try-Get { if (Test-Path $key) { [string](Get-ItemProperty -Path $key -Name Value -ErrorAction Stop).Value } else { 'key absent' } }
}
$scheduler = Try-Get { @{ cmdlets = [bool](Get-Command Register-ScheduledTask -ErrorAction Stop); service = [string](Get-Service Schedule -ErrorAction Stop).Status } }
$hyperv = Try-Get { $f = Get-Command Get-VM -ErrorAction SilentlyContinue; if (-not $f) { 'Hyper-V PowerShell module not installed' } else { @{ vms = @(Get-VM -ErrorAction Stop).Count } } }
$sandbox = Try-Get { @{ exe = (Test-Path (Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe')); feature = [string](Get-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -ErrorAction Stop).State } }
$storage = Try-Get { @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object { $cap = Get-DisposalCapability -MediaType ([string]$_.MediaType) -BusType ([string]$_.BusType); @{ media = [string]$_.MediaType; bus = [string]$_.BusType; fileOverwrite = $cap.fileOverwrite } }) }
$vendors = Try-Get { @{
    malwarebytes = (Test-Path (Join-Path $env:ProgramFiles 'Malwarebytes\Anti-Malware\mbam.exe'))
    hitmanPro = (Test-Path (Join-Path $env:ProgramFiles 'HitmanPro\HitmanPro.exe'))
} }
$os = Try-Get { $o = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; @{ caption = $o.Caption; build = $o.BuildNumber; productType = $o.ProductType } }
[ordered]@{
    os = $os; defender = $mp; defenderCli = $defenderCli; firewall = $firewall; privacyConsentStore = $consent
    taskScheduler = $scheduler; hyperV = $hyperv; windowsSandbox = $sandbox; storage = $storage
    thirdPartyScannersInstalled = $vendors; browserInventory = @(Get-ToolkitBrowserInventory)
} | ConvertTo-Json -Depth 6
