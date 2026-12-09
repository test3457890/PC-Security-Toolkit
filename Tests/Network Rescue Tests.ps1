# Network Rescue Tests.ps1 - pure tests for Engine\Network Guard.ps1. Uses fake data; changes nothing.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\Network Rescue Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Network Guard.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green }
    else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function Hits([string]$Text) { @(Find-ProtectedServiceDisable -Text $Text | ForEach-Object Service) }

Write-Host '== Guard: scripts that disable network-critical services are caught ==' -ForegroundColor Cyan
Assert ((Hits 'Set-Service -Name WinHttpAutoProxySvc -StartupType Disabled') -contains 'WinHttpAutoProxySvc') 'Set-Service -StartupType Disabled'
Assert ((Hits 'sc.exe config WinHttpAutoProxySvc start= disabled') -contains 'WinHttpAutoProxySvc') 'sc.exe config start= disabled'
Assert ((Hits 'sc config "Wcmsvc" start= disabled') -contains 'Wcmsvc') 'sc config with quotes'
Assert ((Hits "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc' -Name Start -Value 4") -contains 'WinHttpAutoProxySvc') 'registry Start = 4 (PowerShell)'
Assert ((Hits 'reg add HKLM\SYSTEM\CurrentControlSet\Services\Wcmsvc /v Start /t REG_DWORD /d 4 /f') -contains 'Wcmsvc') 'registry Start = 4 (reg.exe)'
Assert ((Hits "foreach (`$s in @('DiagTrack','WlanSvc')) {`n    Set-Service `$s -StartupType Disabled`n}") -contains 'WlanSvc') 'service named in a list above the loop'
Assert ((Hits 'Get-Service Dnscache | Set-Service -StartupType Disabled') -contains 'Dnscache') 'pipeline form'
Assert ((Hits 'set-service -name dhcp -startuptype disabled') -contains 'Dhcp') 'case-insensitive'

Write-Host '== Guard: safe scripts are allowed ==' -ForegroundColor Cyan
Assert ((Hits 'Set-Service -Name "TermService", "WinRM", "LMS", "RemoteRegistry" -StartupType Disabled').Count -eq 0) 'Travel Hardening services'
Assert ((Hits "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad' -Name WpadOverride -Value 1").Count -eq 0) 'WPAD turned off the safe way'
Assert ((Hits 'Set-Service WinHttpAutoProxySvc -StartupType Manual').Count -eq 0) 'set to Manual'
Assert ((Hits '# Set-Service WinHttpAutoProxySvc -StartupType Disabled').Count -eq 0) 'commented-out line'
Assert ((Hits 'Set-Service -Name DhcpServerX -StartupType Disabled').Count -eq 0) 'similar but different service name'
Assert ((Hits 'Stop-Service WlanSvc').Count -eq 0) 'Stop-Service is not persistent'

Write-Host '== Toolkit scripts pass the guard ==' -ForegroundColor Cyan
$scan = @(Get-ChildItem (Join-Path $root 'Profiles'), (Join-Path $root 'Engine') -Filter *.ps1 -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^Network (Guard|Rescue)' })
foreach ($f in $scan) { Assert ((Hits ([IO.File]::ReadAllText($f.FullName))).Count -eq 0) "$($f.Directory.Name)\$($f.Name)" }

Write-Host '== Dependency chain ==' -ForegroundColor Cyan
$fake = @{
    WlanSvc             = @{ Exists = $true; Start = 2; State = 'STOPPED'; DependOnService = @('nativewifip', 'RpcSs', 'Ndisuio', 'Wcmsvc') }
    nativewifip         = @{ Exists = $true; Start = 3; State = 'RUNNING'; DependOnService = @() }
    RpcSs               = @{ Exists = $true; Start = 2; State = 'RUNNING'; DependOnService = @('RpcEptMapper', 'DcomLaunch') }
    RpcEptMapper        = @{ Exists = $true; Start = 2; State = 'RUNNING'; DependOnService = @('RpcSs') }   # a cycle must not loop
    DcomLaunch          = @{ Exists = $true; Start = 2; State = 'RUNNING'; DependOnService = @() }
    Ndisuio             = @{ Exists = $true; Start = 3; State = 'RUNNING'; DependOnService = @() }
    Wcmsvc              = @{ Exists = $true; Start = 2; State = 'STOPPED'; DependOnService = @('RpcSs', 'NSI', 'WinHttpAutoProxySvc') }
    NSI                 = @{ Exists = $true; Start = 2; State = 'RUNNING'; DependOnService = @('rpcss', 'nsiproxy') }
    nsiproxy            = @{ Exists = $true; Start = 1; State = 'RUNNING'; DependOnService = @() }
    WinHttpAutoProxySvc = @{ Exists = $true; Start = 4; State = 'STOPPED'; DependOnService = @('Dhcp', 'Dnscache') }
    Dhcp                = @{ Exists = $true; Start = 2; State = 'RUNNING'; DependOnService = @('NSI', 'Afd', 'Tdx') }
    Afd                 = @{ Exists = $true; Start = 1; State = 'RUNNING'; DependOnService = @() }
    Dnscache            = @{ Exists = $true; Start = 2; State = 'RUNNING'; DependOnService = @('nsi') }
}
$lookup = { param($n) foreach ($k in $fake.Keys) { if ($k -ieq $n) { return $fake[$k] } }; return $null }.GetNewClosure()
$chain = @(Get-ServiceDependencyChain -Name WlanSvc -Lookup $lookup)
$names = @($chain | ForEach-Object Name)
Assert ($names -contains 'WinHttpAutoProxySvc') 'walks down to WinHttpAutoProxySvc'
Assert (@($names | Where-Object { $_ -ieq 'RpcSs' }).Count -eq 1) 'each service listed once (cycles and repeats handled)'
$break = @(Find-ChainBreak $chain)
Assert ($break.Count -eq 2 -and $break[0].Name -eq 'Tdx' -and -not $break[0].Exists) 'a missing dependency is reported (deepest first)'
Assert (@($break | Where-Object { $_.Name -eq 'WinHttpAutoProxySvc' -and $_.Start -eq 4 }).Count -eq 1) 'the disabled service is reported'
$fake['WinHttpAutoProxySvc'].Start = 3; $fake['Dhcp'].DependOnService = @('NSI', 'Afd')
Assert (@(Find-ChainBreak @(Get-ServiceDependencyChain -Name WlanSvc -Lookup $lookup)).Count -eq 0) 'healthy chain has no break'

Write-Host '== Subnet picker ==' -ForegroundColor Cyan
function Ip($a, $p) { [pscustomobject]@{ IPAddress = $a; PrefixLength = $p } }
$p = Select-RescueSubnet -Existing @((Ip '192.168.4.27' 22), (Ip '192.168.56.1' 24), (Ip '172.20.208.1' 20), (Ip '169.254.235.114' 16))
Assert ($p.Network -eq '192.168.250.0' -and $p.HelperIp -eq '192.168.250.1' -and $p.TargetIp -eq '192.168.250.2') 'typical home laptop gets 192.168.250.0/24'
$p = Select-RescueSubnet -Existing @((Ip '192.168.250.9' 24), (Ip '10.1.2.3' 8))
Assert ($p.Network -eq '172.31.250.0') 'skips a used /24 and an overlapping /8'
$p = Select-RescueSubnet -Existing @((Ip '192.168.0.10' 16))
Assert ($p.Network -eq '10.250.250.0') 'a /16 covering 192.168.250.x is avoided'
Assert ($null -eq (Select-RescueSubnet -Existing @((Ip '1.2.3.4' 0)))) 'nothing free returns null'
Assert (Test-IPv4Overlap '10.0.0.1' 8 '10.250.250.0' 24) 'overlap check'
Assert (-not (Test-IPv4Overlap '192.168.4.0' 22 '192.168.250.0' 24)) 'non-overlap check'

Write-Host '== Service list ==' -ForegroundColor Cyan
foreach ($n in 'WinHttpAutoProxySvc', 'Wcmsvc', 'WlanSvc', 'Dhcp', 'Dnscache', 'NSI') { Assert ($NetworkCriticalServices.Contains($n)) "$n is protected" }
Assert ($NetworkCriticalServices['WinHttpAutoProxySvc'].Default -eq 3) 'WinHttpAutoProxySvc default is Manual'

Write-Host ''
if ($script:Failures) { Write-Host "$($script:Failures) test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All Network Rescue tests passed.' -ForegroundColor Green
