<#
  Network Rescue.ps1 - find out why Wi-Fi or networking is broken, and repair what is safe to repair.
  Works with no internet. Writes its reports into the toolkit folder (a USB stick is fine).

  Modes:
    Diagnose (default)  Read-only. Walks the real Windows service dependency chain behind Wi-Fi,
                        DHCP and DNS, finds disabled services, reads the System log, checks the
                        adapters, radio, proxy, firewall and tweak-tool traces. Changes nothing.
    Fix                 Puts DISABLED network-critical services back to their Windows default start
                        type (with a timestamped backup of each service key), re-enables a disabled
                        Wi-Fi adapter, then tries to start the Wi-Fi chain. Asks you to type FIX first.
                        Never restarts the PC. Never resets the network stack.
    Check               Quick pass/fail: services running, Wi-Fi up, gateway, DNS and HTTPS.

  Options:
    -OutDir <folder>    Where reports and backups go (default: <toolkit>\Reports\Network Rescue\<PC>)
    -Json               Print the result as JSON only (used by Rescue Link and by AI helpers)
    -NoPrompt           Skip the typed FIX confirmation (Rescue Link asks on the helper PC instead)
    -LibraryOnly        Dot-source the functions without running anything

  Real case this was built from: WlanSvc -> Wcmsvc -> WinHttpAutoProxySvc (Disabled) = error 1068.
  Changing a start type in the registry only takes effect after a restart (SCM reads it at boot),
  so "1058: service is disabled" right after a fix means: restart once.
#>
param(
    [ValidateSet('Diagnose','Fix','Check')][string]$Mode = 'Diagnose',
    [string]$OutDir = '',
    [switch]$Json,
    [switch]$NoPrompt,
    [switch]$LibraryOnly
)

$RescueEngineDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $RescueEngineDir 'Network Guard.ps1')
$HaveAudit = [bool](Get-Command Invoke-TweakAudit -ErrorAction SilentlyContinue)

$ChainRoots = @('WlanSvc', 'Dhcp', 'Dnscache', 'NlaSvc')
$StartWord  = @{ 0 = 'boot'; 1 = 'system'; 2 = 'auto'; 3 = 'demand'; 4 = 'disabled' }

function Test-IsAdmin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

function Get-WifiAdapters {
    @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {
        $_.PhysicalMediaType -match '802\.11' -or $_.NdisPhysicalMedium -eq 9 -or $_.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN|802\.11'
    } | Where-Object { $_.InterfaceDescription -notmatch 'Virtual|Wi-Fi Direct' })
}

function New-Finding([string]$Severity, [string]$Title, [string]$Detail, [string]$Fix) {
    [pscustomobject]@{ Severity = $Severity; Title = $Title; Detail = $Detail; Fix = $Fix }
}

function Get-NetworkRescueReport {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $boot = if ($os) { $os.LastBootUpTime } else { (Get-Date).AddDays(-1) }
    $findings = @()

    # 1. Service dependency chains
    $chains = [ordered]@{}
    $rootCauses = @{}
    foreach ($root in $ChainRoots) {
        $chain = @(Get-ServiceDependencyChain -Name $root)
        $chains[$root] = $chain
        $breaks = @(Find-ChainBreak $chain)
        foreach ($b in $breaks) {
            if ($rootCauses.ContainsKey($b.Name)) { continue }
            $rootCauses[$b.Name] = $true
            $path = @(); $n = $b
            while ($n) { $path += $n.Name; $n = $chain | Where-Object { $_.Name -eq $n.Parent } | Select-Object -First 1 }
            [array]::Reverse($path)
            $def = if ($NetworkCriticalServices.Contains($b.Name)) { Get-StartName $NetworkCriticalServices[$b.Name].Default } else { 'its Windows default' }
            if ($b.Exists) {
                $findings += (New-Finding 'Critical' "$($b.Name) is Disabled, so $root cannot start" ("Chain: " + ($path -join ' -> ') + ". Windows reports error 1068 for everything above it.") "Fix sets $($b.Name) back to $def, then restart once.")
            } else {
                $findings += (New-Finding 'Critical' "$($b.Name) is missing, so $root cannot start" ("Chain: " + ($path -join ' -> ')) 'A missing system service usually needs DISM /RestoreHealth and SFC (Recovery Mode > Repair).')
            }
        }
        $top = $chain | Select-Object -First 1
        if ($top -and $top.Exists -and $top.Start -ne 4 -and $top.State -ne 'RUNNING' -and $breaks.Count -eq 0 -and $top.Start -eq 2) {
            $findings += (New-Finding 'Warning' "$root is set to start automatically but is not running" "State $($top.State), last exit code $($top.ExitCode)." 'Run Fix to try starting it, or look at the System log events below.')
        }
    }

    # 2. Every network-critical service that is Disabled, even outside the chains above
    $disabled = @()
    foreach ($name in $NetworkCriticalServices.Keys) {
        $i = Get-LiveServiceInfo $name
        if ($i -and $i.Start -eq 4) {
            $disabled += [pscustomobject]@{ Service = $name; Default = (Get-StartName $NetworkCriticalServices[$name].Default); Why = $NetworkCriticalServices[$name].Why }
            if (-not $rootCauses.ContainsKey($name)) {
                $findings += (New-Finding 'Critical' "$name is Disabled" $NetworkCriticalServices[$name].Why "Fix sets it back to $(Get-StartName $NetworkCriticalServices[$name].Default).")
            }
        }
    }

    # 3. Service Control Manager failures since the last boot
    $scm = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7000, 7001, 7003, 7023; StartTime = $boot } -MaxEvents 60 -ErrorAction SilentlyContinue |
        ForEach-Object { [pscustomobject]@{ Time = $_.TimeCreated.ToString('s'); Id = $_.Id; Message = (($_.Message -replace '\s+', ' ').Trim()) } })
    $netScm = @($scm | Where-Object { $m = $_.Message; @($NetworkCriticalServices.Keys + @('WLAN AutoConfig','Windows Connection Manager','WinHTTP','DHCP','DNS Client')) | Where-Object { $m -match [regex]::Escape($_) } })

    # 4. Adapters
    $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.HardwareInterface -or $_.InterfaceDescription -match 'Wi-?Fi|Wireless|Ethernet' } |
        ForEach-Object { [pscustomobject]@{ Name = $_.Name; Description = $_.InterfaceDescription; Status = [string]$_.Status; LinkSpeed = [string]$_.LinkSpeed; Mac = $_.MacAddress; Hardware = [bool]$_.HardwareInterface } })
    $wifi = @(Get-WifiAdapters)
    if ($wifi.Count -eq 0) {
        $findings += (New-Finding 'Critical' 'No Wi-Fi adapter is visible to Windows' 'The driver may be missing, the card may be switched off in BIOS/firmware or by a hardware switch, or the hardware failed.' 'Check Device Manager (View > Show hidden devices). Install the maker''s driver, copied over on USB or the Rescue Link cable.')
    }
    foreach ($w in $wifi) {
        if ([string]$w.Status -eq 'Disabled') { $findings += (New-Finding 'Critical' "Wi-Fi adapter '$($w.Name)' is disabled" $w.InterfaceDescription 'Fix enables it again.') }
        elseif ([string]$w.Status -eq 'Not Present') { $findings += (New-Finding 'Critical' "Wi-Fi adapter '$($w.Name)' is not present" 'Windows remembers it but cannot see the hardware now.' 'Check BIOS wireless settings, the hardware switch, or reseat/replace the card.') }
    }
    $pnp = @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'Wi-?Fi|Wireless|WLAN|802\.11' -and $_.FriendlyName -notmatch 'Virtual|Direct' } |
        ForEach-Object { [pscustomobject]@{ Name = $_.FriendlyName; Status = [string]$_.Status; Problem = [string]$_.Problem; InstanceId = $_.InstanceId } })
    foreach ($p in $pnp) { if ($p.Status -ne 'OK' -and $p.Status -ne 'Unknown') { $findings += (New-Finding 'Warning' "Device Manager reports a problem with $($p.Name)" "Status $($p.Status), problem $($p.Problem)." 'Reinstall the maker''s Wi-Fi driver.') } }
    $driver = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue | Where-Object { $_.DeviceClass -eq 'NET' -and $_.DeviceName -match 'Wi-?Fi|Wireless|WLAN' -and $_.DeviceName -notmatch 'Virtual|Direct' } |
        ForEach-Object { [pscustomobject]@{ Device = $_.DeviceName; Version = $_.DriverVersion; Date = [string]$_.DriverDate; Inf = $_.InfName; Provider = $_.DriverProviderName } })

    # 5. IP, gateway, profiles, radio, proxy, firewall, hosts
    $ipv4 = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Interface = $_.InterfaceAlias; IPAddress = $_.IPAddress; PrefixLength = $_.PrefixLength; Origin = [string]$_.PrefixOrigin } })
    foreach ($a in $ipv4) { if ($a.IPAddress -like '169.254.*' -and ($wifi | Where-Object { $_.Name -eq $a.Interface -and [string]$_.Status -eq 'Up' })) {
        $findings += (New-Finding 'Warning' "Wi-Fi is connected but only has a 169.254 address" 'DHCP did not answer. The router, DHCP Client service, or a static setting may be the cause.' 'Check the DHCP Client service and the router; try forgetting and re-joining the network.') } }
    $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Interface = $_.InterfaceAlias; NextHop = $_.NextHop; Metric = $_.RouteMetric } })
    $profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Interface = $_.InterfaceAlias; Category = [string]$_.NetworkCategory; IPv4 = [string]$_.IPv4Connectivity } })
    $radio = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\RadioManagement\SystemRadioState' -ErrorAction SilentlyContinue).'(default)'
    if ($radio -eq 1) { $findings += (New-Finding 'Warning' 'Airplane mode appears to be on' 'SystemRadioState = 1.' 'Turn off Airplane mode in Quick Settings.') }
    $winhttp = ((netsh.exe winhttp show proxy 2>$null) -join ' ') -replace '\s+', ' '
    if ($winhttp -match 'Proxy Server\(s\)\s*:\s*(\S+)') { $findings += (New-Finding 'Warning' "A system (WinHTTP) proxy is set: $($Matches[1])" 'Unexpected proxies can break or intercept connections.' 'If you did not set it: netsh winhttp reset proxy') }
    $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($ie -and $ie.ProxyEnable -eq 1) { $findings += (New-Finding 'Warning' "A user proxy is switched on: $($ie.ProxyServer)" 'Unexpected proxies can break or intercept connections.' 'Settings > Network & internet > Proxy.') }
    if ($ie -and $ie.AutoConfigURL) { $findings += (New-Finding 'Warning' "A proxy script is set: $($ie.AutoConfigURL)" 'Unexpected proxy scripts can redirect traffic.' 'Settings > Network & internet > Proxy.') }
    $fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Profile = $_.Name; Enabled = [string]$_.Enabled; DefaultInbound = [string]$_.DefaultInboundAction; DefaultOutbound = [string]$_.DefaultOutboundAction } })
    foreach ($f in $fw) {
        if ($f.Enabled -eq 'False') { $findings += (New-Finding 'Warning' "Firewall is off for the $($f.Profile) profile" '' 'Turn it back on in Windows Security.') }
        if ($f.DefaultOutbound -eq 'Block') { $findings += (New-Finding 'Warning' "Firewall blocks all outgoing traffic on the $($f.Profile) profile" 'This stops every app that has no allow rule.' 'Review outbound rules before changing the default.') }
    }
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $hostsEntries = @(Get-Content -LiteralPath $hostsPath -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*\d' })
    if ($hostsEntries.Count -gt 0) { $findings += (New-Finding 'Info' "The hosts file has $($hostsEntries.Count) entries" 'Entries can block or redirect websites.' 'Review them; Recovery Mode > HostsReset restores the default.') }

    $pending = [ordered]@{
        CBS       = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
        WU        = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        FileMoves = [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
    }
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $defender = if ($mp) { [ordered]@{ Antivirus = $mp.AntivirusEnabled; RealTime = $mp.RealTimeProtectionEnabled; Tamper = $mp.IsTamperProtected; Signatures = [string]$mp.AntivirusSignatureLastUpdated } } else { $null }

    # 6. Tweak tools and who changed what
    $audit = $null
    if ($HaveAudit) {
        $audit = Invoke-TweakAudit 60
        foreach ($t in @($audit.ToolTraces | Where-Object Detected)) { $findings += (New-Finding 'Info' "$($t.Tool) was used on this PC" ($t.Evidence -join '; ') 'Check which services it changed (see DisabledByChange).') }
        foreach ($c in @($audit.DisabledByChange | Where-Object { $NetworkCriticalServices.Keys -contains $_.Service })) {
            $findings += (New-Finding 'Critical' "$($c.Service) was switched to Disabled on $($c.Time)" "Changed by $($c.By)." 'Fix sets it back.')
        }
    }

    $order = @{ Critical = 0; Warning = 1; Info = 2 }
    return [ordered]@{
        Tool          = 'PC Security Toolkit - Network Rescue'
        Version       = 1
        Mode          = 'Diagnose'
        Computer      = $env:COMPUTERNAME
        Time          = (Get-Date).ToString('s')
        IsAdmin       = (Test-IsAdmin)
        OS            = if ($os) { "$($os.Caption) build $($os.BuildNumber)" } else { '' }
        Model         = if ($cs) { "$($cs.Manufacturer) $($cs.Model)" } else { '' }
        LastBoot      = if ($os) { $os.LastBootUpTime.ToString('s') } else { '' }
        Findings      = @($findings | Sort-Object { $order[$_.Severity] })
        DisabledCritical = $disabled
        Chains        = $chains
        ScmErrorsSinceBoot = $netScm
        Adapters      = $adapters
        WifiDevices   = $pnp
        WifiDriver    = $driver
        IPv4          = $ipv4
        DefaultRoutes = $routes
        Profiles      = $profiles
        Firewall      = $fw
        PendingReboot = $pending
        Defender      = $defender
        TweakAudit    = $audit
        Note          = 'Read-only diagnosis. Nothing was changed.'
    }
}

function Invoke-NetworkCheck {
    $script:CheckTests = @()
    function T([string]$Name, [bool]$Ok, [string]$Detail) { $script:CheckTests += [pscustomobject]@{ Test = $Name; Pass = $Ok; Detail = $Detail } }
    foreach ($s in @('WinHttpAutoProxySvc', 'Wcmsvc', 'WlanSvc', 'Dhcp', 'Dnscache')) {
        $i = Get-LiveServiceInfo $s
        if ($s -eq 'WinHttpAutoProxySvc') { T "$s not disabled" ($i -and $i.Start -ne 4) "start $(if ($i) { Get-StartName $i.Start })"; continue }
        T "$s running" ($i -and $i.State -eq 'RUNNING') "state $(if ($i) { $i.State } else { 'missing' })"
    }
    $wifi = @(Get-WifiAdapters | Where-Object { [string]$_.Status -eq 'Up' })
    T 'Wi-Fi connected' ($wifi.Count -gt 0) (($wifi | ForEach-Object { "$($_.Name) $($_.LinkSpeed)" }) -join ', ')
    $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop
    T 'Default gateway answers' ([bool]($gw -and (Test-Connection $gw -Count 2 -Quiet -ErrorAction SilentlyContinue))) "$gw"
    $dns = $null; try { $dns = (Resolve-DnsName www.msftconnecttest.com -Type A -ErrorAction Stop | Where-Object IPAddress | Select-Object -First 1).IPAddress } catch { }
    T 'DNS works' ([bool]$dns) "$dns"
    $https = $false; $detail = ''
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    try { $r = Invoke-WebRequest 'https://www.microsoft.com/' -Method Head -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop; $https = ($r.StatusCode -eq 200); $detail = "status $($r.StatusCode)" } catch { $detail = $_.Exception.Message }
    T 'HTTPS works' $https $detail
    return [ordered]@{ Tool = 'PC Security Toolkit - Network Rescue'; Mode = 'Check'; Computer = $env:COMPUTERNAME; Time = (Get-Date).ToString('s'); Pass = (-not ($script:CheckTests | Where-Object { -not $_.Pass })); Tests = $script:CheckTests }
}

function Invoke-NetworkFix([string]$BackupDir, [switch]$NoPrompt) {
    $plan = @()
    foreach ($name in $NetworkCriticalServices.Keys) {
        $i = Get-LiveServiceInfo $name
        if ($i -and $i.Start -eq 4) { $plan += [pscustomobject]@{ Kind = 'Service'; Name = $name; To = [int]$NetworkCriticalServices[$name].Default } }
    }
    foreach ($w in @(Get-WifiAdapters | Where-Object { [string]$_.Status -eq 'Disabled' })) { $plan += [pscustomobject]@{ Kind = 'Adapter'; Name = $w.Name; To = 'Enabled' } }
    $result = [ordered]@{ Tool = 'PC Security Toolkit - Network Rescue'; Mode = 'Fix'; Computer = $env:COMPUTERNAME; Time = (Get-Date).ToString('s'); Planned = $plan; Done = @(); Failed = @(); RestartNeeded = $false; Started = @(); Cancelled = $false }

    if (-not $Json) {
        Write-Host '== Network Rescue: repair plan ==' -ForegroundColor Cyan
        if (-not $plan.Count) { Write-Host '  Nothing to repair: no network-critical service is Disabled and no Wi-Fi adapter is disabled.' -ForegroundColor Green }
        foreach ($p in $plan) {
            if ($p.Kind -eq 'Service') { Write-Host "  Service $($p.Name): Disabled -> $(Get-StartName $p.To) (Windows default)" }
            else { Write-Host "  Wi-Fi adapter '$($p.Name)': Disabled -> Enabled" }
        }
        Write-Host '  Each service key is backed up first. Nothing is deleted. The PC is NOT restarted.' -ForegroundColor DarkGray
    }
    if ($plan.Count -and -not $NoPrompt) {
        $answer = Read-Host '  Type FIX and press Enter to make these changes (anything else cancels)'
        if ($answer -cne 'FIX') { $result.Cancelled = $true; return $result }
    }

    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    foreach ($p in $plan) {
        if ($p.Kind -eq 'Adapter') {
            try { Enable-NetAdapter -Name $p.Name -Confirm:$false -ErrorAction Stop; $result.Done += "Enabled Wi-Fi adapter '$($p.Name)'" }
            catch { $result.Failed += "Enable adapter '$($p.Name)': $($_.Exception.Message)" }
            continue
        }
        $file = Join-Path $BackupDir "$($p.Name) before fix $stamp.reg"
        reg.exe export "HKLM\SYSTEM\CurrentControlSet\Services\$($p.Name)" "$file" 2>$null | Out-Null
        if (-not (Test-Path -LiteralPath $file)) { $result.Failed += "Backup of $($p.Name) failed; not changed"; continue }
        # Supported way first. Some services (WinHttpAutoProxySvc) deny configuration changes even to
        # administrators by design; then the start value is written directly and needs a restart.
        sc.exe config $p.Name start= $StartWord[$p.To] 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $result.Done += "$($p.Name): start type set to $(Get-StartName $p.To) (backup: $file)" }
        else {
            try {
                Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($p.Name)" -Name Start -Value $p.To -Type DWord -ErrorAction Stop
                $result.Done += "$($p.Name): start value written as $(Get-StartName $p.To) in the registry (backup: $file). Takes effect after a restart."
                $result.RestartNeeded = $true
            } catch { $result.Failed += "$($p.Name): $($_.Exception.Message)" }
        }
    }

    # Try to bring Wi-Fi up now, deepest dependency first.
    foreach ($s in @('WinHttpAutoProxySvc', 'Wcmsvc', 'WlanSvc')) {
        $i = Get-LiveServiceInfo $s
        if (-not $i -or $i.State -eq 'RUNNING' -or $i.Start -eq 4) { continue }
        $out = (sc.exe start $s 2>&1) -join ' '
        Start-Sleep -Seconds 3
        $after = Get-LiveServiceInfo $s
        if ($after -and $after.State -eq 'RUNNING') { $result.Started += $s }
        elseif ($out -match '1058') { $result.RestartNeeded = $true }
    }
    return $result
}

if ($LibraryOnly) { return }

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------
$RootDir = Split-Path -Parent $RescueEngineDir
if (-not $OutDir) { $OutDir = Join-Path $RootDir "Reports\Network Rescue\$env:COMPUTERNAME" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format 'yyyy-MM-dd HHmmss'

switch ($Mode) {
    'Diagnose' { $result = Get-NetworkRescueReport }
    'Check'    { $result = Invoke-NetworkCheck }
    'Fix' {
        if (-not (Test-IsAdmin)) {
            $result = [ordered]@{ Mode = 'Fix'; Computer = $env:COMPUTERNAME; Error = 'Fix needs administrator rights. Nothing was changed.' }
        } else {
            $result = Invoke-NetworkFix -BackupDir (Join-Path $OutDir 'Backups') -NoPrompt:$NoPrompt
            if (-not $result.Cancelled) { $result.After = Invoke-NetworkCheck }
        }
    }
}

$file = Join-Path $OutDir "$stamp $($Mode.ToLower()).json"
$i = 1; while (Test-Path -LiteralPath $file) { $file = Join-Path $OutDir "$stamp $($Mode.ToLower()) ($i).json"; $i++ }
$text = $result | ConvertTo-Json -Depth 8
$text | Out-File -LiteralPath $file -Encoding utf8

if ($Json) { Write-Output $text; return }

Write-Host ''
switch ($Mode) {
    'Diagnose' {
        Write-Host "== Network Rescue: $($result.Computer)  ($($result.Model), $($result.OS)) ==" -ForegroundColor Cyan
        if (-not $result.IsAdmin) { Write-Host '  (Not administrator: a few checks may be incomplete.)' -ForegroundColor DarkGray }
        if (-not $result.Findings.Count) { Write-Host '  No problems found in services, adapters, proxy or firewall.' -ForegroundColor Green }
        foreach ($f in $result.Findings) {
            $c = switch ($f.Severity) { 'Critical' { 'Red' } 'Warning' { 'Yellow' } default { 'Gray' } }
            Write-Host "  [$($f.Severity)] $($f.Title)" -ForegroundColor $c
            if ($f.Detail) { Write-Host "      $($f.Detail)" -ForegroundColor DarkGray }
            if ($f.Fix) { Write-Host "      What to do: $($f.Fix)" }
        }
        if (@($result.Findings | Where-Object { $_.Severity -eq 'Critical' -and $_.Fix -match '^Fix ' }).Count) { Write-Host "`n  Run again and choose Fix to repair the items marked 'Fix ...'." -ForegroundColor Cyan }
    }
    'Check' {
        foreach ($t in $result.Tests) { Write-Host ("  {0,-5} {1}  {2}" -f $(if ($t.Pass) { 'PASS' } else { 'FAIL' }), $t.Test, $t.Detail) -ForegroundColor $(if ($t.Pass) { 'Green' } else { 'Red' }) }
        if ($result.Pass) { Write-Host '  All checks passed.' -ForegroundColor Green } else { Write-Host '  Some checks failed. Run Diagnose for details.' -ForegroundColor Yellow }
    }
    'Fix' {
        if ($result.Error) { Write-Host "  $($result.Error)" -ForegroundColor Red }
        elseif ($result.Cancelled) { Write-Host '  Cancelled. Nothing was changed.' -ForegroundColor Yellow }
        else {
            $result.Done | ForEach-Object { Write-Host "  done:   $_" -ForegroundColor Green }
            $result.Failed | ForEach-Object { Write-Host "  FAILED: $_" -ForegroundColor Red }
            if ($result.Started.Count) { Write-Host "  started: $($result.Started -join ', ')" -ForegroundColor Green }
            if ($result.RestartNeeded) { Write-Host "`n  RESTART NEEDED: Windows only reads these start types at boot. Restart, then run Check." -ForegroundColor Yellow }
        }
    }
}
Write-Host "  Saved: $file" -ForegroundColor DarkGray
