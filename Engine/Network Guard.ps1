<#
  Network Guard.ps1 - shared, read-only helpers. Dot-source it; it changes nothing by itself.

  Why this exists (incident, December 2026): a hardening session set the
  "WinHTTP Web Proxy Auto-Discovery Service" (WinHttpAutoProxySvc) to Disabled.
  Nothing broke until the next restart, three weeks later. On Windows 11 Wi-Fi depends on it:
      WlanSvc (WLAN AutoConfig) -> Wcmsvc (Windows Connection Manager) -> WinHttpAutoProxySvc
  so Wi-Fi vanished with error 1068 ("The dependency service or group failed to start").

  This file provides:
    $NetworkCriticalServices        services that must never be set to Disabled, with Windows defaults
    Find-ProtectedServiceDisable    scan script text for attempts to disable one of them
    Get-ServiceDependencyChain      walk a service's real dependencies (lookup is injectable for tests)
    Find-ChainBreak                 the disabled service(s) that stop a chain from starting
    Select-RescueSubnet             pick a private /24 that overlaps nothing already on the PC
#>

# Start values: 0 Boot, 1 System, 2 Automatic, 3 Manual, 4 Disabled.
# Default = the Windows 11 default start value. Only "Disabled" is treated as a problem;
# Manual vs Automatic differences are reported but never "fixed" automatically.
$NetworkCriticalServices = [ordered]@{
    'WlanSvc'             = @{ Default = 2; Why = 'WLAN AutoConfig: Wi-Fi itself' }
    'Wcmsvc'              = @{ Default = 2; Why = 'Windows Connection Manager: Wi-Fi and mobile hotspot depend on it' }
    'WinHttpAutoProxySvc' = @{ Default = 3; Why = 'WinHTTP Auto-Proxy: Windows Connection Manager depends on it (turn off WPAD with WpadOverride, not by disabling this)' }
    'Dhcp'                = @{ Default = 2; Why = 'DHCP Client: gets an IP address on every network' }
    'Dnscache'            = @{ Default = 2; Why = 'DNS Client: name lookups' }
    'NSI'                 = @{ Default = 2; Why = 'Network Store Interface: most networking depends on it' }
    'nsiproxy'            = @{ Default = 1; Why = 'NSI proxy driver' }
    'Tcpip'               = @{ Default = 0; Why = 'TCP/IP driver' }
    'Afd'                 = @{ Default = 1; Why = 'Winsock driver' }
    'RpcSs'               = @{ Default = 2; Why = 'Remote Procedure Call: required by nearly everything' }
    'RpcEptMapper'        = @{ Default = 2; Why = 'RPC Endpoint Mapper' }
    'DcomLaunch'          = @{ Default = 2; Why = 'DCOM Server Process Launcher' }
    'nativewifip'         = @{ Default = 3; Why = 'Native Wi-Fi filter driver' }
    'Ndisuio'             = @{ Default = 3; Why = 'NDIS user-mode I/O driver used by WLAN AutoConfig' }
    'vwifibus'            = @{ Default = 3; Why = 'Virtual Wi-Fi bus driver' }
    'netprofm'            = @{ Default = 3; Why = 'Network List Service: network profiles' }
    'NlaSvc'              = @{ Default = 3; Why = 'Network Location Awareness' }
    'Netman'              = @{ Default = 3; Why = 'Network Connections' }
    'iphlpsvc'            = @{ Default = 2; Why = 'IP Helper' }
    'BFE'                 = @{ Default = 2; Why = 'Base Filtering Engine: the firewall and IPsec need it' }
    'mpssvc'              = @{ Default = 2; Why = 'Windows Defender Firewall' }
}

function Get-StartName([int]$Start) {
    switch ($Start) { 0 { 'Boot' } 1 { 'System' } 2 { 'Automatic' } 3 { 'Manual' } 4 { 'Disabled' } default { "Unknown($Start)" } }
}

# ------------------------------------------------------------------------------
# Script scanning: catches the common ways a script can persistently disable a service.
# Stop-Service alone is not persistent and is not flagged.
# This is pattern matching, not proof: a determined or obfuscated script can still evade
# it. Scripts that build or download code at run time while also touching services are
# refused as "cannot verify" rather than trusted.
# ------------------------------------------------------------------------------
function Find-ProtectedServiceDisable {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [string[]]$Protected = @($NetworkCriticalServices.Keys))
    $hits = @()
    # Backtick line continuations make one command span lines; join them first.
    $joined = [regex]::Replace($Text, '`[ \t]*\r?\n', ' ')
    $lines = $joined -split "`r?`n"
    # Simple string variables anywhere in the script: $svc = 'Name' or $list = @('A','B').
    $vars = @{}
    foreach ($m in [regex]::Matches($joined, '(?im)^\s*\$(\w+)\s*=\s*(?:@\(|\[string\[\]\]\s*)?\s*((?:[''"][^''"\r\n]*[''"]\s*,?\s*)+)\)?\s*;?\s*$')) {
        $vars[$m.Groups[1].Value.ToLowerInvariant()] = ([regex]::Matches($m.Groups[2].Value, '[''"]([^''"]*)[''"]') | ForEach-Object { $_.Groups[1].Value }) -join ' '
    }
    $disablePatterns = @(
        # Set-Service -StartupType and its aliases (-StartMode, -SM, -ST), abbreviations and colon syntax; 4 = Disabled.
        '(?i)-(?:Star\w*|StartMode|SM|ST)\s*(?::\s*|\s+)[''"]?(?:Disabled|4)\b',
        '(?i)ServiceStartMode\]\s*::\s*Disabled\b',
        '(?i)\bStartMode\s*=?\s*[''"]?Disabled\b',
        '(?i)\bstart=\s*[''"]?disabled\b',
        '(?i)ChangeStartMode\s*\(?\s*[''"]?Disabled',
        '(?i)\bServices\\[^\s''"]+[''"]?\s+.*\bStart\b.*?(-Value|/d)\s+[''"]?4\b',
        '(?i)-Name\s+[''"]?Start[''"]?\s+.*-Value\s+[''"]?(?:0x0*)?4\b',
        '(?i)-Value\s+[''"]?(?:0x0*)?4[''"]?\s+.*-Name\s+[''"]?Start[''"]?(?:\s|$)',
        '(?i)/v\s+[''"]?Start[''"]?\s+.*?/d\s+[''"]?(?:0x0*)?4\b',
        '(?i)SetValue\s*\(.*[''"]Start[''"]\s*,\s*(?:\[int\])?\s*(?:0x0*)?4\b'
    )
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line -match '^\s*#') { continue }
        $isDisable = $false
        foreach ($p in $disablePatterns) { if ($line -match $p) { $isDisable = $true; break } }
        if (-not $isDisable) { continue }
        # The service can be named on the same line, in a list a few lines above (foreach ($s in @(...))),
        # or in a variable assigned anywhere in the script.
        $from = [Math]::Max(0, $i - 3)
        $window = ($lines[$from..$i] | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
        foreach ($v in [regex]::Matches($window, '\$(\w+)')) {
            $key = $v.Groups[1].Value.ToLowerInvariant()
            if ($vars.ContainsKey($key)) { $window += "`n" + $vars[$key] }
        }
        foreach ($name in $Protected) {
            $n = [regex]::Escape($name)
            if ($window -match "(?i)(^|[^A-Za-z0-9_$])$n([^A-Za-z0-9_]|$)") {
                $hits += [pscustomobject]@{ Service = $name; LineNumber = $i + 1; Line = $line.Trim(); Why = $NetworkCriticalServices[$name].Why }
            }
        }
    }
    # Code built or fetched at run time cannot be checked. Refuse it when the script also
    # touches service configuration or names a protected service.
    $code = ($lines | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    $dynamic = '(?i)(-EncodedCommand\b|\s-e(?:nc?)?\s+[A-Za-z0-9+/=]{16,}|FromBase64String|Invoke-Expression|(^|[\s;|(&])iex(\s|\(|$)|ScriptBlock\]\s*::\s*Create|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Start-BitsTransfer|Add-Type)'
    $servicey = '(?i)(Set-Service|\bsc(\.exe)?\s+config|ChangeStartMode|CurrentControlSet\\+Services|Win32_Service|ServiceStartMode|StartupType)'
    $namesProtected = @($Protected | Where-Object { $code -match "(?i)(^|[^A-Za-z0-9_$])$([regex]::Escape($_))([^A-Za-z0-9_]|$)" }).Count -gt 0
    if ($code -match $dynamic -and ($code -match $servicey -or $namesProtected)) {
        $lineNo = 0
        for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -notmatch '^\s*#' -and $lines[$i] -match $dynamic) { $lineNo = $i + 1; break } }
        $hits += [pscustomobject]@{ Service = '(cannot verify)'; LineNumber = $lineNo; Line = $(if ($lineNo) { $lines[$lineNo - 1].Trim() } else { '' }); Why = 'The script builds, decodes or downloads code at run time and also changes services, so the guard cannot see what it would do.' }
    }
    # One hit per service and line.
    return @($hits | Sort-Object Service, LineNumber -Unique)
}

# ------------------------------------------------------------------------------
# Dependency chain. $Lookup takes a service name and returns
#   @{ Exists = $true; Start = <int>; State = 'Running'|'Stopped'|...; DependOnService = @(...) }
# or $null when the service does not exist.
# ------------------------------------------------------------------------------
function Get-LiveServiceInfo([string]$Name) {
    $p = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -ErrorAction SilentlyContinue
    if (-not $p -or $null -eq $p.Start) { return $null }
    $state = 'Unknown'
    $q = sc.exe query $Name 2>$null | Select-String 'STATE'
    if ($q) { $state = (($q.Line -split '\s+') | Where-Object { $_ } | Select-Object -Last 1) }
    $exit = $null
    $e = sc.exe query $Name 2>$null | Select-String 'WIN32_EXIT_CODE'
    if ($e -and $e.Line -match ':\s*(\d+)') { $exit = [int]$Matches[1] }
    return @{ Exists = $true; Start = [int]$p.Start; State = $state; ExitCode = $exit; DependOnService = @($p.DependOnService | Where-Object { $_ }) }
}

function Get-ServiceDependencyChain {
    param([Parameter(Mandatory)][string]$Name, [scriptblock]$Lookup = { param($n) Get-LiveServiceInfo $n }, [int]$MaxDepth = 8)
    $seen = @{}
    $script:ChainOut = @()
    function Walk([string]$n, [int]$depth, [string]$parent) {
        $key = $n.ToLowerInvariant()
        if ($seen.ContainsKey($key) -or $depth -gt $MaxDepth) { return }
        $seen[$key] = $true
        $info = & $Lookup $n
        if (-not $info) {
            $script:ChainOut += ([pscustomobject]@{ Name = $n; Depth = $depth; Parent = $parent; Exists = $false; Start = $null; StartName = 'Missing'; State = 'Missing'; ExitCode = $null; DependsOn = @() })
            return
        }
        $script:ChainOut += ([pscustomobject]@{ Name = $n; Depth = $depth; Parent = $parent; Exists = $true; Start = [int]$info.Start; StartName = (Get-StartName $info.Start)
                                    State = [string]$info.State; ExitCode = $info.ExitCode; DependsOn = @($info.DependOnService) })
        foreach ($d in @($info.DependOnService)) { if ($d) { Walk $d ($depth + 1) $n } }
    }
    Walk $Name 0 ''
    $result = $script:ChainOut; $script:ChainOut = @()
    return $result
}

# A chain is broken by any dependency that is Disabled or missing. The deepest one is the root cause.
function Find-ChainBreak([object[]]$Chain) {
    $bad = @($Chain | Where-Object { -not $_.Exists -or $_.Start -eq 4 })
    return @($bad | Sort-Object Depth -Descending)
}

# ------------------------------------------------------------------------------
# Subnet choice for a direct cable between two PCs.
# ------------------------------------------------------------------------------
function ConvertTo-IPv4UInt([string]$Ip) {
    $b = ([Net.IPAddress]::Parse($Ip)).GetAddressBytes()
    return ([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]
}

function Test-IPv4Overlap([string]$IpA, [int]$PrefixA, [string]$IpB, [int]$PrefixB) {
    $p = [Math]::Min($PrefixA, $PrefixB)
    if ($p -le 0) { return $true }
    $mask = [uint32]([uint64]4294967295 -shl (32 - $p) -band 4294967295)
    return (((ConvertTo-IPv4UInt $IpA) -band $mask) -eq ((ConvertTo-IPv4UInt $IpB) -band $mask))
}

# $Existing: objects with IPAddress and PrefixLength (Get-NetIPAddress output works).
# Link-local (169.254/16) and loopback are ignored: they never route anywhere.
function Select-RescueSubnet {
    param([object[]]$Existing = @(), [string[]]$Candidates = @('192.168.250.0', '10.250.250.0', '172.31.250.0', '192.168.251.0', '10.251.251.0'))
    $real = @($Existing | Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^(169\.254\.|127\.)' -and $_.IPAddress -match '^\d+\.\d+\.\d+\.\d+$' })
    foreach ($c in $Candidates) {
        $clash = $false
        foreach ($e in $real) { if (Test-IPv4Overlap $c 24 $e.IPAddress ([int]$e.PrefixLength)) { $clash = $true; break } }
        if (-not $clash) {
            $base = $c -replace '\.0$', ''
            return [pscustomobject]@{ Network = $c; PrefixLength = 24; HelperIp = "$base.1"; TargetIp = "$base.2" }
        }
    }
    return $null
}

# ------------------------------------------------------------------------------
# Tweak/debloat tool traces (used by Tweak Tool Audit.ps1 and Network Rescue.ps1).
# None of these tools is bundled or downloaded by the toolkit.
# ------------------------------------------------------------------------------
$TweakTools = [ordered]@{
    'Win11Debloat' = @{
        Page          = 'https://github.com/Raphire/Win11Debloat'
        Paths         = @('%LOCALAPPDATA%\Win11Debloat\Logs\Win11Debloat.log', '%LOCALAPPDATA%\Win11Debloat\LastUsedSettings.json',
                          '%LOCALAPPDATA%\Win11Debloat\Backups', '%LOCALAPPDATA%\Win11Debloat')
        RestorePoints = @('Restore point created by Win11Debloat')
        Notes         = 'Keeps a transcript log and registry backups under %LOCALAPPDATA%\Win11Debloat.'
    }
    'WinUtil' = @{
        Page          = 'https://github.com/ChrisTitusTech/winutil'
        Paths         = @('%LOCALAPPDATA%\winutil')
        RestorePoints = @('System Restore Point created by WinUtil')
        Notes         = 'Its "Services" tweak sets CscService, DiagTrack, SharedAccess (ICS) and others to Disabled.'
    }
    'ShutUp10' = @{
        Page          = 'https://www.oo-software.com/en/shutup10'
        Paths         = @('%USERPROFILE%\Downloads\OOSU10*.exe', '%USERPROFILE%\Desktop\OOSU10*.exe', '%LOCALAPPDATA%\winutil\OOSU10*.exe',
                          '%USERPROFILE%\Downloads\ooshutup10*.cfg', '%USERPROFILE%\Desktop\ooshutup10*.cfg')
        RestorePoints = @()
        Notes         = 'Portable, so it leaves few traces. Look for the program file and exported settings (.cfg).'
    }
}

function Find-TweakToolTraces {
    param([object[]]$RestorePoints = @())
    $found = @()
    foreach ($name in $TweakTools.Keys) {
        $t = $TweakTools[$name]
        $evidence = @()
        foreach ($p in $t.Paths) {
            $expanded = [Environment]::ExpandEnvironmentVariables($p)
            foreach ($item in @(Get-Item -Path $expanded -ErrorAction SilentlyContinue)) {
                $evidence += "File: $($item.FullName) (changed $($item.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))"
            }
        }
        foreach ($rp in @($RestorePoints)) {
            foreach ($want in $t.RestorePoints) {
                if ([string]$rp.Description -eq $want) { $evidence += "Restore point: '$($rp.Description)' ($($rp.CreationTime))" }
            }
        }
        $found += [pscustomobject]@{ Tool = $name; Detected = ($evidence.Count -gt 0); Evidence = @($evidence | Select-Object -Unique); Notes = $t.Notes }
    }
    return $found
}

# Event 7040 = "The start type of the X service was changed from A to B". Changes made by editing
# the registry directly do NOT create this event, so an empty list does not prove nothing changed.
function Get-StartTypeChanges([int]$Days = 60) {
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7040; StartTime = (Get-Date).AddDays(-$Days) } -ErrorAction SilentlyContinue
    $out = @()
    foreach ($e in @($events)) {
        $m = ($e.Message -replace '\s+', ' ')
        $svc = $null; $from = $null; $to = $null
        if ($m -match 'start type of the (.+?) service was changed from (.+?) to (.+?)\.') { $svc = $Matches[1]; $from = $Matches[2]; $to = $Matches[3] }
        # The event names the service by display name; map it back to the real name when possible.
        if ($svc) { $real = Get-Service -DisplayName $svc -ErrorAction SilentlyContinue | Select-Object -First 1; if ($real) { $svc = $real.Name } }
        $sid = if ($e.UserId) { $e.UserId.Value } else { '' }
        # Windows flips some services between demand and auto by itself (BITS, IsolationSession, TrustedInstaller).
        $routine = ($sid -eq 'S-1-5-18' -and $to -ne 'disabled')
        $out += [pscustomobject]@{ Time = $e.TimeCreated; Service = $svc; From = $from; To = $to; By = $sid; Routine = $routine }
    }
    return $out
}

function Get-DisabledCriticalServices {
    $out = @()
    foreach ($name in $NetworkCriticalServices.Keys) {
        $info = Get-LiveServiceInfo $name
        if ($info -and $info.Start -eq 4) {
            $out += [pscustomobject]@{ Service = $name; Start = 'Disabled'; Default = (Get-StartName $NetworkCriticalServices[$name].Default); Why = $NetworkCriticalServices[$name].Why }
        }
    }
    return $out
}

function Invoke-TweakAudit([int]$Days = 60) {
    $rps = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue)
    $changes = @(Get-StartTypeChanges $Days)
    return [ordered]@{
        Computer            = $env:COMPUTERNAME
        Time                = (Get-Date).ToString('s')
        ToolTraces          = @(Find-TweakToolTraces -RestorePoints $rps)
        DisabledCritical    = @(Get-DisabledCriticalServices)
        DisabledByChange    = @($changes | Where-Object { $_.To -eq 'disabled' })
        OtherChanges        = @($changes | Where-Object { $_.To -ne 'disabled' -and -not $_.Routine })
        RestorePoints       = @($rps | ForEach-Object { [ordered]@{ Time = [string]$_.CreationTime; Description = $_.Description } })
        Limitation          = 'Changes made directly in the registry are not logged as event 7040. A missing event is not proof.'
    }
}
