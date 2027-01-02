# ==============================================================================
# Owner Mock Layer.ps1 - makes a TEMPORARY COPY of the Owner server safe to test.
#
# Tests\qa_harness.py copies Engine into a temp folder and loads this file into that copy
# after the real libraries. PowerShell runs a function before a cmdlet or program of the
# same name, so every command below that could change the PC, open a window or use the
# network is recorded in calls.jsonl instead of run. The real server code around it
# (routing, checks, messages, files in the temp folder) runs unchanged.
#
# It refuses to load outside the harness. Never copy it into Engine.
# ==============================================================================
if (-not $env:PCST_QA_ROOT -or -not (Test-Path -LiteralPath (Join-Path $env:PCST_QA_ROOT 'qa-sandbox.marker'))) { throw 'The mock layer only loads inside the QA harness.' }
$script:QaRoot = [IO.Path]::GetFullPath($env:PCST_QA_ROOT).TrimEnd('\')
if (-not [IO.Path]::GetFullPath($PSScriptRoot).StartsWith($script:QaRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'The mock layer only runs on a temporary copy.' }
$script:QaCalls = Join-Path $script:QaRoot 'calls.jsonl'
$script:QaFlags = Join-Path $script:QaRoot 'flags.json'

function Write-QaCall([string]$name, $detail) {
    $line = (@{ call = $name; detail = $detail } | ConvertTo-Json -Depth 6 -Compress) + "`n"
    [IO.File]::AppendAllText($script:QaCalls, $line)
}
function Get-QaFlag([string]$name) {
    try { return ([IO.File]::ReadAllText($script:QaFlags) | ConvertFrom-Json).$name } catch { return $null }
}
function Test-QaInside([string]$path) {
    try { return [IO.Path]::GetFullPath(($path -replace '^.*?::', '' -replace '[\*\?]', '_')).StartsWith($script:QaRoot + '\', [StringComparison]::OrdinalIgnoreCase) } catch { return $false }
}

# Some commands below are functions in Windows modules. Load those first, or loading them later
# would put the real command back in front of the mock.
foreach ($m in 'NetTCPIP', 'NetAdapter', 'NetSecurity', 'NetConnection', 'DnsClient', 'ScheduledTasks', 'Defender') { Import-Module $m -ErrorAction SilentlyContinue }

# ------------------------------------------------------------------ programs and windows
function Start-Process {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$FilePath, [Parameter(Position = 1)][string[]]$ArgumentList, [string]$Verb, [string]$WorkingDirectory, [string]$WindowStyle, [switch]$PassThru, [switch]$Wait)
    $script = ''
    if (($ArgumentList -join ' ') -match '-ScriptPath "([^"]+)"') { try { $script = [IO.File]::ReadAllText($Matches[1]) } catch {} }
    Write-QaCall 'Start-Process' @{ file = $FilePath; args = ($ArgumentList -join ' '); verb = $Verb; script = $script }
    if (Get-QaFlag 'launchFails') { Write-Error 'Mocked: Windows refused to start it.' }
}
function Start-VerifiedVendorProcess { Write-QaCall 'Start-VerifiedVendorProcess' "$args"; return @{ ok = $false; message = 'Mocked' } }
function Start-ScheduledTask { [CmdletBinding()] param([string]$TaskPath, [string]$TaskName) Write-QaCall 'Start-ScheduledTask' $TaskName }
function powershell.exe {
    $text = "$args"
    Write-QaCall 'powershell.exe' $text
    if ($text -match '-Mode Snapshot') {
        $global:LASTEXITCODE = 0
        if (Get-QaFlag 'snapshotFails') { $global:LASTEXITCODE = 1; return }
        $dir = Join-Path $script:QaRoot "PC Security Toolkit\Backups\$env:COMPUTERNAME"
        $null = [IO.Directory]::CreateDirectory($dir)
        $file = Join-Path $dir ("qa {0}.json" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
        [IO.File]::WriteAllText($file, (@{ Format = 'PC Security Toolkit snapshot'; Label = 'QA'; Created = '2027-01-01T00:00:00'; Elevated = $false } | ConvertTo-Json))
        return $file
    }
    $global:LASTEXITCODE = $(if (Get-QaFlag 'childFails') { 1 } else { 0 })
    return 'Mocked child PowerShell.'
}

# A network adapter without an IPv4 DNS server, as on the hosted Windows test computers.
function Get-NetAdapter {
    [CmdletBinding()] param([string]$Name, [switch]$Physical)
    if (Get-QaFlag 'adapterWithoutDns') { return [pscustomobject]@{ Name = 'QA'; ifIndex = 987654; Status = 'Up' } }
    NetAdapter\Get-NetAdapter @PSBoundParameters
}

# Direct tool starts (phone tools, speech, backup readers, the quick hack check).
function Invoke-Tool([string]$exe, [string]$arguments, [int]$timeoutMs = 8000) {
    Write-QaCall 'Invoke-Tool' @{ file = $exe; args = $arguments }
    return @{ ok = $false; out = ''; err = 'Mocked'; blocked = $false }
}
function Invoke-ToolWithInput([string]$exe, [string]$arguments, [string]$InputText, [int]$timeoutMs = 20000) {
    Write-QaCall 'Invoke-ToolWithInput' @{ file = $exe; args = $arguments }
    return @{ ok = $false; out = ''; err = 'Mocked'; blocked = $false }
}

# ------------------------------------------------------------------ files and registry
function Remove-Item {
    [CmdletBinding()] param([Parameter(Position = 0)][string[]]$Path, [Parameter(ValueFromPipelineByPropertyName = $true)][Alias('PSPath')][string[]]$LiteralPath, [switch]$Recurse, [switch]$Force)
    process {
        foreach ($p in @($Path) + @($LiteralPath)) {
            if (-not $p) { continue }
            if (-not (Test-QaInside $p)) { Write-QaCall 'REFUSED Remove-Item' $p; continue }
            if ($LiteralPath) { Microsoft.PowerShell.Management\Remove-Item -LiteralPath $p -Recurse:$Recurse -Force:$Force -ErrorAction $ErrorActionPreference }
            else { Microsoft.PowerShell.Management\Remove-Item -Path $p -Recurse:$Recurse -Force:$Force -ErrorAction $ErrorActionPreference }
        }
    }
}
function Move-Item {
    [CmdletBinding()] param([string]$LiteralPath, [string]$Destination, [switch]$Force)
    if ((Test-QaInside $LiteralPath) -and (Test-QaInside $Destination)) { Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force -ErrorAction $ErrorActionPreference }
    else { Write-QaCall 'REFUSED Move-Item' "$LiteralPath -> $Destination" }
}
function Get-UserRunNames { return @(Get-QaFlag 'runValues' | Where-Object { $_ }) }
function Get-MachineRunNames { return @(Get-QaFlag 'machineRunValues' | Where-Object { $_ }) }
function Remove-UserRunValue([string]$name) { Write-QaCall 'Remove-UserRunValue' $name; if (Get-QaFlag 'runRemoveFails') { throw 'Mocked: access denied.' } }
function Remove-ItemProperty { [CmdletBinding()] param([string]$LiteralPath, [string]$Name, [switch]$Force) Write-QaCall 'Remove-ItemProperty' @{ path = $LiteralPath; name = $Name } }

# ------------------------------------------------------------------ network
function Invoke-RestMethod {
    [CmdletBinding()] param([string]$Uri, [string]$Method = 'Get', $Body, [string]$ContentType, [int]$TimeoutSec, $Headers)
    $text = if ($Body -is [byte[]]) { [Text.Encoding]::UTF8.GetString($Body) } else { [string]$Body }
    Write-QaCall 'Invoke-RestMethod' @{ uri = $Uri; method = $Method; body = $text }
    if ($Uri -match ':11434/api/tags$') { $tags = Get-QaFlag 'ollamaTags'; if ($tags) { return $tags } }
    if ($Uri -match ':11434/api/generate$' -and (Get-QaFlag 'ollamaTags')) { return [pscustomobject]@{ response = 'Mocked local answer.' } }
    throw 'Mocked: no network in QA.'
}
function Invoke-WebRequest {
    [CmdletBinding()] param([string]$Uri, [string]$Method = 'Get', $Body, [string]$ContentType, [int]$TimeoutSec, $Headers, [switch]$UseBasicParsing, [string]$OutFile, [int]$MaximumRedirection)
    $text = if ($Body -is [byte[]]) { [Text.Encoding]::UTF8.GetString($Body) } else { [string]$Body }
    Write-QaCall 'Invoke-WebRequest' @{ uri = $Uri; method = $Method; body = $text; headers = $Headers; outFile = $OutFile; maximumRedirection = $(if ($PSBoundParameters.ContainsKey('MaximumRedirection')) { $MaximumRedirection }) }
    $bytes = Get-QaFlag 'downloadBytes'
    if ($OutFile -and $bytes -and (Test-QaInside $OutFile)) { [IO.File]::WriteAllText($OutFile, $bytes); return }
    $reply = Get-QaFlag 'aiReply'
    if ($OutFile -or -not $reply) { throw 'Mocked: no network in QA.' }
    return [pscustomobject]@{ StatusCode = 200; RawContentStream = (New-Object IO.MemoryStream(, [Text.Encoding]::UTF8.GetBytes(($reply | ConvertTo-Json -Depth 8)))) }
}

# ------------------------------------------------------------------ fake machine state (only when a test asks)
function Get-NetNeighbor {
    [CmdletBinding()] param($AddressFamily, $InterfaceIndex, $IPAddress)
    Write-QaCall 'Get-NetNeighbor' ''
    return @(Get-QaFlag 'neighbors' | Where-Object { $_ -and (-not $IPAddress -or $_.IPAddress -eq $IPAddress) })
}
if (Get-Command Get-CurrentNetworkIdentity -ErrorAction SilentlyContinue) {
    function Get-CurrentNetworkIdentity {
        $fake = Get-QaFlag 'network'
        if ($fake -eq 'none') { return $null }
        if ($fake) { return $fake }
        return [pscustomobject]@{ ProfileName = 'QA cafe'; Category = 'Public'; InterfaceIndex = 1; GatewayIp = '192.0.2.1'; GatewayMac = '02-00-00-00-00-FE'; Key = 'QA cafe|0200000000FE' }
    }
}
function Get-HoneypotDecoyFiles { return @(@{ path = (Join-Path $script:QaRoot 'no decoy here.txt') }) }
if (Get-QaFlag 'fakeScan') { function Invoke-FastScan { return (Get-QaFlag 'fakeScan') } }
