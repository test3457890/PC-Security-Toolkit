# Launch Policy.ps1 - pure decisions for how the toolkit server starts. No side effects.
#
# Port: no fixed number. Each launch picks a random port in the dynamic range 49152-65535
# from Windows' cryptographic random generator, skips the last few ports used, and checks that
# 127.0.0.1 can bind it. The server only ever listens on 127.0.0.1, so other devices cannot
# reach it whatever the port is; the random port and the per-launch token make it harder for
# other programs on this PC to guess, too.
#
# Hidden window: Owner Mode can run with no console. The page then pings the server, and the
# server stops by itself after the dashboard is closed or nothing has talked to it for a while.

$script:PortLow = 49152
$script:PortCount = 16384   # 49152..65535. 2^32 is a multiple of 16384, so modulo gives no bias.

function Get-PortFromRandom([uint32]$Random) {
    return [int]($script:PortLow + ($Random % $script:PortCount))
}

# $NextRandom: scriptblock returning a uint32 (the server passes a crypto RNG).
# $CanBind: scriptblock taking a port, returning $true if 127.0.0.1 can listen on it.
# Returns a port, or 0 if nothing was found (the caller then asks Windows for any free port).
function Select-ToolkitPort {
    param([int[]]$Recent = @(), [Parameter(Mandatory)][scriptblock]$NextRandom, [Parameter(Mandatory)][scriptblock]$CanBind, [int]$MaxTries = 25)
    $tried = @{}
    for ($i = 0; $i -lt $MaxTries; $i++) {
        $p = Get-PortFromRandom ([uint32](& $NextRandom))
        if ($tried.ContainsKey($p)) { continue }
        $tried[$p] = $true
        if (@($Recent) -contains $p) { continue }
        if (& $CanBind $p) { return $p }
    }
    return 0
}

# Newest first, no duplicates, at most $Keep entries, only valid ports.
function Update-RecentPorts {
    param([int[]]$Recent = @(), [int]$Port, [int]$Keep = 8)
    $list = @($Port) + @($Recent | Where-Object { $_ -ne $Port })
    return @($list | Where-Object { $_ -ge 1 -and $_ -le 65535 } | Select-Object -First $Keep)
}

# The listener prefix must be exactly http://127.0.0.1:<port>/ (never +, *, 0.0.0.0 or a LAN IP).
function Test-LoopbackOnlyPrefix([string]$Prefix) {
    if ($Prefix -cnotmatch '^http://127\.0\.0\.1:(\d{1,5})/$') { return $false }
    $p = [int]$Matches[1]
    return ($p -ge 1 -and $p -le 65535)
}

# A saved Owner session can be reopened only if it is the same mode, a valid port and its
# process is still running. The caller then also checks the page's X-Toolkit-Mode header.
function Test-SessionReusable {
    param($Session, [string]$Mode, [scriptblock]$ProcessAlive)
    if (-not $Session) { return $false }
    if ([string]$Session.mode -cne $Mode) { return $false }
    $port = 0; if (-not [int]::TryParse([string]$Session.port, [ref]$port) -or $port -lt 1 -or $port -gt 65535) { return $false }
    $procId = 0; if (-not [int]::TryParse([string]$Session.pid, [ref]$procId) -or $procId -le 0) { return $false }
    return [bool](& $ProcessAlive $procId)
}

# The Owner confirmation ("Is this your own computer?") is remembered per PC and user, so a
# USB stick moved to someone else's PC asks again.
function Get-OwnerConfirmKey([string]$Computer, [string]$User) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes(('pcst-owner|' + $Computer + '|' + $User).ToLowerInvariant())
        return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
}
function Test-OwnerConfirmed($Record, [string]$Computer, [string]$User) {
    if (-not $Record -or -not $Record.key) { return $false }
    return ([string]$Record.key -ceq (Get-OwnerConfirmKey $Computer $User))
}

# Hidden mode only. Times are seconds since start. Returns 'run' or a reason to stop.
# - closed: the page said it was closing and nothing has asked since, for $CloseGrace seconds
# - idle:   no request for $IdleLimit seconds
# A big jump between checks (sleep/hibernate) is not idle time: the caller resets the clock.
function Get-IdleDecision {
    param([double]$Now, [double]$LastRequest, [double]$CloseRequestedAt = -1, [int]$CloseGrace = 20, [int]$IdleLimit = 900)
    if ($CloseRequestedAt -ge 0 -and $LastRequest -le $CloseRequestedAt -and ($Now - $CloseRequestedAt) -ge $CloseGrace) { return 'closed' }
    if (($Now - $LastRequest) -ge $IdleLimit) { return 'idle' }
    return 'run'
}
