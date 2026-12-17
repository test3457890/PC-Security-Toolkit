<#
  Defend Actions.ps1 - the parts of the Defend buttons that touch Windows (Phase 2).
  Every function here runs only because the user clicked a button, or let a countdown they
  could cancel reach zero. Changes that need administrator go through Verified Run.ps1, which
  shows the exact script and needs the user to type RUN.
  Decisions and script text come from Defend Library.ps1 (tested with fake data).
#>

# ------------------------------------------------------------------------------ radios (no admin)
# Windows' own radio API: the same switch as airplane mode for Wi-Fi and Bluetooth, and it
# works without admin. If Windows refuses, open the Airplane mode settings page instead.
function Get-AwaitedResult($AsyncOp, [Type]$ResultType) {
    $asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
    $task = $asTask.MakeGenericMethod($ResultType).Invoke($null, @($AsyncOp))
    [void]$task.Wait(10000)
    return $task.Result
}

function Set-DefendRadios([ValidateSet('Off', 'On')][string]$State) {
    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $null = [Windows.Devices.Radios.Radio, Windows.System.Devices, ContentType = WindowsRuntime]
        $access = Get-AwaitedResult ([Windows.Devices.Radios.Radio]::RequestAccessAsync()) ([Windows.Devices.Radios.RadioAccessStatus])
        if ([string]$access -ne 'Allowed') { throw "Windows said $access" }
        $radios = Get-AwaitedResult ([Windows.Devices.Radios.Radio]::GetRadiosAsync()) ([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]])
        $changed = @()
        foreach ($r in $radios) {
            if ([string]$r.Kind -notin 'WiFi', 'Bluetooth', 'MobileBroadband') { continue }
            $res = Get-AwaitedResult ($r.SetStateAsync([Windows.Devices.Radios.RadioState]::$State)) ([Windows.Devices.Radios.RadioAccessStatus])
            if ([string]$res -eq 'Allowed') { $changed += [string]$r.Kind }
        }
        if (-not $changed.Count) { throw 'no radio changed' }
        return @{ Ok = $true; Message = "Turned $($State.ToLower()): $($changed -join ', ')." }
    } catch {
        Start-Process 'ms-settings:network-airplanemode'
        return @{ Ok = $false; Message = "Windows did not let the toolkit switch the radios ($($_.Exception.Message)). The Airplane mode page is open: turn it on there." }
    }
}

function Invoke-WifiDisconnect {
    $out = (netsh wlan disconnect 2>&1 | Out-String).Trim()
    return @{ Ok = ($LASTEXITCODE -eq 0); Message = $(if ($out) { $out } else { 'Disconnected.' }) }
}

# ------------------------------------------------------------------------------ admin changes
function Start-DefendElevated([string]$ScriptText, [string]$Label, [string]$EngineDir, [string]$RunLogDir) {
    if (-not $ScriptText.Trim()) { return @{ Ok = $false; Message = 'Nothing to run.' } }
    $recovery = Join-Path $EngineDir 'Recovery.ps1'
    $pre = ''
    if (Test-Path -LiteralPath $recovery) {
        $pre = "`$toolkitRecovery = $(ConvertTo-PsQuoted $recovery)`r`n" +
               "Write-Host 'Saving a recovery snapshot first (you can undo this in Recovery Mode)...' -ForegroundColor Cyan`r`n" +
               "& `$toolkitRecovery -Mode Snapshot -Label $(ConvertTo-PsQuoted ('Before ' + $Label)) -Quiet | Out-Null`r`n`r`n"
    }
    if ($RunLogDir) {
        New-Item -ItemType Directory -Force -Path $RunLogDir | Out-Null
        $runLog = Join-Path $RunLogDir ("run {0} {1}.log" -f (Get-Date -Format 'yyyy-MM-dd HH-mm-ss'), (($Label -replace '[^A-Za-z0-9 \-]', '').Trim()))
        $pre = "Start-Transcript -LiteralPath $(ConvertTo-PsQuoted $runLog) -Append | Out-Null`r`n" + $pre
        $ScriptText += "`r`n`r`nStop-Transcript | Out-Null"
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes($pre + $ScriptText)
    $sha = [Security.Cryptography.SHA256]::Create()
    $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
    $tmp = Join-Path $env:TEMP ("PCST-" + [guid]::NewGuid().ToString('N') + '.ps1')
    [IO.File]::WriteAllBytes($tmp, $bytes)
    $runner = Join-Path $EngineDir 'Verified Run.ps1'
    $safe = ($Label -replace '[^A-Za-z0-9 \-]', '').Trim(); if (-not $safe) { $safe = 'Defend' }
    try {
        Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -NoExit -ExecutionPolicy Bypass -File `"$runner`" -ScriptPath `"$tmp`" -Sha256 $hash -Label `"$safe`"" -ErrorAction Stop
        return @{ Ok = $true; Message = "Click Yes on the Windows prompt, read the script, then type RUN." }
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        return @{ Ok = $false; Message = 'Cancelled at the Windows prompt. Nothing was changed.' }
    }
}

# The per-user proxy lives in the user's own registry, so it is reset here (no admin), after a click.
function Reset-UserProxy([string]$BackupDir) {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $cur = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    [ordered]@{ Time = (Get-Date).ToString('s'); ProxyEnable = $cur.ProxyEnable; ProxyServer = $cur.ProxyServer; AutoConfigURL = $cur.AutoConfigURL } |
        ConvertTo-Json | Out-File -LiteralPath (Join-Path $BackupDir ("proxy-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))) -Encoding utf8
    Set-ItemProperty -Path $k -Name ProxyEnable -Value 0 -Type DWord
    Remove-ItemProperty -Path $k -Name AutoConfigURL -ErrorAction SilentlyContinue
    return @{ Ok = $true; Message = $(if ($cur.ProxyEnable -eq 1 -or $cur.AutoConfigURL) { "Your proxy ($($cur.ProxyServer)$($cur.AutoConfigURL)) is switched off (backup saved)." } else { 'No user proxy was on.' }) }
}

# ------------------------------------------------------------------------------ evidence
function Read-WatchEvents([string]$LogDir, [int]$Days = 2) {
    $out = @()
    for ($i = $Days - 1; $i -ge 0; $i--) {
        $f = Join-Path $LogDir ("events-{0}.jsonl" -f (Get-Date).AddDays(-$i).ToString('yyyy-MM-dd'))
        if (Test-Path -LiteralPath $f) { foreach ($l in Get-Content -LiteralPath $f -Encoding UTF8) { try { $out += ($l | ConvertFrom-Json) } catch { } } }
    }
    return $out
}

# Honeypot (bait) alerts are written by the alert task in ProgramData; readable by the user.
function Read-BaitEvents([int]$Days = 2) {
    $f = Join-Path $env:ProgramData 'PC Security Toolkit\Honeypots\State\honeypot alerts.jsonl'
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    $since = (Get-Date).AddDays(-$Days)
    return @(Get-Content -LiteralPath $f -Tail 500 -Encoding UTF8 | ForEach-Object { try { $_ | ConvertFrom-Json } catch { } } |
        Where-Object { $_ -and $_.status -ne 'ignored' -and $_.time -and ([datetime]$_.time) -ge $since } | ForEach-Object {
            [pscustomobject]@{
                Time = ([datetime]$_.time).ToString('s'); Type = 'Bait'; Severity = 'High'
                Title = "Bait touched: $($_.summary)"; Why = "Outcome: $($_.status)$(if ($_.wentOffline) { ', went offline' })"
                Data = [ordered]@{ Path = [string]$_.event.processName; Ip = $(if ($_.event.ipAddress -and $_.event.ipAddress -ne '-') { [string]$_.event.ipAddress } else { '' }); Decoy = [string]$_.event.objectName }
            } })
}

function Save-EvidenceReport([string]$LogDir, [string]$Network, [string]$Label) {
    $hash = { param($p) if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } else { $null } }
    $r = New-EvidenceReport (@(Read-WatchEvents $LogDir) + @(Read-BaitEvents) | Sort-Object Time) $env:COMPUTERNAME $Network $Label (Get-Date) $hash
    $dir = Join-Path $LogDir 'Evidence'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $base = Join-Path $dir ("evidence-{0}" -f (Get-Date -Format 'yyyy-MM-dd-HHmmss'))
    Format-EvidenceText $r | Out-File -LiteralPath "$base.txt" -Encoding utf8
    $r | ConvertTo-Json -Depth 6 | Out-File -LiteralPath "$base.json" -Encoding utf8
    return @{ Report = $r; Text = "$base.txt" }
}

# ------------------------------------------------------------------------------ countdown window
# "Going offline in 30 s" with Cancel and Do it now. Returns 'Offline', 'Cancelled'.
function Show-OfflineCountdown([string]$Why) {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $start = Get-Date
    $f = New-Object System.Windows.Forms.Form
    $f.Text = 'PC Security Toolkit - Go offline?'; $f.TopMost = $true; $f.StartPosition = 'CenterScreen'
    $f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false; $f.ClientSize = New-Object System.Drawing.Size(460, 190)
    $msg = New-Object System.Windows.Forms.Label
    $msg.SetBounds(16, 12, 428, 80); $msg.Text = "$Why`n`nTo be safe, this PC will go offline (Wi-Fi and Bluetooth off) unless you cancel. You can turn them back on from the shield icon."
    $big = New-Object System.Windows.Forms.Label
    $big.SetBounds(16, 96, 428, 34); $big.Font = New-Object System.Drawing.Font('Segoe UI', 14, [System.Drawing.FontStyle]::Bold)
    $cancel = New-Object System.Windows.Forms.Button; $cancel.Text = 'Cancel (stay online)'; $cancel.SetBounds(16, 140, 200, 34); $cancel.DialogResult = 'Cancel'
    $now = New-Object System.Windows.Forms.Button;    $now.Text = 'Go offline now';      $now.SetBounds(244, 140, 200, 34); $now.DialogResult = 'OK'
    $f.Controls.AddRange(@($msg, $big, $cancel, $now)); $f.CancelButton = $cancel
    $t = New-Object System.Windows.Forms.Timer; $t.Interval = 250
    $script:CdStart = $start; $script:CdLabel = $big; $script:CdForm = $f; $script:CdTimer = $t
    $tick = { $s = Get-CountdownState $script:CdStart (Get-Date); $script:CdLabel.Text = "Going offline in $($s.Remaining) seconds"; if ($s.Done) { $script:CdTimer.Stop(); $script:CdForm.DialogResult = 'OK'; $script:CdForm.Close() } }
    $t.add_Tick($tick); & $tick; $t.Start()
    $r = $f.ShowDialog(); $t.Stop(); $t.Dispose(); $f.Dispose()
    return $(if ($r -eq 'OK') { 'Offline' } else { 'Cancelled' })
}
