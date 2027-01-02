# Honeypot Alert.ps1 - started by Windows Task Scheduler ONLY when a decoy is touched.
# Nothing here runs in the background. Set up and removed from the toolkit's Honeypots card.
#
#   -RecordId N : the Security log event that tripped a decoy. Reads it, decides, asks you.
#   -Undo       : removes one quarantine block named in "honeypot undo request.json".
#
# It never deletes files and never kills processes. Quarantine = a Windows Firewall block named
# "Toolkit Quarantine ...", which Undo (or Recovery Mode) removes.
#
# Setup installs this file in ProgramData\PC Security Toolkit\Honeypots\Engine (only Administrators
# can change it) and passes the folders in: -StateDir (alert history, blocks; also admin-only),
# -RequestDir (where the dashboard asks for an Undo) and -ConfigDir (your settings). Everything
# read from -RequestDir and -ConfigDir is treated as untrusted input.
param([long]$RecordId = 0, [switch]$Undo, [string]$StateDir = '', [string]$RequestDir = '', [string]$ConfigDir = '')

$ErrorActionPreference = 'Stop'
$engineDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $engineDir 'Honeypot Policy.ps1')
if (-not ($StateDir -and $RequestDir -and $ConfigDir)) {
    # Set up by an older version: everything lived next to the toolkit.
    $rootDir = Split-Path -Parent $engineDir
    $StateDir = Join-Path $rootDir "Logs\$env:COMPUTERNAME"; $RequestDir = $StateDir; $ConfigDir = Join-Path $rootDir 'Config'
}
$configDir = $ConfigDir
$alertsFile = Join-Path $StateDir 'honeypot alerts.jsonl'
$quarantineFile = Join-Path $StateDir 'honeypot quarantine.json'
$undoRequestFile = Join-Path $RequestDir 'honeypot undo request.json'
$recentFile = Join-Path $StateDir 'honeypot recent.json'
$settingsFile = Join-Path $configDir 'honeypot settings.json'
New-Item -ItemType Directory -Path $StateDir -Force | Out-Null

function Read-JsonFile([string]$Path) { try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return $null } }
function Get-QuarantineList { $q = Read-JsonFile $quarantineFile; if ($q) { return @($q) } else { return @() } }
function Save-QuarantineList($List) { ConvertTo-Json -InputObject @($List) -Depth 5 | Set-Content -LiteralPath $quarantineFile -Encoding UTF8 }
function Add-AlertLine($Obj) { Add-Content -LiteralPath $alertsFile -Value ($Obj | ConvertTo-Json -Compress -Depth 5) -Encoding UTF8 }

# ---------------------------------------------------------------------------- Undo
if ($Undo) {
    $req = Read-JsonFile $undoRequestFile
    Remove-Item -LiteralPath $undoRequestFile -Force -ErrorAction SilentlyContinue
    if (-not $req -or [string]$req.id -notmatch '^[0-9a-f]{12}$') { exit }
    $list = Get-QuarantineList
    $match = @($list | Where-Object { [string]$_.id -eq [string]$req.id -and $_.active -and ([string]$_.rule).StartsWith('Toolkit Quarantine ') })
    if (-not $match.Count) { exit }
    # A blocked program can reach this task too, so a person confirms every undo.
    Add-Type -AssemblyName System.Windows.Forms
    $ans = [Windows.Forms.MessageBox]::Show("Remove this block?`n`n$($match[0].rule)`n$($match[0].reason)`n`nIt will be able to use the network again.", 'PC Security Toolkit - undo block', 'YesNo', 'Question', 'Button2', 'DefaultDesktopOnly')
    if ($ans -ne 'Yes') { exit }
    foreach ($e in $list) {
        if ([string]$e.id -eq [string]$req.id -and $e.active -and ([string]$e.rule).StartsWith('Toolkit Quarantine ') -and ([string]$e.rule) -notmatch '[\*\?\[\]]') {
            # -DisplayName takes wildcards, so a name containing * ? [ ] is never passed to it.
            Get-NetFirewallRule -DisplayName $e.rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            $e.active = $false
            $e | Add-Member -NotePropertyName undone -NotePropertyValue (Get-Date).ToString('o') -Force
        }
    }
    Save-QuarantineList $list
    exit
}

if ($RecordId -le 0) { exit }

# ---------------------------------------------------------------------------- Read the event
$ev = Get-WinEvent -LogName Security -FilterXPath "*[System[EventRecordID=$RecordId]]" -MaxEvents 1 -ErrorAction SilentlyContinue
if (-not $ev) { exit }
$x = [xml]$ev.ToXml()
$data = @{}
foreach ($d in $x.Event.EventData.Data) { $data[[string]$d.Name] = [string]$d.'#text' }
$hpEvent = @{
    kind = [string]$ev.Id; time = $ev.TimeCreated.ToString('o')
    objectName = $data['ObjectName']; processName = $data['ProcessName']; processId = $data['ProcessId']
    ipAddress = $data['IpAddress']; subjectUser = $data['SubjectUserName']; targetUser = $data['TargetUserName']
}
$verdict = Get-HoneypotVerdict $hpEvent ([Environment]::SystemDirectory)
$id = ([guid]::NewGuid().ToString('N')).Substring(0, 12)
$record = [ordered]@{ id = $id; time = $hpEvent.time; event = $hpEvent }
# Evidence: the fingerprint of the program that touched the decoy, taken now, before it can change.
if ($hpEvent.processName -and $hpEvent.processName -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $hpEvent.processName -PathType Leaf)) {
    try { $record.programSha256 = (Get-FileHash -LiteralPath $hpEvent.processName -Algorithm SHA256).Hash } catch { }
}

if ($verdict.ignore) {
    $record.status = 'ignored'; $record.reason = $verdict.reason
    Add-AlertLine $record
    exit
}

# The same program touching the same decoy again within 10 minutes is logged, not re-asked.
$key = "$($hpEvent.kind)|$($hpEvent.objectName)|$($hpEvent.processName)|$($hpEvent.ipAddress)"
$recent = @{}; $r = Read-JsonFile $recentFile; if ($r) { foreach ($p in $r.PSObject.Properties) { $recent[$p.Name] = [string]$p.Value } }
$now = Get-Date
if ($recent.ContainsKey($key) -and ($now - [datetime]$recent[$key]).TotalMinutes -lt 10) {
    $record.status = 'repeat'; $record.severity = $verdict.severity; $record.summary = $verdict.summary
    Add-AlertLine $record
    exit
}
$recent[$key] = $now.ToString('o')
$recent | ConvertTo-Json | Set-Content -LiteralPath $recentFile -Encoding UTF8

# ---------------------------------------------------------------------------- Local AI review
# Only if Ollama is already running on this PC. Never starts it, never uses Chinese- or Russian-made models,
# and nothing leaves the computer.
$ai = $null
try {
    $tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2
    $prefs = Read-JsonFile (Join-Path $configDir 'settings.json')
    $model = Select-ReviewModel @($tags.models | Where-Object { $_ -and -not (Test-OllamaCloudModel $_) } | ForEach-Object { [string]$_.name }) $(if ($prefs) { [string]$prefs.aiModel } else { '' })
    if ($model) {
        $prompt = "You are a home PC security assistant. A decoy (honeypot) was just touched. In 3 short sentences for a non-expert: how worrying is this, the most likely innocent explanation, and what to do now. Facts: $($verdict.summary) Program path: $($hpEvent.processName). Device address: $($hpEvent.ipAddress)."
        $body = @{ model = $model; prompt = $prompt; stream = $false; options = @{ num_predict = 160 } } | ConvertTo-Json -Compress
        $resp = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/generate' -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($body)) -ContentType 'application/json' -TimeoutSec 30
        $ai = ([string]$resp.response -replace '(?s)<think>.*?</think>', '').Trim()
        if ($ai.Length -gt 600) { $ai = $ai.Substring(0, 600) + '...' }
        $record.aiModel = $model
    }
} catch {}
$record.severity = $verdict.severity; $record.summary = $verdict.summary; $record.ai = $ai

# ---------------------------------------------------------------------------- Go offline (button only)
function Get-AwaitedWinRt($AsyncOp, [Type]$ResultType) {
    $m = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' } | Select-Object -First 1
    $task = $m.MakeGenericMethod($ResultType).Invoke($null, @($AsyncOp)); [void]$task.Wait(10000); return $task.Result
}
function Set-HoneypotRadiosOff {
    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime
        $null = [Windows.Devices.Radios.Radio, Windows.System.Devices, ContentType = WindowsRuntime]
        if ([string](Get-AwaitedWinRt ([Windows.Devices.Radios.Radio]::RequestAccessAsync()) ([Windows.Devices.Radios.RadioAccessStatus])) -ne 'Allowed') { return $false }
        $n = 0
        foreach ($r in (Get-AwaitedWinRt ([Windows.Devices.Radios.Radio]::GetRadiosAsync()) ([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]]))) {
            if ([string]$r.Kind -notin 'WiFi', 'Bluetooth', 'MobileBroadband') { continue }
            if ([string](Get-AwaitedWinRt ($r.SetStateAsync([Windows.Devices.Radios.RadioState]::Off)) ([Windows.Devices.Radios.RadioAccessStatus])) -eq 'Allowed') { $n++ }
        }
        return ($n -gt 0)
    } catch { return $false }
}
$script:wentOffline = $false

# ---------------------------------------------------------------------------- Ask, with a countdown$settings = Read-JsonFile $settingsFile
$auto = [bool]($settings -and $settings.autoQuarantine)
$seconds = Get-CountdownSeconds $settings
$target = $verdict.quarantine
$choice = 'none'
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $form = New-Object Windows.Forms.Form
    $form.Text = 'PC Security Toolkit - honeypot alert'; $form.TopMost = $true; $form.StartPosition = 'CenterScreen'
    $form.Width = 560; $form.Height = 375; $form.FormBorderStyle = 'FixedDialog'; $form.MaximizeBox = $false
    $label = New-Object Windows.Forms.Label
    $label.Left = 16; $label.Top = 14; $label.Width = 520; $label.Height = 200; $label.Font = New-Object Drawing.Font('Segoe UI', 10)
    $what = "[$($verdict.severity)] $($verdict.summary)"
    if ($hpEvent.processName) { $what += "`n`nProgram: $($hpEvent.processName)" }
    if ($ai) { $what += "`n`nLocal AI: $ai" }
    $what += "`n`nWas this you?"
    $label.Text = $what
    $form.Controls.Add($label)
    $countLabel = New-Object Windows.Forms.Label
    $countLabel.Left = 16; $countLabel.Top = 218; $countLabel.Width = 520; $countLabel.ForeColor = [Drawing.Color]::DarkRed
    $form.Controls.Add($countLabel)
    $me = New-Object Windows.Forms.Button; $me.Text = 'Yes, it was me'; $me.Left = 16; $me.Top = 245; $me.Width = 160
    $me.Add_Click({ $script:choice = 'me'; $form.Close() }); $form.Controls.Add($me)
    if ($target) {
        $block = New-Object Windows.Forms.Button; $block.Text = 'No - block it now'; $block.Left = 190; $block.Top = 245; $block.Width = 170
        $block.Add_Click({ $script:choice = 'block'; $form.Close() }); $form.Controls.Add($block)
    }
    $later = New-Object Windows.Forms.Button; $later.Text = 'Not sure - decide later'; $later.Left = 374; $later.Top = 245; $later.Width = 160
    $later.Add_Click({ $script:choice = 'later'; $form.Close() }); $form.Controls.Add($later)
    # Go offline: Wi-Fi and Bluetooth off through Windows' own radio switch (the same as airplane mode).
    $offline = New-Object Windows.Forms.Button; $offline.Text = 'Go offline now (Wi-Fi and Bluetooth off)'; $offline.Left = 16; $offline.Top = 285; $offline.Width = 518
    $offline.Add_Click({
        $script:wentOffline = Set-HoneypotRadiosOff
        $offline.Enabled = $false
        $offline.Text = if ($script:wentOffline) { 'Offline: Wi-Fi and Bluetooth are off. Turn them back on in Quick Settings.' } else { 'Could not switch the radios: use Airplane mode in Quick Settings.' }
    }); $form.Controls.Add($offline)
    $script:remaining = $seconds
    $timerText = { if ($target -and $auto) { "Blocks automatically in $script:remaining s unless you answer." } elseif ($target) { "Closes in $script:remaining s. Auto-block is off, so nothing will be blocked." } else { "Closes in $script:remaining s." } }
    $countLabel.Text = & $timerText
    $timer = New-Object Windows.Forms.Timer; $timer.Interval = 1000
    $timer.Add_Tick({ $script:remaining--; $countLabel.Text = & $timerText; if ($script:remaining -le 0) { $script:choice = 'timeout'; $timer.Stop(); $form.Close() } })
    $timer.Start()
    [void]$form.ShowDialog()
    $timer.Stop(); $form.Dispose()
} catch { $choice = 'timeout' }
$choice = $script:choice
$record.wentOffline = [bool]$script:wentOffline

# ---------------------------------------------------------------------------- Quarantine (reversible)
$doBlock = $target -and ($choice -eq 'block' -or ($choice -eq 'timeout' -and $auto))
if ($doBlock) {
    $rule = Get-QuarantineRuleName $target
    try {
        if ($target.type -eq 'ip' -and (Test-QuarantineIp $target.value)) {
            New-NetFirewallRule -DisplayName $rule -Group 'PC Security Toolkit Quarantine' -Direction Inbound -RemoteAddress $target.value -Action Block -Profile Any | Out-Null
            New-NetFirewallRule -DisplayName $rule -Group 'PC Security Toolkit Quarantine' -Direction Outbound -RemoteAddress $target.value -Action Block -Profile Any | Out-Null
        } elseif ($target.type -eq 'program' -and (Test-Path -LiteralPath $target.value -PathType Leaf)) {
            New-NetFirewallRule -DisplayName $rule -Group 'PC Security Toolkit Quarantine' -Direction Outbound -Program $target.value -Action Block -Profile Any | Out-Null
            New-NetFirewallRule -DisplayName $rule -Group 'PC Security Toolkit Quarantine' -Direction Inbound -Program $target.value -Action Block -Profile Any | Out-Null
        } else { throw 'target no longer valid' }
        $list = @(Get-QuarantineList) + @([ordered]@{ id = $id; rule = $rule; target = $target; created = (Get-Date).ToString('o'); active = $true; reason = $verdict.summary; how = $choice })
        Save-QuarantineList $list
        $record.status = 'quarantined'; $record.rule = $rule
        try { [Windows.Forms.MessageBox]::Show("Blocked: $rule`n`nIt can no longer use the network. Nothing was deleted.`nTo undo, open the toolkit > Privacy & Network > Honeypots > Undo.", 'PC Security Toolkit', 'OK', 'Information') | Out-Null } catch {}
    } catch { $record.status = 'block-failed'; $record.error = $_.Exception.Message }
} else {
    $record.status = switch ($choice) { 'me' { 'you' } 'later' { 'review-later' } default { 'shown' } }
}
Add-AlertLine $record
