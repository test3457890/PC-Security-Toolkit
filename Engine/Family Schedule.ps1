# Family Schedule.ps1 - pure logic for timed Family Plan blocks ("no social media 9 PM to 7 AM").
# No side effects. The same functions are copied into the small runner that Windows starts at
# each start/end time, at start-up and at sign-in, so the block is right even after the PC was off.
#
# A schedule: @{ label; days = 'every'|'weekdays'|'weekends'|'schoolnights'; from = 'HH:MM'; to = 'HH:MM'; hosts = @(...) }
# 'to' earlier than 'from' wraps past midnight (21:00 -> 07:00). 'schoolnights' = Sun-Thu evenings
# (and the mornings after them, when the time wraps).

$script:ScheduleStart = '# >>> PC Security Toolkit Family Schedule >>>'
$script:ScheduleEnd = '# <<< PC Security Toolkit Family Schedule <<<'
$script:ScheduleTaskName = 'Family Schedule'

function ConvertTo-Minutes([string]$Hhmm) {
    if ($Hhmm -notmatch '^([01]\d|2[0-3]):([0-5]\d)$') { return -1 }
    return ([int]$Matches[1] * 60 + [int]$Matches[2])
}

function Test-ScheduleDay([string]$Days, [DayOfWeek]$Day) {
    switch ($Days) {
        'every'        { return $true }
        'weekdays'     { return ($Day -ne 'Saturday' -and $Day -ne 'Sunday') }
        'weekends'     { return ($Day -eq 'Saturday' -or $Day -eq 'Sunday') }
        'schoolnights' { return ($Day -ne 'Friday' -and $Day -ne 'Saturday') }
        default        { return $false }
    }
}

# Is the schedule blocking at $Now? The day rule applies to the day the window STARTS on.
function Test-ScheduleActive($Schedule, [datetime]$Now) {
    $from = ConvertTo-Minutes ([string]$Schedule.from); $to = ConvertTo-Minutes ([string]$Schedule.to)
    if ($from -lt 0 -or $to -lt 0 -or $from -eq $to) { return $false }
    $m = $Now.Hour * 60 + $Now.Minute
    if ($from -lt $to) { return (($m -ge $from) -and ($m -lt $to) -and (Test-ScheduleDay $Schedule.days $Now.DayOfWeek)) }
    if ($m -ge $from) { return (Test-ScheduleDay $Schedule.days $Now.DayOfWeek) }
    if ($m -lt $to) { return (Test-ScheduleDay $Schedule.days $Now.AddDays(-1).DayOfWeek) }
    return $false
}

function Get-ScheduledHosts($Schedules, [datetime]$Now) {
    $set = New-Object System.Collections.Generic.SortedSet[string]
    foreach ($s in @($Schedules)) {
        if (Test-ScheduleActive $s $Now) { foreach ($h in @($s.hosts)) { if (Test-ScheduleHost $h) { [void]$set.Add(([string]$h).ToLowerInvariant()) } } }
    }
    return @($set)
}

function Test-ScheduleHost([string]$HostName) {
    return ($HostName -match '^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' -and $HostName -notmatch '(^|\.)(localhost|local)$')
}

# Validate settings that came from the page. Returns @{ ok; message; schedules }.
function Test-FamilySchedules($Schedules) {
    $out = @()
    foreach ($s in @($Schedules)) {
        if ($null -eq $s) { continue }
        $label = ([string]$s.label) -replace '[^\p{L}\p{N} &/+()-]', ''
        if ($label.Length -gt 40) { $label = $label.Substring(0, 40) }
        if ([string]$s.days -notin @('every', 'weekdays', 'weekends', 'schoolnights')) { return @{ ok = $false; message = 'Unknown days choice.' } }
        if ((ConvertTo-Minutes ([string]$s.from)) -lt 0 -or (ConvertTo-Minutes ([string]$s.to)) -lt 0) { return @{ ok = $false; message = 'Times must look like 21:00.' } }
        if ([string]$s.from -eq [string]$s.to) { return @{ ok = $false; message = "'$label' starts and ends at the same time." } }
        $hosts = @($s.hosts | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { Test-ScheduleHost $_ } | Select-Object -Unique)
        if (-not $hosts.Count) { return @{ ok = $false; message = "'$label' has no websites to block." } }
        if ($hosts.Count -gt 300) { return @{ ok = $false; message = "'$label' has too many websites (300 at most)." } }
        $out += [ordered]@{ label = $label; days = [string]$s.days; from = [string]$s.from; to = [string]$s.to; hosts = $hosts }
    }
    if ($out.Count -gt 12) { return @{ ok = $false; message = 'At most 12 schedules.' } }
    return @{ ok = $true; schedules = $out }
}

# Hosts text with the schedule section set to $Hosts (removed when empty). Other lines untouched.
function Set-ScheduleHostsSection([string]$HostsText, [string[]]$Hosts) {
    $pattern = '(?s)(\r?\n)?' + [regex]::Escape($script:ScheduleStart) + '.*?' + [regex]::Escape($script:ScheduleEnd) + '(\r?\n)?'
    $text = ([regex]::Replace($HostsText, $pattern, "`r`n")).TrimEnd()
    if (@($Hosts).Count) {
        $lines = @('', $script:ScheduleStart, '# Timed Family Plan blocks. Changed automatically at the times you set.') + @($Hosts | ForEach-Object { "0.0.0.0 $_" }) + @($script:ScheduleEnd)
        $text = $text + "`r`n" + ($lines -join "`r`n")
    }
    return ($text + "`r`n")
}

# "Test my blocks": what a name resolved to on this PC, and whether that counts as blocked.
# $Addresses: strings from the system resolver (which reads the hosts file first). $Expect: 'blocked' or 'allowed'.
function Get-BlockCheck([string]$HostName, [string[]]$Addresses, [string]$ErrorText, [string]$Expect) {
    $addrs = @($Addresses | Where-Object { $_ })
    $sink = @($addrs | Where-Object { $_ -in @('0.0.0.0', '::', '127.0.0.1', '::1') -or $_ -like '::ffff:0.0.0.0' })
    $state = if ($addrs.Count -and $sink.Count -eq $addrs.Count) { 'blocked' }
             elseif ($addrs.Count) { 'reachable' }
             elseif ($ErrorText) { 'no-answer' } else { 'no-answer' }
    $pass = if ($Expect -eq 'allowed') { $state -ne 'blocked' } else { $state -eq 'blocked' }
    $say = switch ($state) {
        'blocked'   { 'Blocked on this PC' }
        'reachable' { "Reachable ($($addrs[0]))" }
        default     { 'No answer (offline, or blocked by your DNS filter)' }
    }
    # No answer while a block is expected still means the site cannot load, but it is not our block.
    if ($Expect -ne 'allowed' -and $state -eq 'no-answer') { $pass = $true; $say += ' - cannot load either way' }
    return [ordered]@{ host = $HostName; state = $state; pass = $pass; say = $say }
}

# Distinct start/end times, for the task's daily triggers.
function Get-ScheduleBoundaryTimes($Schedules) {
    return @(@($Schedules) | ForEach-Object { [string]$_.from; [string]$_.to } | Where-Object { (ConvertTo-Minutes $_) -ge 0 } | Sort-Object -Unique)
}

function Format-FsQuoted([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

# The runner Windows starts (as SYSTEM). Self-contained: this library's own text and the schedule
# JSON are written into it, in a folder only Administrators can change, so SYSTEM never runs
# anything a standard user could edit. $LibraryText = the text of this file.
function Get-ScheduleRunnerText($Schedules, [string]$LibraryText) {
    $json = ConvertTo-Json -InputObject @($Schedules) -Depth 5 -Compress
    return (@(
        '# PC Security Toolkit - Family Schedule runner. Made by the toolkit; started by Windows at the times you set.',
        '# Edit the schedule in the toolkit (Family Plan > Schedules), not here.',
        $LibraryText.Trim(),
        '',
        '# ---- run ----',
        "`$schedules = $(Format-FsQuoted $json) | ConvertFrom-Json",
        '$hostsPath = Join-Path $env:SystemRoot ''System32\drivers\etc\hosts''',
        '$want = @(Get-ScheduledHosts $schedules (Get-Date))',
        '$before = [IO.File]::ReadAllText($hostsPath)',
        '$after = Set-ScheduleHostsSection $before $want',
        'if ($after -ne $before) { attrib.exe -r $hostsPath | Out-Null; [IO.File]::WriteAllText($hostsPath, $after, (New-Object Text.ASCIIEncoding)); ipconfig.exe /flushdns | Out-Null }'
    )) -join "`r`n"
}

# Locks $dir to Administrators + SYSTEM (full) and Users (read): a fresh protected ACL owned by
# Administrators, so a rule or ownership another program set up in advance does not survive.
# Same text as Get-LockedFolderLines in "Honeypot Policy.ps1" (a test keeps them equal).
function Get-ScheduleLockLines {
    return @(
        'function Stop-IfLink($Items) { if (@($Items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw ''The folder for the toolkit''''s protected files is, or contains, a link to another place. Nothing was set up. Delete that link, then try again.'' } }',
        'Stop-IfLink (Get-Item -LiteralPath $dir -Force)',
        '$lockAcl = New-Object Security.AccessControl.DirectorySecurity',
        '$lockAcl.SetAccessRuleProtection($true, $false)',
        'foreach ($r in @(@(''S-1-5-32-544'', ''FullControl''), @(''S-1-5-18'', ''FullControl''), @(''S-1-5-32-545'', ''ReadAndExecute''))) { $lockAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]), $r[1], ''ContainerInherit, ObjectInherit'', ''None'', ''Allow''))) }',
        '$lockAcl.SetOwner((New-Object Security.Principal.SecurityIdentifier ''S-1-5-32-544''))',
        'Set-Acl -LiteralPath $dir -AclObject $lockAcl',
        'Stop-IfLink (@(Get-Item -LiteralPath $dir -Force) + @(Get-ChildItem -LiteralPath $dir -Recurse -Force))',
        'icacls.exe $dir /setowner ''*S-1-5-32-544'' /T /C /Q | Out-Null',
        'if (Get-ChildItem -LiteralPath $dir -Force) { icacls.exe (Join-Path $dir ''*'') /reset /T /C /Q | Out-Null }'
    )
}

function Get-ScheduleInstallScript($Schedules, [string]$LibraryText) {
    $times = @(Get-ScheduleBoundaryTimes $Schedules)
    $runner = Get-ScheduleRunnerText $Schedules $LibraryText
    $L = @('# PC Security Toolkit - Family Plan schedules',
        '$ErrorActionPreference = ''Stop''',
        '$dir = Join-Path $env:ProgramData ''PC Security Toolkit''',
        'New-Item -ItemType Directory -Path $dir -Force | Out-Null',
        '# Only Administrators and SYSTEM may change files here: the runner runs as SYSTEM.') + @(Get-ScheduleLockLines) + @(
        '$runner = Join-Path $dir ''Family Schedule.ps1''',
        "`$runnerText = @'`r`n$runner`r`n'@",
        '[IO.File]::WriteAllText($runner, $runnerText, (New-Object Text.UTF8Encoding($false)))',
        "Unregister-ScheduledTask -TaskPath '\PC Security Toolkit\' -TaskName '$script:ScheduleTaskName' -Confirm:`$false -ErrorAction SilentlyContinue")
    if ($times.Count) {
        $L += '$action = New-ScheduledTaskAction -Execute ''powershell.exe'' -Argument (''-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "'' + $runner + ''"'')'
        $L += '$triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn))'
        foreach ($t in $times) { $L += "`$triggers += New-ScheduledTaskTrigger -Daily -At '$t'" }
        $L += '$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2)'
        $L += "Register-ScheduledTask -TaskPath '\PC Security Toolkit\' -TaskName '$script:ScheduleTaskName' -Action `$action -Trigger `$triggers -Settings `$settings -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) -Description 'PC Security Toolkit: turns timed Family Plan blocks on and off.' -Force | Out-Null"
    }
    $L += '& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner'
    $L += "Write-Host '$(if ($times.Count) { "Schedules saved: $(@($Schedules).Count). Blocks switch on and off at the times you set." } else { 'Schedules cleared.' })' -ForegroundColor Green"
    return ($L -join "`r`n")
}
