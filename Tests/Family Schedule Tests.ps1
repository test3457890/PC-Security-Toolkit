# Family Schedule Tests.ps1 - pure tests for Engine\Family Schedule.ps1. Fake data only; changes nothing.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lib = Join-Path $root 'Engine\Family Schedule.ps1'
. $lib

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function Test-Parses([string]$Text) { $e = $null; [void][Management.Automation.PSParser]::Tokenize($Text, [ref]$e); return (@($e).Count -eq 0) }
# 2026-12-14 is a Monday.
function At([int]$Day, [string]$Hhmm) { return [datetime]::ParseExact("2026-12-$Day $Hhmm", 'yyyy-MM-dd HH:mm', $null) }

Write-Host '== Times ==' -ForegroundColor Cyan
Assert ((ConvertTo-Minutes '21:30') -eq 1290) '21:30 = 1290 min'
foreach ($bad in '24:00', '7:00', '21:60', '', 'x', '21:00:00') { Assert ((ConvertTo-Minutes $bad) -eq -1) "rejects '$bad'" }

Write-Host '== Day rules ==' -ForegroundColor Cyan
Assert ((Test-ScheduleDay 'weekdays' 'Friday') -and -not (Test-ScheduleDay 'weekdays' 'Saturday')) 'weekdays'
Assert ((Test-ScheduleDay 'weekends' 'Sunday') -and -not (Test-ScheduleDay 'weekends' 'Monday')) 'weekends'
Assert ((Test-ScheduleDay 'schoolnights' 'Sunday') -and (Test-ScheduleDay 'schoolnights' 'Thursday') -and -not (Test-ScheduleDay 'schoolnights' 'Friday') -and -not (Test-ScheduleDay 'schoolnights' 'Saturday')) 'school nights = Sun-Thu'
Assert (-not (Test-ScheduleDay 'sometimes' 'Monday')) 'unknown rule never matches'

Write-Host '== Active windows ==' -ForegroundColor Cyan
$day = @{ days = 'weekdays'; from = '08:00'; to = '15:00'; hosts = @('tiktok.com') }
Assert (Test-ScheduleActive $day (At 14 '08:00')) 'starts exactly at 08:00'
Assert (Test-ScheduleActive $day (At 14 '14:59')) 'on at 14:59'
Assert (-not (Test-ScheduleActive $day (At 14 '15:00'))) 'off exactly at 15:00'
Assert (-not (Test-ScheduleActive $day (At 19 '10:00'))) 'off on Saturday'
$night = @{ days = 'schoolnights'; from = '21:00'; to = '07:00'; hosts = @('tiktok.com') }
Assert (Test-ScheduleActive $night (At 13 '22:00')) 'Sunday 22:00 on (school night)'
Assert (Test-ScheduleActive $night (At 14 '06:59')) 'Monday 06:59 on (wrapped from Sunday)'
Assert (-not (Test-ScheduleActive $night (At 14 '07:00'))) 'Monday 07:00 off'
Assert (-not (Test-ScheduleActive $night (At 18 '22:00'))) 'Friday 22:00 off'
Assert (-not (Test-ScheduleActive $night (At 19 '06:00'))) 'Saturday 06:00 off (Friday is not a school night)'
Assert (Test-ScheduleActive $night (At 18 '06:00')) 'Friday 06:00 on (Thursday night wraps)'
Assert (-not (Test-ScheduleActive @{ days = 'every'; from = '09:00'; to = '09:00' } (At 14 '09:00'))) 'same start and end: never'
Assert (-not (Test-ScheduleActive @{ days = 'every'; from = 'bad'; to = '09:00' } (At 14 '08:00'))) 'bad time: never'

Write-Host '== Hosts to block now ==' -ForegroundColor Cyan
$scheds = @(
    @{ days = 'every'; from = '21:00'; to = '07:00'; hosts = @('tiktok.com', 'www.tiktok.com', 'INSTAGRAM.com') },
    @{ days = 'weekdays'; from = '08:00'; to = '15:00'; hosts = @('roblox.com', 'tiktok.com', 'bad host!', 'localhost') }
)
$h = @(Get-ScheduledHosts $scheds (At 14 '22:30'))
Assert (($h -join ',') -eq 'instagram.com,tiktok.com,www.tiktok.com') 'night: social only, lower-case, sorted'
$h = @(Get-ScheduledHosts $scheds (At 14 '10:00'))
Assert (($h -join ',') -eq 'roblox.com,tiktok.com') 'school hours: bad names dropped, no duplicates'
Assert (@(Get-ScheduledHosts $scheds (At 19 '12:00')).Count -eq 0) 'Saturday noon: nothing'

Write-Host '== Validation ==' -ForegroundColor Cyan
$v = Test-FamilySchedules @(@{ label = 'No social <script>'; days = 'schoolnights'; from = '21:00'; to = '07:00'; hosts = @('TikTok.com', 'x.com', 'javascript:alert(1)', 'a b.com') })
Assert ($v.ok -and $v.schedules[0].label -eq 'No social script' -and ($v.schedules[0].hosts -join ',') -eq 'tiktok.com,x.com') 'cleans label and host list'
Assert (-not (Test-FamilySchedules @(@{ label = 'x'; days = 'often'; from = '21:00'; to = '07:00'; hosts = @('x.com') })).ok) 'refuses unknown days'
Assert (-not (Test-FamilySchedules @(@{ label = 'x'; days = 'every'; from = '9pm'; to = '07:00'; hosts = @('x.com') })).ok) 'refuses bad time'
Assert (-not (Test-FamilySchedules @(@{ label = 'x'; days = 'every'; from = '09:00'; to = '09:00'; hosts = @('x.com') })).ok) 'refuses zero-length window'
Assert (-not (Test-FamilySchedules @(@{ label = 'x'; days = 'every'; from = '09:00'; to = '10:00'; hosts = @('not a host') })).ok) 'refuses no valid hosts'
Assert (-not (Test-FamilySchedules @(1..13 | ForEach-Object { @{ label = "s$_"; days = 'every'; from = '09:00'; to = '10:00'; hosts = @('x.com') } })).ok) 'at most 12 schedules'
Assert ((Test-FamilySchedules @()).ok) 'empty list is fine (clears schedules)'

Write-Host '== Hosts file section ==' -ForegroundColor Cyan
$hostsText = "127.0.0.1 localhost`r`n# >>> PC Security Toolkit Family Plan >>>`r`n0.0.0.0 pornhub.com`r`n# <<< PC Security Toolkit Family Plan <<<`r`n"
$on = Set-ScheduleHostsSection $hostsText @('tiktok.com', 'x.com')
Assert ($on -match '0\.0\.0\.0 tiktok\.com' -and $on -match 'Family Plan >>>' -and $on -match 'localhost') 'adds section, keeps the rest'
Assert ((Set-ScheduleHostsSection $on @('tiktok.com', 'x.com')) -eq $on) 'same hosts: no change (no needless writes)'
$off = Set-ScheduleHostsSection $on @()
Assert ($off -notmatch 'Family Schedule' -and $off -match 'pornhub' -and $off -match 'localhost') 'empty removes only the schedule section'

Write-Host '== Block test verdicts ==' -ForegroundColor Cyan
Assert ((Get-BlockCheck 'tiktok.com' @('0.0.0.0') '' 'blocked').pass) '0.0.0.0 = blocked, pass'
Assert ((Get-BlockCheck 'tiktok.com' @('0.0.0.0', '::') '' 'blocked').state -eq 'blocked') '0.0.0.0 and :: = blocked'
$c = Get-BlockCheck 'tiktok.com' @('0.0.0.0', '23.1.2.3') '' 'blocked'
Assert ($c.state -eq 'reachable' -and -not $c.pass) 'one real address = reachable, not a pass'
$c = Get-BlockCheck 'tiktok.com' @('23.1.2.3') '' 'allowed'
Assert ($c.pass -and $c.say -match '23\.1\.2\.3') 'outside a schedule: reachable is a pass'
Assert (-not (Get-BlockCheck 'tiktok.com' @('0.0.0.0') '' 'allowed').pass) 'blocked when it should be allowed = not a pass'
$c = Get-BlockCheck 'tiktok.com' @() 'No such host' 'blocked'
Assert ($c.state -eq 'no-answer' -and $c.pass) 'no answer still cannot load'

Write-Host '== Generated scripts ==' -ForegroundColor Cyan
$libText = [IO.File]::ReadAllText($lib)
$runner = Get-ScheduleRunnerText $v.schedules $libText
Assert (Test-Parses $runner) 'runner parses'
Assert ($runner -notmatch '\$env:LOCALAPPDATA|AppData|Join-Path \$PSScriptRoot') 'runner reads nothing from user folders'
# Run the runner for real against a fake hosts file.
$tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), "pcst-sched-$([guid]::NewGuid().ToString('N')).txt")
[IO.File]::WriteAllText($tmp, $hostsText)
$always = Test-FamilySchedules @(@{ label = 'always'; days = 'every'; from = '00:00'; to = '23:59'; hosts = @('tiktok.com') })
$r2 = (Get-ScheduleRunnerText $always.schedules $libText) -replace '(?m)^\$hostsPath = .*$', "`$hostsPath = '$tmp'" -replace 'ipconfig\.exe /flushdns \| Out-Null', '' -replace 'attrib\.exe -r \$hostsPath \| Out-Null;', ''
& ([scriptblock]::Create($r2))
$res = [IO.File]::ReadAllText($tmp); Remove-Item -LiteralPath $tmp
$nowM = (Get-Date).Hour * 60 + (Get-Date).Minute
if ($nowM -lt 1439) { Assert ($res -match '0\.0\.0\.0 tiktok\.com' -and $res -match 'pornhub') 'runner really writes the section on a fake hosts file' } else { Write-Host '  SKIP  23:59 edge' }
$install = Get-ScheduleInstallScript $v.schedules $libText
Assert (Test-Parses $install) 'install script parses'
Assert ($install -match "-Daily -At '21:00'" -and $install -match "-Daily -At '07:00'" -and $install -match 'AtStartup' -and $install -match 'AtLogOn') 'triggers at each time, start-up and sign-in'
Assert ($install -match "TaskName 'Family Schedule'") 'task named Family* (Recovery removes it with the Family Plan)'
Assert ($install -match 'SetAccessRuleProtection\(\$true, \$false\)' -and $install -match "SetOwner\(\(New-Object Security\.Principal\.SecurityIdentifier 'S-1-5-32-544'\)\)" -and $install -match '/reset /T') 'runner folder locked to Administrators and SYSTEM (fresh ACL, Administrators own it)'
Assert ($install.IndexOf('Set-Acl -LiteralPath $dir') -lt $install.IndexOf('WriteAllText($runner')) 'folder is locked before the runner is written'
Assert ($install -match "UserId 'SYSTEM'") 'runs as SYSTEM (needs to write hosts)'
$clear = Get-ScheduleInstallScript @() $libText
$clearOuter = [regex]::Replace($clear, "(?s)\$runnerText = @'.*?\r?\n'@", '')
Assert ((Test-Parses $clear) -and $clearOuter -notmatch '(?<!Un)Register-ScheduledTask' -and $clearOuter -match 'Unregister-ScheduledTask') 'no schedules: task removed, runner clears the section'

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All family schedule tests passed.' -ForegroundColor Green
