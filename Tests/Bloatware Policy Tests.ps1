# Bloatware Policy Tests.ps1 - fake data only; changes nothing on this PC.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Engine\Bloatware Policy.ps1')
$script:failed = 0
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:failed++ }
}

Write-Host 'Catalog'
$cat = @(Get-BloatwareCatalog)
Assert ($cat.Count -ge 20) 'catalog has entries'
Assert (@($cat | Where-Object { $_.risk -notin 'spying', 'abroad', 'ads', 'clutter' }).Count -eq 0) 'every entry has a known risk'
Assert (@($cat | Where-Object { -not $_.why -or -not $_.name -or -not $_.id }).Count -eq 0) 'every entry explains itself'
$idList = @($cat | ForEach-Object { $_['id'] })
Assert (@($idList | Select-Object -Unique).Count -eq $idList.Count) 'ids are unique'
foreach ($c in $cat) { try { [void]('' -match $c.match) } catch { Assert $false "pattern for $($c.id) is valid" } }

Write-Host 'Finding bloatware'
$apps = @(
    @{ key = 'Avast Antivirus'; name = 'Avast Free Antivirus'; publisher = 'Gen Digital Inc.'; uninstall = '"C:\Program Files\Avast Software\Avast\setup\Instup.exe" /control_panel' },
    @{ key = '{11111111-2222-3333-4444-555555555555}'; name = 'McAfee LiveSafe'; publisher = 'McAfee, LLC'; uninstall = 'MsiExec.exe /X{11111111-2222-3333-4444-555555555555}' },
    @{ key = 'WildTangent'; name = 'WildTangent Games App'; publisher = 'WildTangent'; uninstall = '' },
    @{ key = '360TS'; name = '360 Total Security'; publisher = 'Qihu 360'; uninstall = 'C:\Program Files (x86)\360\Total Security\Uninstall.exe' },
    @{ key = 'DB'; name = 'Driver Booster 11'; publisher = 'IObit'; uninstall = '"C:\Program Files (x86)\IObit\Driver Booster\unins000.exe"' },
    # Must never be listed
    @{ key = 'intel'; name = 'Intel(R) Graphics Driver'; publisher = 'Intel Corporation'; uninstall = 'x' },
    @{ key = 'nv'; name = 'NVIDIA Graphics Driver 560.94'; publisher = 'NVIDIA Corporation'; uninstall = 'x' },
    @{ key = 'dellsa'; name = 'Dell SupportAssist'; publisher = 'Dell Inc.'; uninstall = 'x' },
    @{ key = 'vantage'; name = 'Lenovo Vantage Service'; publisher = 'Lenovo Group Ltd.'; uninstall = 'x' },
    @{ key = 'edge'; name = 'Microsoft Edge'; publisher = 'Microsoft Corporation'; uninstall = 'x' },
    @{ key = 'chrome'; name = 'Google Chrome'; publisher = 'Google LLC'; uninstall = 'x' },
    @{ key = 'mb'; name = 'Malwarebytes version 5.1'; publisher = 'Malwarebytes'; uninstall = 'x' },
    @{ key = 'avgguy'; name = 'Avgerage Calculator'; publisher = 'Someone'; uninstall = 'x' }
)
$store = @(
    @{ name = 'king.com.CandyCrushSaga'; nonRemovable = $false },
    @{ name = 'BytedancePte.Ltd.TikTok'; nonRemovable = $false },
    @{ name = 'Microsoft.MicrosoftSolitaireCollection'; nonRemovable = $false },
    @{ name = 'Microsoft.WindowsCalculator'; nonRemovable = $false },
    @{ name = 'Microsoft.BingNews'; nonRemovable = $true }
)
$found = @(Find-Bloatware $apps $store)
$ids = @($found | ForEach-Object { $_.id })
foreach ($want in 'avast', 'mcafee', 'wildtangent', 'qihoo', 'driverupdaters', 'candycrush', 'tiktok', 'solitaire') { Assert ($ids -contains $want) "finds $want" }
foreach ($not in 'Intel', 'NVIDIA', 'Dell SupportAssist', 'Lenovo Vantage', 'Microsoft Edge', 'Google Chrome', 'Malwarebytes', 'Avgerage', 'Calculator') {
    Assert (-not ($found | Where-Object { $_.program -like "*$not*" })) "never lists $not"
}
Assert (-not ($found | Where-Object { $_.program -eq 'Microsoft.BingNews' })) 'skips Store apps Windows marks as not removable'
Assert ($found[0].risk -eq 'spying') 'spying is listed first'
Assert ((($found | Where-Object id -eq 'wildtangent').removable) -eq $false) 'no uninstaller: points to Settings instead'
Assert ((($found | Where-Object id -eq 'qihoo').country) -eq 'China') 'shows the country'

Write-Host 'Uninstall plans'
$p = Get-UninstallPlan 'MsiExec.exe /I{11111111-2222-3333-4444-555555555555}'
Assert ($p.type -eq 'msi' -and $p.guid -eq '{11111111-2222-3333-4444-555555555555}') 'MSI /I becomes msiexec /x'
$p = Get-UninstallPlan '"C:\Program Files\Avast Software\Avast\setup\Instup.exe" /control_panel'
Assert ($p.type -eq 'exe' -and $p.exe -like '*Instup.exe' -and $p.args -eq '/control_panel') 'quoted exe with arguments'
$p = Get-UninstallPlan 'C:\Program Files (x86)\360\Total Security\Uninstall.exe'
Assert ($p.type -eq 'exe' -and $p.exe -like '*Uninstall.exe') 'unquoted exe path with spaces'
Assert ($null -eq (Get-UninstallPlan 'cmd.exe /c del C:\ /s')) 'refuses cmd'
Assert ($null -eq (Get-UninstallPlan '"C:\Windows\System32\rundll32.exe" foo.dll,Uninstall')) 'refuses rundll32'
Assert ($null -eq (Get-UninstallPlan '"C:\x\un.exe" /S & calc.exe')) 'refuses chained commands'
Assert ($null -eq (Get-UninstallPlan '"C:\x\un.exe" $(evil)')) 'refuses PowerShell expressions'
Assert ($null -eq (Get-UninstallPlan '\\server\share\un.exe')) 'refuses network paths'
Assert ($null -eq (Get-UninstallPlan '')) 'empty: no plan'

Write-Host 'Removal script'
$uninst = @{}; foreach ($a in $apps) { $uninst['app:' + $a.key] = $a.uninstall }
$pick = @($found | Where-Object { $_.id -in 'avast', 'mcafee', 'candycrush', 'wildtangent' })
$s = Get-BloatwareRemoveScript $pick $uninst
Assert ($s -match "Get-AppxPackage -AllUsers -Name 'king\.com\.CandyCrushSaga' \| Remove-AppxPackage -AllUsers") 'removes the Store app for all users'
Assert ($s -match 'Remove-AppxProvisionedPackage') 'stops it coming back for new users'
Assert ($s -match "msiexec\.exe -ArgumentList '/x \{11111111-2222-3333-4444-555555555555\} /qb'") 'MSI uninstall with visible progress'
Assert ($s -match "Start-Process -FilePath 'C:\\Program Files\\Avast Software\\Avast\\setup\\Instup\.exe' -ArgumentList '/control_panel' -Wait") 'runs the vendor uninstaller'
Assert ($s -notmatch 'WildTangent') 'skips programs with no safe uninstaller'
$tok = $null; $err = $null; [void][Management.Automation.Language.Parser]::ParseInput($s, [ref]$tok, [ref]$err)
Assert (@($err).Count -eq 0) 'removal script parses'
Assert ((Get-BloatwareRemoveScript @() $uninst) -eq '') 'nothing chosen: no script'
$evil = @([ordered]@{ kind = 'store'; program = "x'; Remove-Item C:\ -Recurse; '"; name = 'x' })
Assert ((Get-BloatwareRemoveScript $evil @{}) -eq '') 'odd Store names are refused'

Write-Host 'Firmware reinstalls (WPBT)'
Assert ((Get-WpbtStatus $null $false).state -eq 'none') 'no firmware program'
Assert ((Get-WpbtStatus $null $true).state -eq 'active') 'firmware program present'
Assert ((Get-WpbtStatus 1 $true).state -eq 'blocked') 'blocked by the setting'
Assert ((Get-WpbtStatus 0 $true).state -eq 'active') 'setting 0 does not block'
foreach ($b in $true, $false) {
    $w = Get-WpbtScript $b; $err = $null; [void][Management.Automation.Language.Parser]::ParseInput($w, [ref]$null, [ref]$err)
    Assert (@($err).Count -eq 0 -and $w -match 'DisableWpbtExecution') "WPBT script ($b) parses"
}

if ($script:failed) { Write-Host "$($script:failed) bloatware test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host 'All bloatware policy tests passed.' -ForegroundColor Green
