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
Write-Host 'Maker extras (Dell, HP, Lenovo, ASUS, Acer, Microsoft)'
$oemApps = @(
    @{ key = 'dcc'; name = 'Dell Customer Connect'; publisher = 'Dell Inc.'; uninstall = '"C:\Program Files\Dell\DCC\unins000.exe"' },
    @{ key = 'hpreg'; name = 'HP Registration Service'; publisher = 'HP Inc.'; uninstall = '"C:\Program Files\HP\Reg\unins000.exe"' },
    @{ key = 'lw'; name = 'Lenovo Welcome'; publisher = 'Lenovo'; uninstall = '"C:\Program Files\Lenovo\Welcome\unins000.exe"' },
    @{ key = 'gb'; name = 'ASUS GiftBox'; publisher = 'ASUSTeK Computer Inc.'; uninstall = '"C:\Program Files\ASUS\GiftBox\unins000.exe"' },
    @{ key = 'ac'; name = 'Acer Collection'; publisher = 'Acer Incorporated'; uninstall = '"C:\Program Files\Acer\Collection\unins000.exe"' },
    # Maker update and support tools: never listed
    @{ key = 'h1'; name = 'HP Support Assistant'; publisher = 'HP Inc.'; uninstall = 'x' },
    @{ key = 'h2'; name = 'HP Smart'; publisher = 'HP Inc.'; uninstall = 'x' },
    @{ key = 'd1'; name = 'Dell SupportAssist OS Recovery'; publisher = 'Dell Inc.'; uninstall = 'x' },
    @{ key = 'd2'; name = 'Dell Command | Update'; publisher = 'Dell Inc.'; uninstall = 'x' },
    @{ key = 'l1'; name = 'Lenovo System Update'; publisher = 'Lenovo'; uninstall = 'x' },
    @{ key = 'a1'; name = 'MyASUS'; publisher = 'ASUSTeK Computer Inc.'; uninstall = 'x' },
    @{ key = 'a2'; name = 'Armoury Crate'; publisher = 'ASUSTeK Computer Inc.'; uninstall = 'x' },
    @{ key = 'a3'; name = 'Acer Care Center'; publisher = 'Acer Incorporated'; uninstall = 'x' }
)
$oemStore = @(
    @{ name = 'DellInc.DellCustomerConnect'; nonRemovable = $false },
    @{ name = 'AD2F1837.HPRegistration'; nonRemovable = $false },
    @{ name = 'AD2F1837.HPSupportAssistant'; nonRemovable = $false },
    @{ name = 'AD2F1837.HPPrivacySettings'; nonRemovable = $false },
    @{ name = 'Microsoft.MicrosoftOfficeHub'; nonRemovable = $false },
    @{ name = 'Clipchamp.Clipchamp'; nonRemovable = $false },
    @{ name = 'MicrosoftTeams'; nonRemovable = $false },
    @{ name = 'MSTeams'; nonRemovable = $false },
    @{ name = 'Microsoft.WindowsFeedbackHub'; nonRemovable = $false },
    @{ name = 'Microsoft.Getstarted'; nonRemovable = $false },
    @{ name = 'Microsoft.WindowsStore'; nonRemovable = $false },
    @{ name = 'DellInc.DellDigitalDelivery'; nonRemovable = $false }
)
$oemFound = @(Find-Bloatware $oemApps $oemStore)
$oemIds = @($oemFound | ForEach-Object { $_.id })
foreach ($want in 'dellpromo', 'hpextras', 'lenovoextras', 'asusgift', 'aceroffers', 'dellcustomer', 'hpwelcome', 'officehub', 'clipchamp', 'teamspersonal', 'feedbackhub', 'tipsapp') { Assert ($oemIds -contains $want) "finds maker extra: $want" }
foreach ($not in 'Support Assistant', 'HP Smart', 'SupportAssist', 'Dell Command', 'System Update', 'MyASUS', 'Armoury', 'Care Center', 'HPSupportAssistant', 'MSTeams', 'WindowsStore', 'DellDigitalDelivery') {
    Assert (-not ($oemFound | Where-Object { $_.program -like "*$not*" })) "maker tool never listed: $not"
}
Assert (@($oemFound | Where-Object { $_.kind -eq 'app' -and $_.removable }).Count -eq 5) 'each maker extra program has a safe uninstaller'
Write-Host 'Maker protection is by name, not only by exact start'
foreach ($tool in 'Dell SupportAssist OS Recovery', 'SupportAssist', 'HP Support Solutions Framework', 'Lenovo Hotkeys', 'Dell Update for Windows Universal', 'ASUS Battery Health Charging') {
    Assert (Test-BloatwareProtected $tool 'Dell Inc.') "protected: $tool"
}
Assert (Test-BloatwareProtected 'Some Driver Package' 'Lenovo') 'a maker program that says driver, update or support is protected'
Assert (-not (Test-BloatwareProtected 'Dell Customer Connect' 'Dell Inc.')) 'the maker offers program itself is not protected'
$pubOnly = @(@{ key = 'pp'; name = 'Some Photo Tool'; publisher = 'Dell Customer Connect Ltd'; uninstall = '"C:\x\unins000.exe"' })
Assert (@(Find-Bloatware $pubOnly @()).Count -eq 0) 'maker entries match the program name only, never just the publisher'
Write-Host 'More makers and bundled sponsored apps'
$moreApps = @(
    @{ key = 'm1'; name = 'MSI App Player'; publisher = 'MSI'; uninstall = '"C:\Program Files\MSI\AP\unins000.exe"' },
    @{ key = 'r1'; name = 'Razer Cortex'; publisher = 'Razer Inc.'; uninstall = '"C:\Program Files\Razer\Cortex\unins000.exe"' },
    @{ key = 't1'; name = 'TOSHIBA Registration'; publisher = 'Toshiba'; uninstall = '"C:\Program Files\Toshiba\Reg\unins000.exe"' },
    @{ key = 'v1'; name = 'Messages from VAIO'; publisher = 'VAIO'; uninstall = '"C:\Program Files\VAIO\Msg\unins000.exe"' },
    # Maker tools of these makers: never listed
    @{ key = 'p1'; name = 'Razer Synapse 3'; publisher = 'Razer Inc.'; uninstall = 'x' },
    @{ key = 'p2'; name = 'GIGABYTE Control Center'; publisher = 'GIGABYTE'; uninstall = 'x' },
    @{ key = 'p3'; name = 'VAIO Care'; publisher = 'VAIO'; uninstall = 'x' },
    @{ key = 'p4'; name = 'Dynabook Service Station'; publisher = 'Dynabook'; uninstall = 'x' },
    @{ key = 'p5'; name = 'LG Update & Recovery'; publisher = 'LG Electronics'; uninstall = 'x' },
    @{ key = 'p6'; name = 'HUAWEI PC Manager'; publisher = 'Huawei'; uninstall = 'x' },
    @{ key = 'p7'; name = 'Samsung Settings'; publisher = 'Samsung'; uninstall = 'x' },
    @{ key = 'p8'; name = 'MSI Dragon Center'; publisher = 'MSI'; uninstall = 'x' }
)
$moreStore = @(
    @{ name = '57540AMZNMobileLLC.AmazonAlexa'; nonRemovable = $false },
    @{ name = 'HULULLC.HULUPLUS'; nonRemovable = $false },
    @{ name = '9E2F88E3.Twitter'; nonRemovable = $false },
    @{ name = 'AdobeSystemsIncorporated.AdobePhotoshopExpress'; nonRemovable = $false },
    @{ name = 'KeeperSecurityInc.Keeper'; nonRemovable = $false },
    @{ name = 'A278AB0D.MarchofEmpires'; nonRemovable = $false },
    @{ name = 'Microsoft.WindowsCalculator'; nonRemovable = $false }
)
$moreFound = @(Find-Bloatware $moreApps $moreStore)
$moreIds = @($moreFound | ForEach-Object { $_.id })
foreach ($want in 'msiextras', 'razercortex', 'toshibaextras', 'vaioextras', 'alexa', 'hulu', 'twitter', 'adobeexpress', 'keeper', 'sponsoredgames') { Assert ($moreIds -contains $want) "finds: $want" }
foreach ($not in 'Razer Synapse', 'GIGABYTE', 'VAIO Care', 'Service Station', 'LG Update', 'HUAWEI', 'Samsung Settings', 'Dragon Center', 'Calculator') {
    Assert (-not ($moreFound | Where-Object { $_.program -like "*$not*" })) "maker tool never listed: $not"
}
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
