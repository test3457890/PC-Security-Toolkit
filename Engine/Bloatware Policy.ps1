# Bloatware Policy.ps1 - pure decisions for the Bloatware Check. No side effects.
#
# Bloatware is software you did not choose: trials, games and "helper" apps put on a new PC, or
# bundled with other installers. Most of it is clutter or advertising; some of it collects data.
# Each catalog entry says which, in plain words, so the owner decides what to remove.
#
# Never listed: drivers and the tools that deliver them (Intel, AMD, NVIDIA, Realtek, and the PC
# maker's own support/update apps), Windows itself, and security software the owner relies on
# unless it is documented as selling data.
#
# risk: 'spying'   - documented as selling or sharing your data
#       'abroad'   - sends data to its company's servers in China or Russia
#       'ads'      - shows adverts, nags to pay, or scares you into buying
#       'clutter'  - harmless but unwanted (preinstalled streaming apps and the like)

function Get-BloatwareCatalog {
    return @(
        # ---- Microsoft Store apps (matched on the package name) ----
        [ordered]@{ id = 'candycrush'; kind = 'store'; match = '^king\.com\.'; name = 'Candy Crush and other King games'; maker = 'King'; country = 'Sweden'; risk = 'ads'; why = 'Preinstalled free-to-play games with in-app purchases and adverts.' },
        [ordered]@{ id = 'tiktok'; kind = 'store'; match = '^BytedancePte\.Ltd\.TikTok$'; name = 'TikTok'; maker = 'ByteDance'; country = 'China'; risk = 'abroad'; why = 'Sends usage data to ByteDance, a company based in China.' },
        [ordered]@{ id = 'facebook'; kind = 'store'; match = '^(Facebook\.(Facebook|Instagram|InstagramBeta|317180B0BB486)|FACEBOOK\.317180B0BB486)$'; name = 'Facebook / Instagram'; maker = 'Meta'; country = 'USA'; risk = 'ads'; why = 'Preinstalled shortcut app; Meta tracks activity to target adverts.' },
        [ordered]@{ id = 'disney'; kind = 'store'; match = '^Disney\.'; name = 'Disney+'; maker = 'Disney'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled streaming app.' },
        [ordered]@{ id = 'primevideo'; kind = 'store'; match = '^AmazonVideo\.PrimeVideo$'; name = 'Prime Video'; maker = 'Amazon'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled streaming app.' },
        [ordered]@{ id = 'netflix'; kind = 'store'; match = '^4DF9E0F8\.Netflix$'; name = 'Netflix'; maker = 'Netflix'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled streaming app.' },
        [ordered]@{ id = 'spotify'; kind = 'store'; match = '^SpotifyAB\.SpotifyMusic$'; name = 'Spotify'; maker = 'Spotify'; country = 'Sweden'; risk = 'clutter'; why = 'Often preinstalled. Keep it if you use it.' },
        [ordered]@{ id = 'linkedin'; kind = 'store'; match = '^7EE7776C\.LinkedInforWindows$'; name = 'LinkedIn'; maker = 'Microsoft'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled shortcut app.' },
        [ordered]@{ id = 'booking'; kind = 'store'; match = '^PricelinePartnerNetwork\.Booking'; name = 'Booking.com'; maker = 'Booking Holdings'; country = 'Netherlands'; risk = 'ads'; why = 'Preinstalled advertising app.' },
        [ordered]@{ id = 'solitaire'; kind = 'store'; match = '^Microsoft\.MicrosoftSolitaireCollection$'; name = 'Solitaire Collection'; maker = 'Microsoft'; country = 'USA'; risk = 'ads'; why = 'Shows video adverts unless you pay.' },
        [ordered]@{ id = 'bingnews'; kind = 'store'; match = '^Microsoft\.BingNews$'; name = 'Microsoft News'; maker = 'Microsoft'; country = 'USA'; risk = 'ads'; why = 'News feed with adverts.' },
        [ordered]@{ id = 'mcafeestore'; kind = 'store'; match = '^5A894077\.McAfeeSecurity$'; name = 'McAfee Security (Store app)'; maker = 'McAfee'; country = 'USA'; risk = 'ads'; why = 'Trial that asks you to pay. Windows Security already protects this PC.' },
        [ordered]@{ id = 'expressvpnstore'; kind = 'store'; match = '^ExpressVPN\.ExpressVPN$'; name = 'ExpressVPN (preinstalled offer)'; maker = 'Kape Technologies'; country = 'UK'; risk = 'ads'; why = 'Preinstalled offer. Keep it if you pay for and use it.' },
        [ordered]@{ id = 'alexa'; kind = 'store'; match = '^57540AMZNMobileLLC\.AmazonAlexa$'; name = 'Amazon Alexa'; maker = 'Amazon'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled voice assistant app on many new PCs. Keep it if you use Alexa.' },
        [ordered]@{ id = 'hulu'; kind = 'store'; match = '^HULULLC\.HULUPLUS$'; name = 'Hulu'; maker = 'Hulu'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled streaming app.' },
        [ordered]@{ id = 'twitter'; kind = 'store'; match = '^9E2F88E3\.Twitter$'; name = 'Twitter / X'; maker = 'X Corp'; country = 'USA'; risk = 'ads'; why = 'Preinstalled shortcut app that tracks activity to target adverts.' },
        [ordered]@{ id = 'adobeexpress'; kind = 'store'; match = '^AdobeSystemsIncorporated\.AdobePhotoshopExpress$'; name = 'Adobe Photoshop Express'; maker = 'Adobe'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled photo editor with paid upgrades.' },
        [ordered]@{ id = 'keeper'; kind = 'store'; match = '^KeeperSecurityInc\.Keeper$'; name = 'Keeper password manager (trial)'; maker = 'Keeper Security'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled trial that asks you to pay. Keep it only if you already use Keeper.' },
        [ordered]@{ id = 'sponsoredgames'; kind = 'store'; match = '^(A278AB0D\.(MarchofEmpires|DisneyMagicKingdoms)|D5EA27B7\.Bubblewitch3Saga|flaregamesGmbH\.RoyalRevolt2|king\.com\.)'; name = 'Sponsored games (March of Empires, Bubble Witch, Royal Revolt)'; maker = 'various'; country = ''; risk = 'ads'; why = 'Preinstalled free-to-play games with adverts and in-app purchases.' },
        [ordered]@{ id = 'dellcustomer'; kind = 'store'; match = '^DellInc\.DellCustomerConnect$'; name = 'Dell Customer Connect'; maker = 'Dell'; country = 'USA'; risk = 'ads'; why = 'Preinstalled survey and offers app from Dell. Dell SupportAssist and driver updates are not touched.' },
        [ordered]@{ id = 'hpwelcome'; kind = 'store'; match = '^AD2F1837\.(HPRegistration|HPPrivacySettings|HPJumpStarts|HPWelcome)$'; name = 'HP Registration, Welcome and Privacy Settings'; maker = 'HP'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled sign-up and welcome apps from HP. HP Support Assistant and HP Smart are not touched.' },
        [ordered]@{ id = 'officehub'; kind = 'store'; match = '^Microsoft\.MicrosoftOfficeHub$'; name = 'Microsoft 365 (Office) shortcut app'; maker = 'Microsoft'; country = 'USA'; risk = 'ads'; why = 'Preinstalled shortcut that pushes a Microsoft 365 subscription. Office programs you installed are not removed.' },
        [ordered]@{ id = 'clipchamp'; kind = 'store'; match = '^Clipchamp\.Clipchamp$'; name = 'Clipchamp video editor'; maker = 'Microsoft'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled video editor with paid upgrades.' },
        [ordered]@{ id = 'teamspersonal'; kind = 'store'; match = '^MicrosoftTeams$'; name = 'Microsoft Teams (personal, preinstalled)'; maker = 'Microsoft'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled chat app. Your work or school Teams is a different app and is not touched.' },
        [ordered]@{ id = 'feedbackhub'; kind = 'store'; match = '^Microsoft\.WindowsFeedbackHub$'; name = 'Feedback Hub'; maker = 'Microsoft'; country = 'USA'; risk = 'clutter'; why = 'Sends feedback and diagnostic data to Microsoft. Only needed if you report Windows problems.' },
        [ordered]@{ id = 'tipsapp'; kind = 'store'; match = '^Microsoft\.Getstarted$'; name = 'Tips'; maker = 'Microsoft'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled tips app that promotes Microsoft services.' },

        # ---- Desktop programs (matched on the program name or publisher) ----
        [ordered]@{ id = 'avast'; kind = 'app'; match = '^(Avast|AVAST Software)'; name = 'Avast'; maker = 'Gen Digital (Avast)'; country = 'Czech Republic'; risk = 'spying'; why = 'Avast sold users'' browsing history through its Jumpshot subsidiary; the US FTC fined it 16.5 million dollars in 2024. Windows Security already protects this PC.' },
        [ordered]@{ id = 'avg'; kind = 'app'; match = '^AVG\b'; name = 'AVG'; maker = 'Gen Digital (Avast)'; country = 'Czech Republic'; risk = 'spying'; why = 'AVG belongs to Avast, which sold users'' browsing history (US FTC fine, 2024). Windows Security already protects this PC.' },
        [ordered]@{ id = 'mcafee'; kind = 'app'; match = '^McAfee'; name = 'McAfee'; maker = 'McAfee'; country = 'USA'; risk = 'ads'; why = 'Usually a preinstalled trial that nags you to pay. Windows Security already protects this PC.' },
        [ordered]@{ id = 'norton'; kind = 'app'; match = '^(Norton\b|NortonLifeLock)'; name = 'Norton'; maker = 'Gen Digital'; country = 'USA'; risk = 'ads'; why = 'Usually a preinstalled trial that nags you to pay. Windows Security already protects this PC.' },
        [ordered]@{ id = 'qihoo'; kind = 'app'; match = '^(360 Total Security|360 Security|Qihoo)'; name = '360 Total Security'; maker = 'Qihoo 360'; country = 'China'; risk = 'abroad'; why = 'Sends data to its company''s servers in China. Windows Security already protects this PC.' },
        [ordered]@{ id = 'tencentpcm'; kind = 'app'; match = '^(Tencent PC Manager|QQPCMgr)'; name = 'Tencent PC Manager'; maker = 'Tencent'; country = 'China'; risk = 'abroad'; why = 'Sends data to its company''s servers in China.' },
        [ordered]@{ id = 'baidu'; kind = 'app'; match = '^(Baidu Antivirus|Baidu Browser|Baidu PC Faster|Baidu Spark)'; name = 'Baidu tools'; maker = 'Baidu'; country = 'China'; risk = 'abroad'; why = 'Sends data to its company''s servers in China; often bundled with other installers.' },
        [ordered]@{ id = 'yandexbrowser'; kind = 'app'; match = '^Yandex\b'; name = 'Yandex Browser'; maker = 'Yandex'; country = 'Russia'; risk = 'abroad'; why = 'Sends data to its company''s servers in Russia; often bundled with other installers.' },
        [ordered]@{ id = 'wildtangent'; kind = 'app'; match = '^WildTangent'; name = 'WildTangent Games'; maker = 'WildTangent'; country = 'USA'; risk = 'ads'; why = 'Preinstalled trial games with adverts.' },
        [ordered]@{ id = 'cyberlink'; kind = 'app'; match = '^(CyberLink|Power2Go|PowerDVD|PowerDirector|YouCam|LabelPrint)'; name = 'CyberLink trial software'; maker = 'CyberLink'; country = 'Taiwan'; risk = 'clutter'; why = 'Preinstalled trial versions. Keep any you paid for and use.' },
        [ordered]@{ id = 'dellpromo'; kind = 'app'; nameOnly = $true; match = '^Dell Customer Connect'; name = 'Dell Customer Connect'; maker = 'Dell'; country = 'USA'; risk = 'ads'; why = 'Preinstalled survey and offers program from Dell. Dell SupportAssist and driver updates are not touched.' },
        [ordered]@{ id = 'hpextras'; kind = 'app'; nameOnly = $true; match = '^(HP Registration|HP Welcome|HP Privacy Settings|HP Documentation|HP Jumpstart)'; name = 'HP Registration, Welcome and Documentation'; maker = 'HP'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled sign-up and welcome programs from HP. HP Support Assistant and HP Smart are not touched.' },
        [ordered]@{ id = 'lenovoextras'; kind = 'app'; nameOnly = $true; match = '^(Lenovo Welcome|Lenovo Reach|Lenovo Customer Feedback)'; name = 'Lenovo Welcome, Reach and Feedback'; maker = 'Lenovo'; country = 'China'; risk = 'ads'; why = 'Preinstalled welcome, offers and feedback programs from Lenovo. Lenovo Vantage and System Update are not touched.' },
        [ordered]@{ id = 'asusgift'; kind = 'app'; nameOnly = $true; match = '^ASUS\s?Gift\s?Box'; name = 'ASUS GiftBox'; maker = 'ASUS'; country = 'Taiwan'; risk = 'ads'; why = 'Preinstalled offers program from ASUS. MyASUS and Armoury Crate are not touched.' },
        [ordered]@{ id = 'aceroffers'; kind = 'app'; nameOnly = $true; match = '^(Acer Collection|Acer Jumpstart|Acer Product Registration)'; name = 'Acer Collection, Jumpstart and Registration'; maker = 'Acer'; country = 'Taiwan'; risk = 'ads'; why = 'Preinstalled offers and sign-up programs from Acer. Acer Care Center is not touched.' },
        [ordered]@{ id = 'msiextras'; kind = 'app'; nameOnly = $true; match = '^MSI App Player'; name = 'MSI App Player'; maker = 'MSI'; country = 'Taiwan'; risk = 'clutter'; why = 'Preinstalled Android-app player. MSI Center and Dragon Center are not touched.' },
        [ordered]@{ id = 'razercortex'; kind = 'app'; nameOnly = $true; match = '^Razer Cortex'; name = 'Razer Cortex'; maker = 'Razer'; country = 'USA'; risk = 'ads'; why = 'Game "booster" that shows offers. Razer Synapse (your keyboard and mouse settings) is not touched.' },
        [ordered]@{ id = 'toshibaextras'; kind = 'app'; nameOnly = $true; match = '^((TOSHIBA|Toshiba|Dynabook) (Registration|Online Product Information))'; name = 'Toshiba / Dynabook registration and product info'; maker = 'Toshiba / Dynabook'; country = 'Japan'; risk = 'clutter'; why = 'Preinstalled sign-up and product-info programs. The Service Station (updates) is not touched.' },
        [ordered]@{ id = 'vaioextras'; kind = 'app'; nameOnly = $true; match = '^(Messages from VAIO|VAIO Registration)'; name = 'Messages from VAIO and VAIO Registration'; maker = 'VAIO'; country = 'Japan'; risk = 'ads'; why = 'Preinstalled messages and sign-up programs. VAIO Care is not touched.' },
        [ordered]@{ id = 'driverupdaters'; kind = 'app'; match = '^(Driver Booster|DriverPack|Driver Easy|DriverMax|Driver Reviver|Driver Support|Driver Updater|Smart Driver)'; name = 'Driver updater'; maker = 'various'; country = ''; risk = 'ads'; why = 'Scares you about "outdated drivers" to sell a licence. Windows Update and your PC maker''s own tool already install drivers.' },
        [ordered]@{ id = 'cleaners'; kind = 'app'; match = '^(Reimage|Restoro|MyCleanPC|PC Optimizer|Advanced SystemCare|SlimCleaner|WinZip System Utilities|Segurazo|PC Accelerate|Total PC Cleaner|PC Cleaner)'; name = 'PC "cleaner" / optimizer'; maker = 'various'; country = ''; risk = 'ads'; why = 'Reports scary problems to sell a licence. Windows already cleans up after itself (and this toolkit''s Storage tab does it for free).' },
        [ordered]@{ id = 'toolbars'; kind = 'app'; match = '^(Ask Toolbar|Conduit|Babylon|MyWebSearch|Yahoo! Toolbar|Bing Bar|Search Protect|Delta Toolbar|Web Companion)'; name = 'Browser toolbar / search changer'; maker = 'various'; country = ''; risk = 'ads'; why = 'Changes your search engine and home page to show adverts.' },
        [ordered]@{ id = 'dropboxpromo'; kind = 'app'; match = '^(Dropbox 25 GB|Dropbox Promotion|Get Dropbox)'; name = 'Dropbox offer'; maker = 'Dropbox'; country = 'USA'; risk = 'clutter'; why = 'Preinstalled sign-up offer (not Dropbox itself).' }
    )
}

# Never offered for removal, whatever a catalog pattern says: drivers, the PC maker's update tools,
# and Microsoft's own system parts.
function Test-BloatwareProtected([string]$Name, [string]$Publisher) {
    $text = "$Name|$Publisher"
    return ($text -match '(?i)\b(Intel|AMD|Advanced Micro Devices|NVIDIA|Realtek|Qualcomm|Synaptics|ELAN|Broadcom|MediaTek)\b' -or
            $text -match '(?i)(Driver|Chipset|Firmware|BIOS)\b.*\|.*(Dell|HP|Hewlett|Lenovo|ASUS|Acer|MSI|Samsung|Microsoft)' -or
            $text -match '(?i)^(Dell SupportAssist|Dell Update|Dell Command|HP Support Assistant|HP Smart|Lenovo Vantage|Lenovo System Update|MyASUS|Armoury Crate|Acer Care Center|MSI Center|Samsung Update|Samsung Settings|MSI Dragon Center|Mystic Light|Razer Synapse|GIGABYTE Control Center|VAIO Care|(TOSHIBA|Dynabook) Service Station|LG Update|HUAWEI PC Manager|Surface Diagnostic)' -or
            $text -match '(?i)^Microsoft (Edge|Visual C\+\+|\.NET|Windows|Update Health|Defender)' -or
            $Name -match '(?i)(SupportAssist|Command\s*\|\s*Update|Dell Update|HP Support (Assistant|Solutions)|HP Smart|Lenovo Vantage|Lenovo System Update|Lenovo Hotkeys|MyASUS|Armoury Crate|Acer Care Center|MSI Center|Dragon Center|Mystic Light|Samsung (Update|Settings)|Razer Synapse|GIGABYTE Control Center|VAIO Care|(TOSHIBA|Dynabook) Service Station|LG Update|HUAWEI PC Manager|Surface Diagnostic)' -or
            ($Publisher -match '(?i)\b(Dell|HP|Hewlett|Lenovo|ASUS|Acer|MSI|Samsung|Razer|GIGABYTE|VAIO|TOSHIBA|Dynabook|LG|Huawei)\b' -and $Name -match '(?i)(update|support|driver|firmware|bios|diagnostic|recovery|hotkey|power|battery|thermal)'))
}

# $Apps: @{ key; name; publisher; uninstall; quietUninstall }  (from the Uninstall registry keys)
# $StoreApps: @{ name; fullName; nonRemovable }                 (from Get-AppxPackage)
function Find-Bloatware($Apps, $StoreApps) {
    $out = New-Object System.Collections.Generic.List[object]
    $catalog = @(Get-BloatwareCatalog)
    foreach ($s in @($StoreApps)) {
        if (-not $s -or -not $s.name -or $s.nonRemovable) { continue }
        foreach ($c in $catalog | Where-Object { $_.kind -eq 'store' }) {
            if ($s.name -match $c.match) {
                $out.Add([ordered]@{ key = 'store:' + $s.name; id = $c.id; kind = 'store'; program = [string]$s.name; name = $c.name; maker = $c.maker; country = $c.country; risk = $c.risk; why = $c.why; removable = $true; how = 'Removed for every user, and Windows will not add it back for new users.' })
                break
            }
        }
    }
    foreach ($a in @($Apps)) {
        if (-not $a -or -not $a.name) { continue }
        if (Test-BloatwareProtected $a.name $a.publisher) { continue }
        foreach ($c in $catalog | Where-Object { $_.kind -eq 'app' }) {
            if ($a.name -match $c.match -or (-not $c.nameOnly -and ([string]$a.publisher) -match $c.match)) {
                $plan = Get-UninstallPlan $a.uninstall
                $out.Add([ordered]@{ key = 'app:' + $a.key; id = $c.id; kind = 'app'; program = [string]$a.name; name = $c.name; maker = $c.maker; country = $c.country; risk = $c.risk; why = $c.why
                    removable = [bool]$plan; how = $(if ($plan) { 'Its own uninstaller opens; follow its steps.' } else { 'Remove it in Settings > Apps > Installed apps.' }) })
                break
            }
        }
    }
    $order = @{ spying = 0; abroad = 1; ads = 2; clutter = 3 }
    return @($out.ToArray() | Sort-Object { $order[$_.risk] }, { $_.name })
}

# Turns a registry UninstallString into something safe to run, or $null.
#   MsiExec.exe /I{GUID} or /X{GUID}   -> msiexec /x {GUID}
#   "C:\...\uninstall.exe" /args       -> that exe with those args (the vendor's own uninstaller)
function Get-UninstallPlan([string]$UninstallString) {
    $u = ([string]$UninstallString).Trim()
    if (-not $u) { return $null }
    if ($u -match '(?i)^"?(?:[A-Za-z]:\\Windows\\System32\\)?msiexec(?:\.exe)?"?\s+/[IX]\s*(\{[0-9A-F\-]{36}\})\s*$') {
        return @{ type = 'msi'; guid = $Matches[1].ToUpperInvariant() }
    }
    $exe = $null; $args_ = ''
    if ($u -match '^"([^"]+)"\s*(.*)$') { $exe = $Matches[1]; $args_ = $Matches[2] }
    elseif ($u -match '^([A-Za-z]:\\[^"]+?\.exe)\s*(.*)$') { $exe = $Matches[1]; $args_ = $Matches[2] }
    if (-not $exe -or $exe -notmatch '^[A-Za-z]:\\[^<>|*?"]+\.exe$') { return $null }
    if ($exe -match '(?i)\\(cmd|powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript)\.exe$') { return $null }
    if ($args_ -match '[|&;<>`$]') { return $null }
    return @{ type = 'exe'; exe = $exe; args = $args_.Trim() }
}

function Format-BwQuoted([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

# Elevated script (run through Verified Run) that removes the chosen findings.
# $Findings: entries from Find-Bloatware; $Uninstall: key -> UninstallString for desktop programs.
function Get-BloatwareRemoveScript($Findings, [hashtable]$Uninstall) {
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add('# PC Security Toolkit - remove the bloatware you ticked')
    $L.Add('# Store apps are removed silently. Each desktop program opens its own uninstaller: follow its steps.')
    $L.Add('$ErrorActionPreference = ''Continue''')
    $n = 0
    foreach ($f in @($Findings)) {
        if ($f.kind -eq 'store' -and $f.program -match '^[A-Za-z0-9.\-_]{3,120}$') {
            $q = Format-BwQuoted $f.program
            $L.Add("Write-Host 'Removing $($f.name -replace "'", '')...' -ForegroundColor Cyan")
            $L.Add("Get-AppxPackage -AllUsers -Name $q | Remove-AppxPackage -AllUsers")
            $L.Add("Get-AppxProvisionedPackage -Online | Where-Object { `$_.DisplayName -eq $q } | Remove-AppxProvisionedPackage -Online | Out-Null")
            $n++
        } elseif ($f.kind -eq 'app') {
            $plan = Get-UninstallPlan $Uninstall[$f.key]
            if (-not $plan) { continue }
            $L.Add("Write-Host 'Uninstalling $(([string]$f.program) -replace "'", '')...' -ForegroundColor Cyan")
            if ($plan.type -eq 'msi') {
                $L.Add("Start-Process msiexec.exe -ArgumentList '/x $($plan.guid) /qb' -Wait")
            } else {
                $argPart = if ($plan.args) { " -ArgumentList $(Format-BwQuoted $plan.args)" } else { '' }
                $L.Add("if (Test-Path -LiteralPath $(Format-BwQuoted $plan.exe)) { Start-Process -FilePath $(Format-BwQuoted $plan.exe)$argPart -Wait } else { Write-Host '  Its uninstaller is missing: remove it in Settings > Apps.' -ForegroundColor Yellow }")
            }
            $n++
        }
    }
    if (-not $n) { return '' }
    $L.Add("Write-Host 'Done. Click Check again in the toolkit to see what is left.' -ForegroundColor Green")
    return ($L -join "`r`n")
}

# ---- Firmware reinstalls (WPBT) ----
# Some PC makers put a program in the firmware that Windows runs at every start-up (the Windows
# Platform Binary Table). It can reinstall their software after you remove it, or after a clean
# Windows install. Windows drops it as C:\Windows\System32\wpbbin.exe; setting
# DisableWpbtExecution = 1 tells Windows not to run it.
function Get-WpbtStatus([object]$DisableValue, [bool]$WpbbinExists) {
    $blocked = ($DisableValue -as [int]) -eq 1
    $state = if ($blocked) { 'blocked' } elseif ($WpbbinExists) { 'active' } else { 'none' }
    return @{ state = $state; blocked = $blocked; wpbbin = $WpbbinExists }
}

function Get-WpbtScript([bool]$Block) {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    if ($Block) {
        return (@('# PC Security Toolkit - stop the PC''s firmware reinstalling software (WPBT)',
            "Set-ItemProperty -LiteralPath '$key' -Name 'DisableWpbtExecution' -Value 1 -Type DWord",
            "Write-Host 'Done. Windows will no longer run the program stored in the firmware. Restart to apply.' -ForegroundColor Green") -join "`r`n")
    }
    return (@('# PC Security Toolkit - let the firmware program (WPBT) run again',
        "Remove-ItemProperty -LiteralPath '$key' -Name 'DisableWpbtExecution' -ErrorAction SilentlyContinue",
        "Write-Host 'Done. Restart to apply.' -ForegroundColor Green") -join "`r`n")
}
