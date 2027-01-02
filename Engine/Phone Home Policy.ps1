# Phone Home Policy.ps1 - pure decisions for "Stop phoning home". No side effects.
#
# The owner does not want apps from Chinese or Russian companies, or Chinese or Russian AI
# services, sending data to servers in those countries. This keeps the apps working offline and
# stops their network traffic:
#   - per-program Windows Firewall rules "Toolkit Block Outbound <app> - <file>" (outbound only)
#   - marked hosts-file blocks for Chinese and for Russian AI chat/API sites (one each)
#   - the Advisor never lists or uses Chinese- or Russian-made AI models, and DeepSeek is not offered
# Labels say what is true: where the company is based and that the app talks to its servers.
# It does not claim an app is malware.

function Get-PhoneHomeVendors {
    # match: regex on Publisher or DisplayName. folders: extra vendor folders to sweep (env vars expanded by the caller).
    # online: the app is mainly used online, so blocking breaks its main job.
    return @(
        [ordered]@{ id = 'wondershare'; vendor = 'Wondershare'; based = 'Shenzhen, China'; match = '^Wondershare'; online = $false
                    apps = 'Filmora, PDFelement, UniConverter, Recoverit, Dr.Fone, Helper Compact, NativePush'
                    folders = @('%LOCALAPPDATA%\Wondershare', '%ProgramFiles%\Wondershare', '%ProgramFiles(x86)%\Wondershare', '%CommonProgramFiles(x86)%\Wondershare', '%CommonProgramFiles%\Wondershare', '%ProgramData%\Wondershare', '%APPDATA%\Wondershare') },
        [ordered]@{ id = 'bytedance'; vendor = 'ByteDance'; based = 'Beijing, China'; match = '^(ByteDance|Bytedance Pte|CapCut|Lark Technologies)|^(CapCut|TikTok|Feishu|Lark)\b'; online = $false
                    apps = 'CapCut, TikTok, Lark / Feishu'; folders = @('%LOCALAPPDATA%\CapCut', '%LOCALAPPDATA%\TikTok LIVE Studio') },
        [ordered]@{ id = 'tencent'; vendor = 'Tencent'; based = 'Shenzhen, China'; match = '^Tencent|^(WeChat|Weixin|QQ|Tencent Meeting|VooV Meeting)\b'; online = $true
                    apps = 'WeChat, QQ, Tencent Meeting / VooV'; folders = @('%ProgramFiles%\Tencent', '%ProgramFiles(x86)%\Tencent') },
        [ordered]@{ id = 'alibaba'; vendor = 'Alibaba'; based = 'Hangzhou, China'; match = '^(Alibaba|DingTalk)|^(DingTalk|AliWangWang|Quark)\b'; online = $true
                    apps = 'DingTalk, AliWangWang, Quark'; folders = @('%ProgramFiles(x86)%\DingDing') },
        [ordered]@{ id = 'baidu'; vendor = 'Baidu'; based = 'Beijing, China'; match = '^Baidu|^(BaiduNetdisk|Baidu Netdisk)\b'; online = $true
                    apps = 'Baidu Netdisk'; folders = @('%APPDATA%\baidu') },
        [ordered]@{ id = 'kingsoft'; vendor = 'Kingsoft'; based = 'Beijing, China'; match = '^(Kingsoft|Zhuhai Kingsoft)|^WPS Office\b'; online = $false
                    apps = 'WPS Office'; folders = @('%LOCALAPPDATA%\Kingsoft') },
        [ordered]@{ id = 'qihoo'; vendor = 'Qihoo 360'; based = 'Beijing, China'; match = '^(Qihoo|360 Security|Beijing Qihu)|^360 Total Security\b'; online = $false
                    apps = '360 Total Security'; folders = @('%ProgramFiles(x86)%\360') },
        [ordered]@{ id = 'netease'; vendor = 'NetEase'; based = 'Hangzhou, China'; match = '^NetEase'; online = $true
                    apps = 'NetEase games (for example Marvel Rivals), NetEase Cloud Music'; folders = @() },
        [ordered]@{ id = 'huawei'; vendor = 'Huawei'; based = 'Shenzhen, China'; match = '^Huawei'; online = $false
                    apps = 'PC Manager, HiSuite'; folders = @('%ProgramFiles%\Huawei') },
        [ordered]@{ id = 'xiaomi'; vendor = 'Xiaomi'; based = 'Beijing, China'; match = '^Xiaomi'; online = $false
                    apps = 'Mi PC Suite, Xiaomi tools'; folders = @() },
        [ordered]@{ id = 'dji'; vendor = 'DJI'; based = 'Shenzhen, China'; match = '^(DJI|SZ DJI)'; online = $false
                    apps = 'DJI Assistant, DJI Fly desktop'; folders = @('%ProgramFiles%\DJI Product') },
        [ordered]@{ id = 'cctv'; vendor = 'Hikvision / Dahua'; based = 'Hangzhou, China'; match = '^(Hikvision|Hangzhou Hikvision|Zhejiang Dahua|Dahua)|^(iVMS-4200|SmartPSS)\b'; online = $true
                    apps = 'iVMS-4200, SmartPSS (camera viewers)'; folders = @() },
        # ---- Russia. Companies that moved their headquarters out of Russia (Wargaming, ABBYY,
        # Telegram in Dubai, JetBrains in Prague) are not listed.
        [ordered]@{ id = 'kaspersky'; vendor = 'Kaspersky'; based = 'Moscow, Russia'; match = '^(Kaspersky|AO Kaspersky)'; online = $true
                    apps = 'Kaspersky antivirus, VPN and Password Manager'
                    note = 'US sales were banned in 2024. Blocking stops its virus updates, so it stops protecting you: uninstall it and use Windows Security instead.'
                    folders = @('%ProgramFiles(x86)%\Kaspersky Lab', '%ProgramFiles%\Kaspersky Lab') },
        [ordered]@{ id = 'drweb'; vendor = 'Doctor Web'; based = 'Moscow, Russia'; match = '^(Doctor Web|Dr\.Web)'; online = $true
                    apps = 'Dr.Web antivirus, CureIt'
                    note = 'Blocking stops its virus updates, so it stops protecting you: uninstall it and use Windows Security instead.'; folders = @('%ProgramFiles%\DrWeb') },
        [ordered]@{ id = 'yandex'; vendor = 'Yandex'; based = 'Moscow, Russia'; match = '^(Yandex|YANDEX)'; online = $true
                    apps = 'Yandex Browser, Yandex Disk, Yandex Music, Alice'; folders = @('%LOCALAPPDATA%\Yandex') },
        [ordered]@{ id = 'vk'; vendor = 'VK (Mail.ru)'; based = 'Moscow, Russia'; match = '^(VK\b|V Kontakte|VKontakte|Mail\.Ru|LLC VK)|^(VK Messenger|VK Teams|VK Calls|ICQ New|Mail\.Ru Agent)\b'; online = $true
                    apps = 'VK Messenger, VK Teams, ICQ, Mail.Ru Agent'; folders = @() },
        [ordered]@{ id = 'lesta'; vendor = 'Lesta Games'; based = 'Saint Petersburg, Russia'; match = '^Lesta'; online = $true
                    apps = 'Lesta Game Center, Mir Tankov / Mir Korabley'; folders = @() },
        [ordered]@{ id = 'onec'; vendor = '1C'; based = 'Moscow, Russia'; match = '^(1C\b|1C-Soft|1C Company|1C:)'; online = $false
                    apps = '1C:Enterprise and other 1C programs'; folders = @() }
    )
}

# Match installed programs (from the Uninstall registry keys) to vendors.
# $Installed: objects with name, publisher, installLocation. Returns one entry per vendor found.
function Find-PhoneHomeApps($Installed, $Vendors) {
    $found = [ordered]@{}
    foreach ($app in @($Installed)) {
        $pub = [string]$app.publisher; $name = [string]$app.name
        if (-not $name) { continue }
        foreach ($v in $Vendors) {
            if ($pub -match $v.match -or $name -match $v.match) {
                if (-not $found.Contains($v.id)) { $found[$v.id] = [ordered]@{ id = $v.id; vendor = $v.vendor; based = $v.based; online = $v.online; note = [string]$v.note; programs = @(); locations = @() } }
                $found[$v.id].programs += $name
                $loc = ([string]$app.installLocation).Trim('"', ' ')
                if ($loc -and (Test-SafeInstallFolder $loc) -and ($found[$v.id].locations -notcontains $loc.TrimEnd('\'))) { $found[$v.id].locations += $loc.TrimEnd('\') }
                break
            }
        }
    }
    return @($found.Values)
}

# Never sweep a whole drive, Windows, or a shared root such as Program Files itself.
function Test-SafeInstallFolder([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\[^<>|*?"]+$') { return $false }
    $p = $Path.TrimEnd('\')
    $parts = @($p.Split('\') | Where-Object { $_ })
    if ($parts.Count -lt 3) { return $false }
    $tooBroad = @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users', 'Common Files', 'AppData', 'Local', 'Roaming', 'steamapps', 'common')
    if ($tooBroad -contains $parts[-1]) { return $false }
    if ($parts[1] -ieq 'Windows') { return $false }
    if ($parts[1] -ieq 'Users' -and $parts.Count -lt 5) { return $false }
    return $true
}

function Get-PhoneHomeRulePrefix([string]$Vendor) {
    return ('Toolkit Block Outbound ' + ($Vendor -replace '[^A-Za-z0-9 ]', '') + ' - ')
}

function Get-PhoneHomeRuleName([string]$Vendor, [string]$ExePath) {
    $leaf = ($ExePath -split '\\')[-1]
    $hash = Get-ShortHash $ExePath.ToLowerInvariant()
    return ((Get-PhoneHomeRulePrefix $Vendor) + ($leaf -replace '[^A-Za-z0-9 ._()\-]', '_') + " [$hash]")
}

function Get-ShortHash([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))[0..3] | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
}

function Format-PhQuoted([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

# Elevated script that blocks outbound traffic for each program file. $Exes: full paths (already
# listed by the server from the vendor's folders). Inbound is left alone; Windows already blocks
# unsolicited inbound by default.
function Get-PhoneHomeBlockScript([string]$Vendor, [string[]]$Exes) {
    $prefix = Get-PhoneHomeRulePrefix $Vendor
    $L = @("# PC Security Toolkit - stop $Vendor apps reaching the internet", '# The apps still open and work offline. Undo: Allow again, or Recovery Mode.', '$ErrorActionPreference = ''Stop''', '$made = 0')
    $L += "Get-NetFirewallRule -DisplayName $(Format-PhQuoted ($prefix + '*')) -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
    foreach ($e in $Exes) {
        if ($e -notmatch '^[A-Za-z]:\\[^<>|*?"]+\.exe$') { continue }
        $L += "New-NetFirewallRule -DisplayName $(Format-PhQuoted (Get-PhoneHomeRuleName $Vendor $e)) -Group 'PC Security Toolkit Phone Home' -Direction Outbound -Action Block -Profile Any -Program $(Format-PhQuoted $e) -Description 'Made by PC Security Toolkit: Stop phoning home.' | Out-Null; `$made++"
    }
    $L += "Write-Host (`"Blocked `$made program file(s) from $Vendor.`") -ForegroundColor Green"
    return ($L -join "`r`n")
}

function Get-PhoneHomeUnblockScript([string]$Vendor) {
    $prefix = Get-PhoneHomeRulePrefix $Vendor
    return (@("# PC Security Toolkit - let $Vendor apps use the internet again",
        "`$r = @(Get-NetFirewallRule -DisplayName $(Format-PhQuoted ($prefix + '*')) -ErrorAction SilentlyContinue)",
        '$r | Remove-NetFirewallRule',
        "Write-Host (`"Removed `$(`$r.Count) block rule(s) for $Vendor.`") -ForegroundColor Green") -join "`r`n")
}

# Which program files still need a rule. $RuleNames: existing rule display names.
function Get-PhoneHomeStatus([string]$Vendor, [string[]]$Exes, [string[]]$RuleNames) {
    # Only files the block script can cover count (it skips anything that is not a plain .exe path).
    $want = @($Exes | Where-Object { $_ -match '^[A-Za-z]:\\[^<>|*?"]+\.exe$' } | ForEach-Object { Get-PhoneHomeRuleName $Vendor $_ })
    $have = @($want | Where-Object { $RuleNames -contains $_ })
    $state = if (-not $want.Count) { 'none' } elseif ($have.Count -eq $want.Count) { 'blocked' } elseif ($have.Count) { 'partial' } else { 'open' }
    return @{ state = $state; files = $want.Count; blocked = $have.Count }
}

# ----------------------------------------------------------------- Chinese and Russian AI services
# Two separate hosts-file blocks, so each can be turned on or off on its own.
# $Region: 'china' (the original block, same markers as before) or 'russia'.
function Get-AiRegion([string]$Region) {
    if ($Region -eq 'russia') {
        return @{ id = 'russia'; label = 'Russian'; start = '# >>> PC Security Toolkit Russian AI block >>>'; end = '# <<< PC Security Toolkit Russian AI block <<<' }
    }
    return @{ id = 'china'; label = 'Chinese'; start = '# >>> PC Security Toolkit Chinese AI block >>>'; end = '# <<< PC Security Toolkit Chinese AI block <<<' }
}

function Get-ChineseAiDomains {
    return @(
        # DeepSeek
        'deepseek.com', 'www.deepseek.com', 'chat.deepseek.com', 'api.deepseek.com', 'platform.deepseek.com', 'cdn.deepseek.com',
        # Alibaba Qwen / Tongyi
        'qwen.ai', 'chat.qwen.ai', 'qwenlm.ai', 'chat.qwenlm.ai', 'tongyi.aliyun.com', 'qianwen.aliyun.com', 'dashscope.aliyuncs.com', 'dashscope-intl.aliyuncs.com',
        # Moonshot Kimi
        'kimi.com', 'www.kimi.com', 'kimi.moonshot.cn', 'api.moonshot.cn', 'api.moonshot.ai', 'platform.moonshot.ai', 'platform.moonshot.cn',
        # ByteDance Doubao
        'doubao.com', 'www.doubao.com',
        # Zhipu GLM
        'chatglm.cn', 'www.chatglm.cn', 'bigmodel.cn', 'open.bigmodel.cn', 'z.ai', 'chat.z.ai', 'api.z.ai',
        # Baidu ERNIE
        'yiyan.baidu.com', 'ernie.baidu.com',
        # Tencent Hunyuan / Yuanbao
        'yuanbao.tencent.com', 'hunyuan.tencent.com',
        # MiniMax
        'hailuoai.com', 'www.hailuoai.com', 'hailuoai.video', 'minimaxi.com', 'www.minimaxi.com', 'api.minimax.chat', 'minimax.io', 'www.minimax.io', 'chat.minimax.io',
        # 01.AI Yi, StepFun
        'lingyiwanwu.com', 'platform.lingyiwanwu.com', 'stepfun.com', 'www.stepfun.com', 'yuewen.cn'
    )
}

# AI chat and API addresses only. Whole company domains (yandex.ru, sberbank.ru) are left alone,
# so search, maps and banking keep working.
function Get-RussianAiDomains {
    return @(
        # Sber GigaChat (chat, API and its sign-in service) and Kandinsky images
        'giga.chat', 'www.giga.chat', 'gigachat.devices.sberbank.ru', 'ngw.devices.sberbank.ru', 'fusionbrain.ai', 'www.fusionbrain.ai',
        # Yandex Alice / YandexGPT (chat and the cloud AI API) and Shedevrum images
        'alice.yandex.ru', 'llm.api.cloud.yandex.net', 'shedevrum.ai', 'www.shedevrum.ai'
    )
}

function Get-AiDomains([string]$Region = 'china') {
    if ((Get-AiRegion $Region).id -eq 'russia') { return @(Get-RussianAiDomains) }
    return @(Get-ChineseAiDomains)
}

function Get-AiHostsBlockText([string]$Region = 'china') {
    $r = Get-AiRegion $Region
    $lines = @($r.start, "# $($r.label) AI chat and API sites, blocked at the owner's request. Remove from Privacy & Network.")
    foreach ($d in Get-AiDomains $r.id) { $lines += "0.0.0.0 $d" }
    $lines += $r.end
    return ($lines -join "`r`n")
}

function Test-AiHostsBlocked([string]$HostsText, [string]$Region = 'china') {
    $r = Get-AiRegion $Region
    return ($HostsText -match [regex]::Escape($r.start) -and $HostsText -match [regex]::Escape($r.end))
}

function Get-AiHostsPattern([string]$Region = 'china') {
    $r = Get-AiRegion $Region
    return ('(?s)(\r?\n)?' + [regex]::Escape($r.start) + '.*?' + [regex]::Escape($r.end) + '(\r?\n)?')
}

# Pure transform: hosts text with our block removed (everything else kept as is).
function Remove-AiHostsBlockText([string]$HostsText, [string]$Region = 'china') {
    return [regex]::Replace($HostsText, (Get-AiHostsPattern $Region), "`r`n").TrimEnd() + "`r`n"
}

function Add-AiHostsBlockText([string]$HostsText, [string]$Region = 'china') {
    $clean = (Remove-AiHostsBlockText $HostsText $Region).TrimEnd()
    return $clean + "`r`n`r`n" + (Get-AiHostsBlockText $Region) + "`r`n"
}

function Get-AiHostsScript([bool]$Block, [string]$Region = 'china') {
    $r = Get-AiRegion $Region
    $L = @("# PC Security Toolkit - $(if ($Block) { 'block' } else { 'unblock' }) $($r.label) AI sites in the hosts file",
        '$ErrorActionPreference = ''Stop''',
        '$hostsPath = Join-Path $env:SystemRoot ''System32\drivers\etc\hosts''',
        '$text = [IO.File]::ReadAllText($hostsPath)',
        "`$text = [regex]::Replace(`$text, $(Format-PhQuoted (Get-AiHostsPattern $r.id)), ""``r``n"").TrimEnd() + ""``r``n""")
    if ($Block) {
        $L += "`$block = @'`r`n$(Get-AiHostsBlockText $r.id)`r`n'@"
        $L += '$text = $text.TrimEnd() + "`r`n`r`n" + $block + "`r`n"'
    }
    $L += '[IO.File]::WriteAllText($hostsPath, $text, (New-Object Text.ASCIIEncoding))'
    $L += 'ipconfig /flushdns | Out-Null'
    $L += "Write-Host '$(if ($Block) { "$($r.label) AI sites blocked on this PC (restart open browsers)." } else { "$($r.label) AI sites unblocked." })' -ForegroundColor Green"
    return ($L -join "`r`n")
}

# ----------------------------------------------------------------- Chinese- and Russian-made AI models
# Matched on every part of a model id (Ollama "qwen3:8b", OpenRouter "deepseek/deepseek-chat",
# Hugging Face "hf.co/someone/Qwen2.5-7B-GGUF"), before any ':' tag.
function Test-ChineseModelId([string]$Id) {
    if (-not $Id) { return $false }
    $distinct = 'qwen|qwq|deepseek|chatglm|codegeex|internlm|baichuan|minicpm|hunyuan|doubao|moonshot|kimi|ernie-|skywork|xverse|aquila|marco-o1|cogvlm|cogagent|minimax|stepfun|lingyi'
    $leading = '^(yi|glm|step|ernie|seed-oss|seed-coder|01-ai|thudm|z-ai|zai-org|baidu|tencent|alibaba|bytedance|ali-)'
    foreach ($part in ($Id.ToLowerInvariant() -split '/')) {
        $base = ($part -split ':')[0]
        if ($base -match $distinct -or $base -match $leading) { return $true }
    }
    return $false
}

# Sber GigaChat and Kandinsky, YandexGPT, T-Bank T-Pro / T-Lite, and Russian-language fine-tunes
# (Saiga, Vikhr, RuAdapt, ruGPT).
function Test-RussianModelId([string]$Id) {
    if (-not $Id) { return $false }
    $distinct = 'gigachat|yandexgpt|kandinsky|saiga|vikhr|ruadapt|rugpt|rubert'
    $leading = '^(yandex|ai-sage|sberbank|sber-|t-tech|t-pro|t-lite|ai-forever|ilyagusev|vikhrmodels|refalmachine)'
    foreach ($part in ($Id.ToLowerInvariant() -split '/')) {
        $base = ($part -split ':')[0]
        if ($base -match $distinct -or $base -match $leading) { return $true }
    }
    return $false
}

# The owner's rule: the toolkit never uses Chinese- or Russian-made models.
# Ollama lists its cloud models next to the local ones. They are named ":cloud" or "-cloud", or carry
# a remote host or remote model (also after being copied to another name).
function Test-OllamaCloudModel($Model) {
    return ([string]$Model.name -match '[:-]cloud$' -or [bool]$Model.remote_host -or [bool]$Model.remote_model)
}
function Test-BlockedModelId([string]$Id) { return ((Test-ChineseModelId $Id) -or (Test-RussianModelId $Id)) }

function Get-ModelOrigin([string]$Id) {
    if (Test-ChineseModelId $Id) { return 'Chinese' }
    if (Test-RussianModelId $Id) { return 'Russian' }
    return ''
}

function Select-AllowedModels([string[]]$Ids) {
    return @($Ids | Where-Object { $_ -and -not (Test-BlockedModelId $_) })
}
