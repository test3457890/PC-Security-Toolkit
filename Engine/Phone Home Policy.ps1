# Phone Home Policy.ps1 - pure decisions for "Stop phoning home". No side effects.
#
# The owner does not want apps from Chinese companies, or Chinese AI services, sending data to
# servers in China. This keeps the apps working offline and stops their network traffic:
#   - per-program Windows Firewall rules "Toolkit Block Outbound <app> - <file>" (outbound only)
#   - a marked hosts-file block for Chinese AI chat/API sites
#   - the Advisor never lists or uses Chinese-made AI models, and DeepSeek is not offered as a provider
# Labels say what is true: the company is based in China and the app talks to its servers.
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
                    apps = 'iVMS-4200, SmartPSS (camera viewers)'; folders = @() }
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
                if (-not $found.Contains($v.id)) { $found[$v.id] = [ordered]@{ id = $v.id; vendor = $v.vendor; based = $v.based; online = $v.online; programs = @(); locations = @() } }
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
    $want = @($Exes | ForEach-Object { Get-PhoneHomeRuleName $Vendor $_ })
    $have = @($want | Where-Object { $RuleNames -contains $_ })
    $state = if (-not $want.Count) { 'none' } elseif ($have.Count -eq $want.Count) { 'blocked' } elseif ($have.Count) { 'partial' } else { 'open' }
    return @{ state = $state; files = $want.Count; blocked = $have.Count }
}

# ----------------------------------------------------------------- Chinese AI services
$script:AiHostsStart = '# >>> PC Security Toolkit Chinese AI block >>>'
$script:AiHostsEnd = '# <<< PC Security Toolkit Chinese AI block <<<'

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

function Get-AiHostsBlockText {
    $lines = @($script:AiHostsStart, '# Chinese AI chat and API sites, blocked at the owner''s request. Remove from Privacy & Network.')
    foreach ($d in Get-ChineseAiDomains) { $lines += "0.0.0.0 $d" }
    $lines += $script:AiHostsEnd
    return ($lines -join "`r`n")
}

function Test-AiHostsBlocked([string]$HostsText) {
    return ($HostsText -match [regex]::Escape($script:AiHostsStart) -and $HostsText -match [regex]::Escape($script:AiHostsEnd))
}

# Pure transform: hosts text with our block removed (everything else kept as is).
function Remove-AiHostsBlockText([string]$HostsText) {
    $pattern = '(?s)(\r?\n)?' + [regex]::Escape($script:AiHostsStart) + '.*?' + [regex]::Escape($script:AiHostsEnd) + '(\r?\n)?'
    return [regex]::Replace($HostsText, $pattern, "`r`n").TrimEnd() + "`r`n"
}

function Add-AiHostsBlockText([string]$HostsText) {
    $clean = (Remove-AiHostsBlockText $HostsText).TrimEnd()
    return $clean + "`r`n`r`n" + (Get-AiHostsBlockText) + "`r`n"
}

function Get-AiHostsScript([bool]$Block) {
    $pattern = '(?s)(\r?\n)?' + [regex]::Escape($script:AiHostsStart) + '.*?' + [regex]::Escape($script:AiHostsEnd) + '(\r?\n)?'
    $L = @("# PC Security Toolkit - $(if ($Block) { 'block' } else { 'unblock' }) Chinese AI sites in the hosts file",
        '$ErrorActionPreference = ''Stop''',
        '$hostsPath = Join-Path $env:SystemRoot ''System32\drivers\etc\hosts''',
        '$text = [IO.File]::ReadAllText($hostsPath)',
        "`$text = [regex]::Replace(`$text, $(Format-PhQuoted $pattern), ""``r``n"").TrimEnd() + ""``r``n""")
    if ($Block) {
        $L += "`$block = @'`r`n$(Get-AiHostsBlockText)`r`n'@"
        $L += '$text = $text.TrimEnd() + "`r`n`r`n" + $block + "`r`n"'
    }
    $L += '[IO.File]::WriteAllText($hostsPath, $text, (New-Object Text.ASCIIEncoding))'
    $L += 'ipconfig /flushdns | Out-Null'
    $L += "Write-Host '$(if ($Block) { 'Chinese AI sites blocked on this PC (restart open browsers).' } else { 'Chinese AI sites unblocked.' })' -ForegroundColor Green"
    return ($L -join "`r`n")
}

# ----------------------------------------------------------------- Chinese-made AI models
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

function Select-AllowedModels([string[]]$Ids) {
    return @($Ids | Where-Object { $_ -and -not (Test-ChineseModelId $_) })
}
