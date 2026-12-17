# Phone Home Policy Tests.ps1 - pure tests for Engine\Phone Home Policy.ps1. Fake data only; changes nothing.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\Phone Home Policy.ps1')

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
function Test-Parses([string]$Text) { $e = $null; [void][Management.Automation.PSParser]::Tokenize($Text, [ref]$e); return (@($e).Count -eq 0) }

$vendors = @(Get-PhoneHomeVendors)
Write-Host '== Catalog ==' -ForegroundColor Cyan
Assert ($vendors.Count -ge 10) 'ten or more vendors'
Assert (@($vendors | Where-Object { -not $_.based -or $_.based -notmatch 'China' }).Count -eq 0) 'every entry says where the company is based'
Assert (@($vendors | ForEach-Object { $_.id } | Sort-Object -Unique).Count -eq $vendors.Count) 'ids unique'
foreach ($v in $vendors) { try { [void]('' -match $v.match); $ok = $true } catch { $ok = $false }; Assert $ok "$($v.id) pattern is a valid regex" }

Write-Host '== Matching (this PC''s real list, as fake data) ==' -ForegroundColor Cyan
$installed = @(
    @{ name = 'Marvel Rivals'; publisher = 'NetEase Games'; installLocation = 'C:\Program Files (x86)\Steam\steamapps\common\MarvelRivals' },
    @{ name = 'Wondershare Helper Compact 2.6.0'; publisher = 'Wondershare'; installLocation = 'C:\Program Files (x86)\Common Files\Wondershare\Wondershare Helper Compact\' },
    @{ name = 'Wondershare Filmora 15(Build 15.5.26.20031)'; publisher = 'Wondershare Software'; installLocation = 'C:\Users\fake\AppData\Local\Wondershare\Wondershare Filmora\' },
    @{ name = 'Wondershare NativePush(Build 1.1.1.0)'; publisher = 'Wondershare Software'; installLocation = 'C:\Users\fake\AppData\Local\Wondershare\Wondershare NativePush\' },
    @{ name = 'Google Chrome'; publisher = 'Google LLC'; installLocation = 'C:\Program Files\Google\Chrome\Application' },
    @{ name = 'Steam'; publisher = 'Valve Corporation'; installLocation = 'C:\Program Files (x86)\Steam' },
    @{ name = 'Lenovo Vantage'; publisher = 'Lenovo Group Ltd.'; installLocation = '' },
    @{ name = 'Tencent Wrapper'; publisher = 'Someone Else'; installLocation = 'C:\' },
    @{ name = 'CapCut'; publisher = 'Bytedance Pte. Ltd.'; installLocation = 'C:\Users\fake\AppData\Local\CapCut\Apps' },
    @{ name = ''; publisher = 'Wondershare'; installLocation = '' }
)
$found = @(Find-PhoneHomeApps $installed $vendors)
$ids = @($found | ForEach-Object { $_.id })
Assert ($ids -contains 'wondershare') 'finds Wondershare'
Assert ((@($found | Where-Object { $_.id -eq 'wondershare' })[0].programs.Count) -eq 3) 'groups three Wondershare programs'
Assert ($ids -contains 'netease') 'finds NetEase (Marvel Rivals)'
Assert ((@($found | Where-Object { $_.id -eq 'netease' })[0].online) -eq $true) 'NetEase marked online (blocking stops play)'
Assert ($ids -contains 'bytedance') 'finds CapCut'
Assert ($ids -notcontains 'lenovo') 'Lenovo is not in the list'
Assert (-not (@($found | ForEach-Object { $_.programs }) -contains 'Google Chrome')) 'Chrome not matched'
$tenc = @($found | Where-Object { $_.id -eq 'tencent' })
Assert ($tenc.Count -eq 1 -and $tenc[0].locations.Count -eq 0) 'name match with an unsafe C:\ folder keeps no folder'

Write-Host '== Folder safety ==' -ForegroundColor Cyan
Assert (Test-SafeInstallFolder 'C:\Users\fake\AppData\Local\Wondershare\Wondershare Filmora\') 'app folder ok'
Assert (Test-SafeInstallFolder 'C:\Program Files (x86)\Steam\steamapps\common\MarvelRivals') 'game folder ok'
foreach ($bad in 'C:\', 'C:\Windows', 'C:\Windows\System32', 'C:\Program Files', 'C:\Program Files (x86)\Common Files', 'C:\Users\fake', 'C:\Users\fake\AppData\Local', 'C:\Program Files (x86)\Steam\steamapps\common', '\\server\share\app', 'C:\x\*') { Assert (-not (Test-SafeInstallFolder $bad)) "refuses '$bad'" }

Write-Host '== Rules and scripts ==' -ForegroundColor Cyan
$exe = 'C:\Users\fake\AppData\Local\Wondershare\Wondershare Filmora\15.5\Filmora.exe'
$name = Get-PhoneHomeRuleName 'Wondershare' $exe
Assert ($name.StartsWith('Toolkit Block Outbound Wondershare - Filmora.exe [')) 'rule name starts with Toolkit (Recovery Mode removes it)'
Assert ((Get-PhoneHomeRuleName 'Wondershare' $exe.ToUpper()) -eq $name) 'same file, same rule name, any case'
Assert ((Get-PhoneHomeRuleName 'Wondershare' 'C:\a\Filmora.exe') -ne $name) 'same file name in another folder gets its own rule'
$exes = @($exe, "C:\Users\fake\AppData\Local\Wondershare\it's here\x.exe", 'C:\bad|name.exe', 'C:\x\notes.txt')
$block = Get-PhoneHomeBlockScript 'Wondershare' $exes
Assert (Test-Parses $block) 'block script parses'
Assert (([regex]::Matches($block, 'New-NetFirewallRule')).Count -eq 2) 'rules only for real .exe paths'
Assert ($block -match '-Direction Outbound' -and $block -notmatch '-Direction Inbound') 'outbound only'
Assert ($block -match "it''s here") 'quote in a path is escaped'
Assert ($block -notmatch 'Remove-Item|Stop-Process|Uninstall') 'deletes, kills and uninstalls nothing'
$unblock = Get-PhoneHomeUnblockScript 'Wondershare'
Assert (Test-Parses $unblock) 'unblock script parses'
Assert ($unblock -match [regex]::Escape("'Toolkit Block Outbound Wondershare - *'")) 'unblock removes only this vendor''s rules'
$st = Get-PhoneHomeStatus 'Wondershare' @($exe, 'C:\a\b\c.exe') @($name)
Assert ($st.state -eq 'partial' -and $st.files -eq 2 -and $st.blocked -eq 1) 'new program file after an update shows partial'
Assert ((Get-PhoneHomeStatus 'W' @() @()).state -eq 'none') 'no files: none'

Write-Host '== Chinese AI sites ==' -ForegroundColor Cyan
$domains = @(Get-ChineseAiDomains)
Assert ($domains -contains 'chat.deepseek.com' -and $domains -contains 'chat.qwen.ai' -and $domains -contains 'kimi.moonshot.cn') 'covers DeepSeek, Qwen, Kimi'
Assert (@($domains | Where-Object { $_ -notmatch '^[a-z0-9.-]+$' }).Count -eq 0) 'plain host names only'
Assert (@($domains | Where-Object { $_ -match '(^|\.)(google|openai|anthropic|microsoft|ollama|huggingface|github)\.' }).Count -eq 0) 'never blocks US AI or model hosts'
$hosts = "# Copyright (c) Microsoft`r`n127.0.0.1 localhost`r`n# >>> PC Security Toolkit Family Plan >>>`r`n0.0.0.0 tiktok.com`r`n# <<< PC Security Toolkit Family Plan <<<`r`n"
Assert (-not (Test-AiHostsBlocked $hosts)) 'not blocked yet'
$added = Add-AiHostsBlockText $hosts
Assert (Test-AiHostsBlocked $added) 'block added'
Assert ($added -match 'Family Plan >>>' -and $added -match '127\.0\.0\.1 localhost') 'other hosts lines kept'
Assert ((Add-AiHostsBlockText $added) -eq $added) 'adding twice changes nothing'
$removed = Remove-AiHostsBlockText $added
Assert (-not (Test-AiHostsBlocked $removed) -and $removed -match 'Family Plan >>>' -and $removed -notmatch 'deepseek') 'remove takes only our block'
foreach ($b in $true, $false) {
    $s = Get-AiHostsScript $b
    Assert (Test-Parses $s) "hosts script parses (block=$b)"
    $sb = [scriptblock]::Create(($s -replace '(?m)^\$hostsPath = .*$', '$hostsPath = $env:PCST_FAKE_HOSTS' -replace '(?m)^ipconfig.*$', '' -replace '(?m)^Write-Host.*$', ''))
    $tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), "pcst-hosts-$([guid]::NewGuid().ToString('N')).txt")
    [IO.File]::WriteAllText($tmp, $(if ($b) { $hosts } else { $added })); $env:PCST_FAKE_HOSTS = $tmp
    & $sb
    $out = [IO.File]::ReadAllText($tmp); Remove-Item -LiteralPath $tmp
    Assert ((Test-AiHostsBlocked $out) -eq $b -and $out -match 'Family Plan >>>') "hosts script really works on a fake file (block=$b)"
}

Write-Host '== Chinese-made models ==' -ForegroundColor Cyan
foreach ($m in 'qwen2.5-coder:7b', 'qwen3:8b', 'QWEN3:4b', 'qwq', 'deepseek-r1:7b', 'deepseek-r1-distill-llama', 'deepseek/deepseek-chat', 'qwen/qwen-2.5-72b-instruct', 'moonshotai/kimi-k2', 'z-ai/glm-4.5', 'thudm/glm-4-32b', 'minimax/minimax-m1', 'baidu/ernie-4.5-300b', 'yi:34b', 'glm4:9b', 'internlm2', 'minicpm-v', 'hf.co/bartowski/Qwen2.5-7B-Instruct-GGUF:Q4_K_M', 'bytedance/seed-oss-36b', 'stepfun-ai/step3', 'codegeex4') {
    Assert (Test-ChineseModelId $m) "$m is Chinese-made"
}
foreach ($m in 'gemma3:1b', 'gemma:2b', 'llama3.2:3b', 'phi4:14b', 'mistral:7b', 'granite3.1-dense:8b', 'nomic-embed-text', 'gpt-4o', 'claude-opus-5-5', 'google/gemini-2.5-pro', 'meta-llama/llama-3.3-70b-instruct', 'mistralai/mistral-small', 'openai/gpt-oss-20b', 'nvidia/llama-3.1-nemotron', 'microsoft/phi-4', 'stablelm2', 'starcoder2') {
    Assert (-not (Test-ChineseModelId $m)) "$m is not"
}
$allowed = Select-AllowedModels @('qwen2.5-coder:7b', 'nomic-embed-text:latest', 'qwen3:8b', 'gemma3:1b', 'gemma:2b')
Assert (($allowed -join ',') -eq 'nomic-embed-text:latest,gemma3:1b,gemma:2b') 'this PC: keeps Gemma, drops both Qwen models'

Write-Host ''
if ($script:Failures) { Write-Host "$script:Failures test(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host 'All phone-home policy tests passed.' -ForegroundColor Green
