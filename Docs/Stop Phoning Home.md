# Stop phoning home

The owner doesn't want apps from companies based in China, or Chinese AI services, sending
data to servers in China. This card in **Privacy & Network** lets you:

1. **Block internet** for each app from a Chinese company. The app still opens and works offline.
2. **Block Chinese AI chat sites** on this PC.
3. Keep the Advisor away from Chinese-made AI models. This is always on.

The labels say only what is true: where the company is based, and that its apps talk to
the company's own servers. The toolkit doesn't call these apps malware.

## 1. Apps

The toolkit reads the installed-programs list (the Uninstall registry keys) and matches
publishers and names against a short catalog:

| Vendor | Based | Examples | Note |
|---|---|---|---|
| Wondershare | Shenzhen | Filmora, PDFelement, UniConverter, Dr.Fone, Helper Compact, NativePush | works offline |
| ByteDance | Beijing | CapCut, TikTok, Lark / Feishu | |
| Tencent | Shenzhen | WeChat, QQ, Tencent Meeting | mostly online |
| Alibaba | Hangzhou | DingTalk, AliWangWang, Quark | mostly online |
| Baidu | Beijing | Baidu Netdisk | mostly online |
| Kingsoft | Beijing | WPS Office | works offline |
| Qihoo 360 | Beijing | 360 Total Security | |
| NetEase | Hangzhou | NetEase games (Marvel Rivals), Cloud Music | mostly online: blocking stops online play |
| Huawei | Shenzhen | PC Manager, HiSuite | |
| Xiaomi | Beijing | Mi PC Suite | |
| DJI | Shenzhen | DJI Assistant | |
| Hikvision / Dahua | Hangzhou | iVMS-4200, SmartPSS | mostly online |

Lenovo isn't in the list. Its Windows tools deliver drivers and firmware, and blocking them
would cause more harm than it prevents.

**Block internet** lists every `.exe` in the app's install folder and in the vendor's usual
folders (for Wondershare: `%LOCALAPPDATA%\Wondershare`, `Program Files (x86)\Common Files\Wondershare`
and so on). It caps the list at 400 files and never sweeps a whole drive, Windows, Program Files
or a user profile root.

Each file gets an outbound Windows Firewall rule:

```
Toolkit Block Outbound Wondershare - Filmora.exe [1a2b3c4d]
```

The short hash is of the full path, so two files with the same name each get their own rule.
Rules are outbound only, because Windows already blocks unsolicited inbound traffic.

- **PARTLY BLOCKED** means an update added new program files. Click **Block internet** again to
  cover them.
- **Allow again** removes that vendor's rules. Recovery Mode also removes every `Toolkit ...` rule.
- Both go through Verified Run: a recovery snapshot, the script shown, and you type RUN.

## 2. Chinese AI chat sites

A marked section of the hosts file sends these names to `0.0.0.0`:

- DeepSeek
- Qwen / Tongyi (including DashScope)
- Kimi / Moonshot
- Doubao
- GLM / Z.ai / Zhipu
- ERNIE / Yiyan
- Tencent Yuanbao / Hunyuan
- MiniMax / Hailuo
- 01.AI Yi
- StepFun

That is 48 host names in all, listed in `Engine/Phone Home Policy.ps1`. The section is
separate from the Family Plan section, and adding or removing it leaves every other line
alone. Recovery Mode's hosts reset and snapshot restore also remove it.

Limits:
- The hosts file has no wildcards, so a new subdomain isn't covered until the list is updated.
- An app that brings its own DNS-over-HTTPS can bypass the hosts file. Chrome and Edge read
  it first.

## 3. AI models

- DeepSeek is no longer offered as an Advisor cloud provider.
- **Load models** hides Chinese-made models and says how many it hid.
- Saving a Chinese-made model is refused, and so is chatting with one.
- The Advisor's automatic local model pick and the honeypot reviewer skip them.

Matching checks every part of a model id: Ollama tags, OpenRouter `vendor/model` and
`hf.co/user/model` names. Families matched: Qwen, QwQ, DeepSeek (including distills), Yi, GLM /
ChatGLM, CodeGeeX, InternLM, Baichuan, MiniCPM, Hunyuan, Doubao / Seed, Kimi / Moonshot,
ERNIE, Skywork, XVerse, Aquila, MiniMax, StepFun and others.

Models already downloaded in Ollama run offline and send nothing anywhere. The card lists any
Chinese-made ones, and **Remove from Ollama** deletes one after a confirm. It only removes
Chinese-made models that Ollama itself lists. The toolkit never downloads models.

## Files

| File | Purpose |
|---|---|
| `Engine/Phone Home Policy.ps1` | Pure logic: vendor catalog, matching, folder safety, rule names, block/unblock scripts, hosts text, model matcher. |
| `Tests/Phone Home Policy Tests.ps1` | Fake-data tests, run in CI. These also run the generated hosts scripts on a temporary fake hosts file. |
