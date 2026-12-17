# Offline Voice.ps1 - talk to the Advisor without your voice leaving the PC. Pure functions only;
# the server runs the programs and the dashboard records and plays the audio.
#
#   Listening: whisper.cpp (open source, from OpenAI's Whisper model) turns speech into text.
#   Answering: the Advisor as usual (your local Ollama model, or the offline rules).
#   Speaking:  Piper (open source, Open Home Foundation) reads the answer in a natural voice.
#
# Installed only when the owner clicks Install. Every file comes from the project's official
# release page and is checked against the SHA-256 pinned here before it is used. Nothing is
# installed system-wide: it all lives in Tools\Offline Voice and is removed by deleting that folder.

$script:VoiceFolderName = 'Offline Voice'

function Get-OfflineVoiceFiles {
    return @(
        [ordered]@{ id = 'whisper'; what = 'Speech-to-text program (whisper.cpp)'; file = 'whisper-bin-x64.zip'; sizeMB = 9; unzipTo = 'whisper'
                    url = 'https://github.com/ggml-org/whisper.cpp/releases/download/b5907/whisper-bin-x64.zip'
                    sha256 = 'ecca07b277d943e9b9f4712856a144b857271a6b333104e511e1988e80db582b' },
        [ordered]@{ id = 'whisperModel'; what = 'English speech model (Whisper base.en)'; file = 'ggml-base.en-q5_1.bin'; sizeMB = 57; unzipTo = ''
                    url = 'https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base.en-q5_1.bin'
                    sha256 = '4baf70dd0d7c4247ba2b81fafd9c01005ac77c2f9ef064e00dcf195d0e2fdd2f' },
        [ordered]@{ id = 'piper'; what = 'Voice program (Piper)'; file = 'piper_windows_amd64.zip'; sizeMB = 22; unzipTo = 'piper'
                    url = 'https://github.com/rhasspy/piper/releases/download/2023.11.14-2/piper_windows_amd64.zip'
                    sha256 = 'f3c58906402b24f3a96d92145f58acba6d86c9b5db896d207f78dc80811efcea' },
        [ordered]@{ id = 'voice'; what = 'Natural English voice (Lessac, high quality)'; file = 'en_US-lessac-high.onnx'; sizeMB = 109; unzipTo = ''
                    url = 'https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/high/en_US-lessac-high.onnx'
                    sha256 = '4cabf7c3a638017137f34a1516522032d4fe3f38228a843cc9b764ddcbcd9e09' },
        [ordered]@{ id = 'voiceConfig'; what = 'Voice settings file'; file = 'en_US-lessac-high.onnx.json'; sizeMB = 0; unzipTo = ''
                    url = 'https://huggingface.co/rhasspy/piper-voices/resolve/main/en/en_US/lessac/high/en_US-lessac-high.onnx.json'
                    sha256 = 'db42b97d9859f257bc1561b8ed980e7fb2398402050a74ddd6cbec931a92412f' }
    )
}

# Where each piece ends up, under Tools\Offline Voice.
function Get-OfflineVoicePaths([string]$ToolsDir) {
    $home_ = [IO.Path]::Combine($ToolsDir, $script:VoiceFolderName)
    return [ordered]@{
        home    = $home_
        whisper = [IO.Path]::Combine($home_, 'whisper\Release\whisper-cli.exe')
        model   = [IO.Path]::Combine($home_, 'ggml-base.en-q5_1.bin')
        piper   = [IO.Path]::Combine($home_, 'piper\piper\piper.exe')
        voice   = [IO.Path]::Combine($home_, 'en_US-lessac-high.onnx')
        config  = [IO.Path]::Combine($home_, 'en_US-lessac-high.onnx.json')
    }
}

# $TestPath: scriptblock that says whether a file exists (fake in tests).
function Get-OfflineVoiceStatus([string]$ToolsDir, [scriptblock]$TestPath) {
    $p = Get-OfflineVoicePaths $ToolsDir
    $missing = @(foreach ($k in 'whisper', 'model', 'piper', 'voice', 'config') { if (-not (& $TestPath $p[$k])) { $k } })
    $total = 0; foreach ($f in Get-OfflineVoiceFiles) { $total += $f.sizeMB }
    return [ordered]@{ installed = ($missing.Count -eq 0); missing = $missing; downloadMB = $total }
}

function Format-VoicePsQuoted([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

# A normal (not admin) PowerShell script the owner watches run in its own window. Downloads each
# file to a temporary name, refuses it unless its SHA-256 matches, then moves or unzips it.
function Get-OfflineVoiceInstallScript([string]$ToolsDir) {
    $p = Get-OfflineVoicePaths $ToolsDir
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add('# PC Security Toolkit - install offline voice for the Advisor (no admin rights needed)')
    $L.Add('# Every file is checked against its published SHA-256 fingerprint before it is kept.')
    $L.Add('$ErrorActionPreference = ''Stop''; $ProgressPreference = ''SilentlyContinue''')
    $L.Add('[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12')
    $L.Add("`$dir = $(Format-VoicePsQuoted $p.home)")
    $L.Add('New-Item -ItemType Directory -Path $dir -Force | Out-Null')
    foreach ($f in Get-OfflineVoiceFiles) {
        $L.Add("Write-Host 'Downloading $($f.what) ($($f.sizeMB) MB)...' -ForegroundColor Cyan")
        $L.Add("`$tmp = Join-Path `$dir $(Format-VoicePsQuoted ($f.file + '.download'))")
        $L.Add("Invoke-WebRequest -Uri $(Format-VoicePsQuoted $f.url) -OutFile `$tmp -UseBasicParsing -TimeoutSec 900")
        $L.Add("if ((Get-FileHash -LiteralPath `$tmp -Algorithm SHA256).Hash -ne '$($f.sha256.ToUpperInvariant())') { Remove-Item -LiteralPath `$tmp -Force; throw '$($f.file) did not match its fingerprint, so it was deleted. Nothing else was changed.' }")
        if ($f.unzipTo) {
            $L.Add("`$to = Join-Path `$dir '$($f.unzipTo)'; if (Test-Path -LiteralPath `$to) { Remove-Item -LiteralPath `$to -Recurse -Force }")
            $L.Add('Expand-Archive -LiteralPath $tmp -DestinationPath $to; Remove-Item -LiteralPath $tmp -Force')
        } else {
            $L.Add("Move-Item -LiteralPath `$tmp -Destination (Join-Path `$dir $(Format-VoicePsQuoted $f.file)) -Force")
        }
        $L.Add("Write-Host '  OK, fingerprint matches.' -ForegroundColor Green")
    }
    $L.Add('Write-Host ''Offline voice installed. Go back to the toolkit and click Check again.'' -ForegroundColor Green')
    return ($L -join "`r`n")
}

# Audio from the dashboard: 16-bit mono PCM WAV at 16 kHz, at most $MaxSeconds long.
function Test-VoiceWav([byte[]]$Bytes, [int]$MaxSeconds = 30) {
    if (-not $Bytes -or $Bytes.Length -lt 44) { return @{ ok = $false; reason = 'too short' } }
    $ascii = [Text.Encoding]::ASCII
    if ($ascii.GetString($Bytes, 0, 4) -ne 'RIFF' -or $ascii.GetString($Bytes, 8, 4) -ne 'WAVE' -or $ascii.GetString($Bytes, 12, 4) -ne 'fmt ') { return @{ ok = $false; reason = 'not a WAV file' } }
    $format = [BitConverter]::ToUInt16($Bytes, 20); $channels = [BitConverter]::ToUInt16($Bytes, 22)
    $rate = [BitConverter]::ToUInt32($Bytes, 24); $bits = [BitConverter]::ToUInt16($Bytes, 34)
    if ($format -ne 1 -or $channels -ne 1 -or $rate -ne 16000 -or $bits -ne 16) { return @{ ok = $false; reason = 'must be 16 kHz mono 16-bit' } }
    $seconds = ($Bytes.Length - 44) / 32000.0
    if ($seconds -gt $MaxSeconds) { return @{ ok = $false; reason = "longer than $MaxSeconds seconds" } }
    if ($seconds -lt 0.3) { return @{ ok = $false; reason = 'too short' } }
    return @{ ok = $true; seconds = [Math]::Round($seconds, 1) }
}

# Whisper's text, cleaned: no timestamps, no "[BLANK_AUDIO]" or "(music)" style tags.
function ConvertFrom-WhisperOutput([string]$Text) {
    $t = [regex]::Replace([string]$Text, '\[[^\]]*\]|\([^)]*\)', ' ')
    $t = [regex]::Replace($t, '\s+', ' ').Trim()
    return $t
}

# Text for Piper: one line, no markup, at most $Max characters, ending at a sentence if it can.
function ConvertTo-VoiceText([string]$Text, [int]$Max = 600) {
    $t = [string]$Text
    $t = [regex]::Replace($t, '(?s)<think>.*?</think>', ' ')
    $t = [regex]::Replace($t, '(?s)```.*?```', ' There is a script on screen. ')
    $t = [regex]::Replace($t, 'https?://\S+', 'the link on screen')
    $t = [regex]::Replace($t, '[*_`#>|<]', ' ')
    $t = [regex]::Replace($t, '[\x00-\x1F]+', ' ')
    $t = [regex]::Replace($t, '\s+', ' ').Trim()
    if ($t.Length -gt $Max) {
        $cut = $t.Substring(0, $Max); $end = $cut.LastIndexOfAny([char[]]'.!?')
        $t = if ($end -gt $Max / 2) { $cut.Substring(0, $end + 1) } else { $cut }
    }
    return $t
}
