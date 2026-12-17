# Offline Voice Tests.ps1 - fake data only: downloads nothing, runs nothing, changes nothing.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Engine\Offline Voice.ps1')

$script:failures = 0
function Assert-That([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "PASS  $Name" -ForegroundColor Green }
    else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:failures++ }
}
function New-FakeWav([int]$Rate = 16000, [int]$Channels = 1, [int]$Bits = 16, [double]$Seconds = 2, [string]$Magic = 'RIFF') {
    $dataLen = [int]($Rate * $Channels * ($Bits / 8) * $Seconds)
    $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter($ms)
    $w.Write([Text.Encoding]::ASCII.GetBytes($Magic)); $w.Write([uint32](36 + $dataLen)); $w.Write([Text.Encoding]::ASCII.GetBytes('WAVEfmt '))
    $w.Write([uint32]16); $w.Write([uint16]1); $w.Write([uint16]$Channels); $w.Write([uint32]$Rate)
    $w.Write([uint32]($Rate * $Channels * $Bits / 8)); $w.Write([uint16]($Channels * $Bits / 8)); $w.Write([uint16]$Bits)
    $w.Write([Text.Encoding]::ASCII.GetBytes('data')); $w.Write([uint32]$dataLen); $w.Write((New-Object byte[] $dataLen))
    $w.Flush(); return ,$ms.ToArray()
}

# --- Pinned downloads ---
$files = @(Get-OfflineVoiceFiles)
Assert-That ($files.Count -eq 5) 'five pinned files'
Assert-That (@($files | Where-Object { $_.sha256 -notmatch '^[0-9a-f]{64}$' }).Count -eq 0) 'every file has a full SHA-256'
Assert-That (@($files | Where-Object { $_.url -notmatch '^https://(github\.com/(ggml-org/whisper\.cpp|rhasspy/piper)/releases/download/|huggingface\.co/(ggerganov/whisper\.cpp|rhasspy/piper-voices)/resolve/main/)' }).Count -eq 0) 'only official project download addresses'
Assert-That (@($files | Where-Object { $_.url -match 'resolve/main/.*\?|latest' }).Count -eq 0) 'no moving "latest" links'

# --- Status ---
$all = Get-OfflineVoiceStatus 'C:\Fake\Tools' { param($p) $true }
Assert-That ($all.installed -and $all.missing.Count -eq 0) 'installed when every file exists'
$none = Get-OfflineVoiceStatus 'C:\Fake\Tools' { param($p) $false }
Assert-That ((-not $none.installed) -and $none.missing.Count -eq 5) 'not installed when files are missing'
$noVoice = Get-OfflineVoiceStatus 'C:\Fake\Tools' { param($p) $p -notmatch 'lessac-high\.onnx$' }
Assert-That ((-not $noVoice.installed) -and ($noVoice.missing -join ',') -eq 'voice') 'a missing voice file is named'
Assert-That ($all.downloadMB -ge 150 -and $all.downloadMB -le 250) 'download size is stated'
$paths = Get-OfflineVoicePaths 'C:\Fake\Tools'
Assert-That ($paths.whisper -eq 'C:\Fake\Tools\Offline Voice\whisper\Release\whisper-cli.exe') 'whisper path inside Tools\Offline Voice'
Assert-That ($paths.piper -eq 'C:\Fake\Tools\Offline Voice\piper\piper\piper.exe') 'piper path inside Tools\Offline Voice'

# --- Install script ---
$s = Get-OfflineVoiceInstallScript "C:\Fake\O'Brien\Tools"
$errs = $null; [void][Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$errs)
Assert-That (@($errs).Count -eq 0) 'install script parses (even with a quote in the path)'
Assert-That ($s -match [regex]::Escape("'C:\Fake\O''Brien\Tools\Offline Voice'")) 'install folder quoted safely'
Assert-That (([regex]::Matches($s, 'Get-FileHash')).Count -eq 5) 'every download is fingerprint-checked'
Assert-That ($s.IndexOf('Get-FileHash') -lt $s.IndexOf('Expand-Archive')) 'checked before unzipping'
Assert-That ($s -notmatch 'RunAs|Start-Process|Set-ExecutionPolicy|-Verb|HKLM|Program Files') 'no admin, no system changes'
Assert-That ($s -notmatch 'ollama|qwen|deepseek' ) 'downloads no AI chat models'

# --- WAV checks ---
Assert-That ((Test-VoiceWav (New-FakeWav)).ok) 'a 2 s 16 kHz mono WAV is accepted'
Assert-That (-not (Test-VoiceWav (New-FakeWav -Rate 44100)).ok) 'wrong sample rate refused'
Assert-That (-not (Test-VoiceWav (New-FakeWav -Channels 2)).ok) 'stereo refused'
Assert-That (-not (Test-VoiceWav (New-FakeWav -Seconds 40)).ok) 'over 30 s refused'
Assert-That (-not (Test-VoiceWav (New-FakeWav -Seconds 0.1)).ok) 'a click is refused as too short'
Assert-That (-not (Test-VoiceWav (New-FakeWav -Magic 'MZ\0\0')).ok) 'a program file is refused'
Assert-That (-not (Test-VoiceWav $null).ok) 'nothing is refused'

# --- Whisper output ---
Assert-That ((ConvertFrom-WhisperOutput " [BLANK_AUDIO]`n") -eq '') 'blank audio gives no text'
Assert-That ((ConvertFrom-WhisperOutput " Is my PC safe? (keyboard clicking)`n") -eq 'Is my PC safe?') 'sound tags removed'

# --- Text to speak ---
Assert-That ((ConvertTo-VoiceText "Run this:`n``````powershell`nGet-Process`n```````nDone.") -eq 'Run this: There is a script on screen. Done.') 'scripts are not read out'
Assert-That ((ConvertTo-VoiceText 'See https://example.com/x for **more**.') -eq 'See the link on screen for more .') 'links and markdown are not read out'
Assert-That ((ConvertTo-VoiceText "<think>hidden</think>Hello") -eq 'Hello') 'model thinking is not read out'
Assert-That ((ConvertTo-VoiceText ("A sentence here. " * 100)).Length -le 600) 'long text is capped'
Assert-That ((ConvertTo-VoiceText ("A sentence here. " * 100)).EndsWith('.')) 'cap ends on a full sentence'
Assert-That ((ConvertTo-VoiceText "line1`r`nline2`0") -eq 'line1 line2') 'control characters removed'

if ($script:failures) { Write-Host "$($script:failures) test(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'All offline voice tests passed.' -ForegroundColor Green
