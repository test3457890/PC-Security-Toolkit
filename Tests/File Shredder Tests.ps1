# File Shredder Tests.ps1 - tests for Engine\File Shredder (library and action).
# Only fake files created in a new temp folder are ever shredded. Nothing else on this PC is touched.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File "Tests\File Shredder Tests.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Engine\File Shredder.ps1') -LibraryOnly

$script:Failures = 0
function Assert([bool]$Condition, [string]$Name) {
    if ($Condition) { Write-Host "  PASS  $Name" -ForegroundColor Green } else { Write-Host "  FAIL  $Name" -ForegroundColor Red; $script:Failures++ }
}
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('pcst-shred-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host '== rules (fake info, nothing touched) ==' -ForegroundColor Cyan
    $prot = Get-ShredProtectedRoots @{ SystemRoot = 'C:\Windows'; ProgramFiles = 'C:\Program Files'; 'ProgramFiles(x86)' = 'C:\Program Files (x86)'; ProgramData = 'C:\ProgramData'; SystemDrive = 'C:' } 'C:\Tools\PCST'
    $fileInfo = @{ Exists = $true; IsFolder = $false; IsLink = $false; IsDriveRoot = $false; Length = 10 }
    Assert ((Test-ShredAllowed 'C:\Users\x\Documents\secret.txt' $fileInfo $prot 'C:\Users\x').Ok) 'an ordinary file is allowed'
    foreach ($bad in 'C:\Windows\System32\kernel32.dll', 'C:\Program Files\App\a.exe', 'C:\Program Files (x86)\a\b.dll', 'C:\ProgramData\x.dat', 'C:\Tools\PCST\Engine\Watch Mode.ps1', 'C:\$Recycle.Bin\S-1\x', 'C:\System Volume Information\x') {
        Assert (-not (Test-ShredAllowed $bad $fileInfo $prot 'C:\Users\x').Ok) "refused: $bad"
    }
    Assert ((Test-ShredAllowed 'C:\Windowsfoo\a.txt' $fileInfo $prot 'C:\Users\x').Ok) 'a folder that only starts with the same letters is not protected'
    Assert (-not (Test-ShredAllowed 'C:\Users\x\NTUSER.DAT' $fileInfo $prot 'C:\Users\x').Ok) 'NTUSER.DAT refused'
    $f2 = $fileInfo.Clone(); $f2.IsFolder = $true;  Assert (-not (Test-ShredAllowed 'C:\Users\x\Folder' $f2 $prot 'C:\Users\x').Ok) 'folders refused'
    $f3 = $fileInfo.Clone(); $f3.IsLink = $true;    Assert (-not (Test-ShredAllowed 'C:\Users\x\link' $f3 $prot 'C:\Users\x').Ok) 'shortcuts and links refused (never followed)'
    $f4 = $fileInfo.Clone(); $f4.IsDriveRoot = $true; Assert (-not (Test-ShredAllowed 'D:\' $f4 $prot 'C:\Users\x').Ok) 'a drive root refused'
    $f5 = $fileInfo.Clone(); $f5.Exists = $false;   Assert (-not (Test-ShredAllowed 'C:\Users\x\gone.txt' $f5 $prot 'C:\Users\x').Ok) 'a missing file refused'
    Assert (-not (Test-ShredAllowed '\\server\share\a.txt' $fileInfo $prot 'C:\Users\x').Ok) 'network shares refused'
    Assert (-not (Test-ShredAllowed 'C:\Users\x\*.txt' $fileInfo $prot 'C:\Users\x').Ok) 'wildcards refused'
    Assert (-not (Test-ShredAllowed 'relative.txt' $fileInfo $prot 'C:\Users\x').Ok) 'relative paths refused'
    Assert (-not (Test-ShredAllowed 'C:\Users\x\..\..\Windows\notepad.exe' $fileInfo $prot 'C:\Users\x').Ok) 'a path with .. in it is refused (it could lead into Windows)'
    $f6 = $fileInfo.Clone(); $f6.HardLinks = 2; Assert (-not (Test-ShredAllowed 'C:\Users\x\twice.txt' $f6 $prot 'C:\Users\x').Ok) 'a file with more than one name (hard link) is refused'

    Write-Host '== warnings and words ==' -ForegroundColor Cyan
    $w = Get-ShredWarnings @{ DriveKind = 'SSD'; IsSynced = $true; HardLinks = 2; IsReadOnly = $true }
    Assert (($w -join ' ') -match 'SSD' -and ($w -join ' ') -match 'cloud' -and ($w -join ' ') -match '2 names' -and ($w -join ' ') -match 'read-only' -and ($w -join ' ') -match 'Recycle Bin') 'SSD, cloud, hard link, read-only and Recycle Bin warnings'
    Assert (($(Get-ShredWarnings @{ DriveKind = 'HDD' }) -join ' ') -notmatch 'SSD') 'a hard disk gets no SSD warning'
    Assert (($(Get-ShredWarnings @{ DriveKind = 'Unknown' }) -join ' ') -match 'Could not tell') 'unknown drive says so'
    $c = Get-ShredConfirmText 'C:\Users\x\Documents\tax.pdf' @{ Length = 2048 } $w 1
    Assert ($c -match 'tax\.pdf' -and $c -match '2 KB' -and $c -match 'cannot be undone' -and $c -match 'NOT go to the Recycle Bin') 'confirmation names the file, size, and says it cannot be undone'
    Assert ((Get-ShredPlan 'x' 9 100).Passes -eq 3 -and (Get-ShredPlan 'x' 0 100).Passes -eq 1) 'passes limited to 1..3'
    $line = Get-ShredLogLine ([datetime]'2026-12-17 10:00:00') 'C:\Users\x\Private Folder\tax.pdf' 2048 'SHREDDED'
    Assert ($line -match 'tax\.pdf' -and $line -notmatch 'Private Folder') 'log keeps the file name only, never the folder'
    $st = Get-ShredSendToShortcut 'C:\SendTo' 'C:\T\Engine\File Shredder.ps1'
    Assert ($st.Path -like '*Shred this file*' -and $st.Arguments -match '-File "C:\\T\\Engine\\File Shredder\.ps1"$') 'Send to shortcut points at the tool (files are added by Windows)'

    Write-Host '== really shredding fake files (temp folder only) ==' -ForegroundColor Cyan
    $ctx = Get-ShredContext
    Assert (-not (Test-ShredAllowed (Join-Path $env:SystemRoot 'notepad.exe') (Get-ShredInfo (Join-Path $env:SystemRoot 'notepad.exe')) $ctx.ProtectedRoots $ctx.UserProfile).Ok) 'real check: Windows files are refused'
    Assert (-not (Test-ShredAllowed (Join-Path $root 'Engine\Watch Mode.ps1') (Get-ShredInfo (Join-Path $root 'Engine\Watch Mode.ps1')) $ctx.ProtectedRoots $ctx.UserProfile).Ok) 'real check: the toolkit''s own files are refused'
    Assert ((Get-ShredInfo 'C:\').IsDriveRoot) 'real check: C:\ is a drive root'

    $big = Join-Path $tmp 'big.bin'
    $orig = New-Object byte[] (3MB + 17); (New-Object Random 42).NextBytes($orig); [IO.File]::WriteAllBytes($big, $orig)
    $r = Invoke-ShredFile $big 1 -OverwriteOnly
    $after = [IO.File]::ReadAllBytes($big)
    $same = 0; for ($i = 0; $i -lt $orig.Length; $i += 1000) { if ($orig[$i] -eq $after[$i]) { $same++ } }
    Assert ($r.Ok -and $after.Length -eq $orig.Length) 'overwrite keeps the size (including the odd last bytes)'
    Assert ($same -lt ($orig.Length / 1000) * 0.02) 'the old contents are gone (about 1 in 256 bytes can match by chance)'
    Assert ($after[$after.Length - 1] -ne $orig[$orig.Length - 1] -or $after[$after.Length - 2] -ne $orig[$orig.Length - 2] -or $after[$after.Length - 3] -ne $orig[$orig.Length - 3]) 'the last bytes were overwritten too'

    $a = Join-Path $tmp 'a.txt'; [IO.File]::WriteAllText($a, 'my secret'); Set-ItemProperty -LiteralPath $a -Name IsReadOnly -Value $true
    $r = Invoke-ShredFile $a 2
    Assert ($r.Ok -and -not (Test-Path -LiteralPath $a)) 'a read-only file is shredded and deleted (2 passes)'
    $z = Join-Path $tmp 'empty.txt'; New-Item -ItemType File $z | Out-Null
    $r = Invoke-ShredFile $z 1
    Assert ($r.Ok -and -not (Test-Path -LiteralPath $z)) 'an empty file is deleted'
    Remove-Item -LiteralPath $big -Force
    Assert (@(Get-ChildItem -LiteralPath $tmp -Force).Count -eq 0) 'no leftover random-named files'

    $lk = Join-Path $tmp 'locked.txt'; [IO.File]::WriteAllText($lk, 'in use')
    $h = New-Object IO.FileStream($lk, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    $r = Invoke-ShredFile $lk 1
    $h.Dispose()
    Assert ((-not $r.Ok) -and $r.Message -match 'using the file' -and (Test-Path -LiteralPath $lk) -and [IO.File]::ReadAllText($lk) -eq 'in use') 'a file in use is refused with a plain message and left intact'
    Assert (-not (Invoke-ShredFile (Join-Path $tmp 'nothing.txt') 1).Ok) 'a missing file fails safely'

    $targetDir = Join-Path $tmp 'target'; New-Item -ItemType Directory $targetDir | Out-Null; 'keep me' | Out-File (Join-Path $targetDir 'keep.txt')
    $junction = Join-Path $tmp 'jlink'; cmd /c mklink /J "$junction" "$targetDir" | Out-Null
    $ji = Get-ShredInfo $junction
    Assert ($ji.IsLink -and -not (Test-ShredAllowed $junction $ji $ctx.ProtectedRoots $ctx.UserProfile).Ok) 'a junction is seen as a link and refused'
    Assert ((Get-Content (Join-Path $targetDir 'keep.txt') -Raw) -match 'keep me') 'what the junction points at was not touched'
    cmd /c rmdir "$junction" | Out-Null

    Write-Host '== real path and hard links (temp folder only) ==' -ForegroundColor Cyan
    $jw = Join-Path $tmp 'jwin'; cmd /c mklink /J "$jw" "$env:SystemRoot" | Out-Null
    $viaJunction = Join-Path $jw 'notepad.exe'
    $facts = Get-ShredHandleFacts $viaJunction
    Assert ($facts -and (Test-ShredPathUnder $facts.RealPath $env:SystemRoot)) 'a path through a junction is traced to the real place (inside Windows)'
    $okJ = Test-ShredAllowed $facts.RealPath (Get-ShredInfo $facts.RealPath) $ctx.ProtectedRoots $ctx.UserProfile
    Assert (-not $okJ.Ok) 'that real place is refused as protected'
    cmd /c rmdir "$jw" | Out-Null
    $hl1 = Join-Path $tmp 'name1.txt'; [IO.File]::WriteAllText($hl1, 'two names'); $hl2 = Join-Path $tmp 'name2.txt'
    cmd /c mklink /H "$hl2" "$hl1" | Out-Null
    $hi = Get-ShredInfo $hl1
    Assert ($hi.HardLinks -eq 2 -and -not (Test-ShredAllowed $hl1 $hi $ctx.ProtectedRoots $ctx.UserProfile).Ok) 'a file with two names is counted and refused'
    Assert ([IO.File]::ReadAllText($hl2) -eq 'two names') 'the other name was not touched'
    Write-Host '== the file must still be the one you confirmed ==' -ForegroundColor Cyan
    $fa = Join-Path $tmp 'confirmed.txt'; [IO.File]::WriteAllText($fa, 'approved file'); $fb = Join-Path $tmp 'other.txt'; [IO.File]::WriteAllText($fb, 'a different file')
    $factsA = Get-ShredHandleFacts $fa
    Assert ($factsA -and $factsA.Id -match '^\d+:\d+:\d+$' -and $factsA.Links -eq 1) 'the confirmed file gets an identity (volume and file number)'
    $rSwap = Invoke-ShredFile $fb 1 -ExpectedId $factsA.Id -ExpectedPath $factsA.RealPath
    Assert ((-not $rSwap.Ok) -and $rSwap.Message -match 'not the same file' -and [IO.File]::ReadAllText($fb) -eq 'a different file') 'a different file under the name is refused and left intact'
    $fc = Join-Path $tmp 'confirmed-link.txt'; cmd /c mklink /H "$fc" "$fa" | Out-Null
    $rLink = Invoke-ShredFile $fa 1 -ExpectedId $factsA.Id -ExpectedPath $factsA.RealPath
    Assert ((-not $rLink.Ok) -and [IO.File]::ReadAllText($fa) -eq 'approved file') 'a file that got a second name after you confirmed is refused and left intact'
    Remove-Item -LiteralPath $fc -Force
    $rOk = Invoke-ShredFile $fa 1 -ExpectedId $factsA.Id -ExpectedPath $factsA.RealPath
    Assert ($rOk.Ok -and -not (Test-Path -LiteralPath $fa)) 'the same file, unchanged, is shredded as confirmed'
    $rNoId = Invoke-ShredFile $fb 1 -ExpectedId ''
    Assert ((-not $rNoId.Ok) -and (Test-Path -LiteralPath $fb) -and [IO.File]::ReadAllText($fb) -eq 'a different file') 'no file identity at all: refused and left intact (never skipped)'
    $ro = Join-Path $tmp 'readonly.txt'; [IO.File]::WriteAllText($ro, 'read only content'); Set-ItemProperty -LiteralPath $ro -Name IsReadOnly -Value $true
    $factsRo = Get-ShredHandleFacts $ro
    $rRo = Invoke-ShredFile $ro 1 -ExpectedId $factsRo.Id -ExpectedPath $factsRo.RealPath
    Assert ($rRo.Ok -and -not (Test-Path -LiteralPath $ro)) 'a read-only file is verified, unlocked and shredded as confirmed'
    $ro2 = Join-Path $tmp 'readonly2.txt'; $ro3 = Join-Path $tmp 'readonly3.txt'; [IO.File]::WriteAllText($ro2, 'approved'); [IO.File]::WriteAllText($ro3, 'other'); Set-ItemProperty -LiteralPath $ro3 -Name IsReadOnly -Value $true
    $factsRo2 = Get-ShredHandleFacts $ro2
    $rRo3 = Invoke-ShredFile $ro3 1 -ExpectedId $factsRo2.Id -ExpectedPath $factsRo2.RealPath
    Assert ((-not $rRo3.Ok) -and (Get-Item -LiteralPath $ro3).IsReadOnly -and [IO.File]::ReadAllText($ro3) -eq 'other') 'a different read-only file is refused BEFORE its read-only mark is touched'
    Set-ItemProperty -LiteralPath $ro3 -Name IsReadOnly -Value $false; Remove-Item -LiteralPath $ro2, $ro3 -Force -ErrorAction SilentlyContinue
    $srcAll = Get-Content -LiteralPath (Join-Path $root 'Engine\File Shredder.ps1') -Raw
    $iFn = $srcAll.IndexOf('function Invoke-ShredFile'); $iEnd = $srcAll.IndexOf('function Write-ShredLog'); $body = $srcAll.Substring($iFn, $iEnd - $iFn)
    Assert ($body -notmatch '\[IO\.File\]::(Delete|Move)' -and $body -match 'MarkDelete') 'the final delete is made on the verified handle, never by file name'
    Remove-Item -LiteralPath $fb -Force -ErrorAction SilentlyContinue
    $one = Join-Path $tmp 'single.txt'; [IO.File]::WriteAllText($one, 'one name')
    Assert ((Get-ShredInfo $one).HardLinks -eq 1) 'an ordinary file has one name'
    Remove-Item -LiteralPath $hl1, $hl2, $one -Force -ErrorAction SilentlyContinue

    Write-Host '== it never acts without asking ==' -ForegroundColor Cyan
    $src = Get-Content -LiteralPath (Join-Path $root 'Engine\File Shredder.ps1') -Raw
    $iAsk = $src.IndexOf("MessageBox]::Show((Get-ShredConfirmText"); $iDo = $src.IndexOf('$r = Invoke-ShredFile $f $n')
    Assert ($iAsk -gt 0 -and $iDo -gt $iAsk) 'the Yes/No window comes before any shredding'
    Assert ($src -match "'YesNo', 'Warning', 'Button2'") 'the default button is No'
    Assert ($src -match '-ne ''Yes''\) \{ \$results \+= "Skipped') 'anything but Yes skips the file'
    Assert ($src -match 'if \(\$Preview\)') 'there is a preview that changes nothing'
    Assert ($src -notmatch '(?i)Invoke-WebRequest|Invoke-RestMethod|WebClient|Start-BitsTransfer|HttpClient') 'the shredder never touches the network'
    Assert ($src -notmatch '(?i)Remove-Item[^\r\n]*-Recurse') 'it never deletes folders'
    foreach ($f in 'Engine\File Shredder.ps1', 'Engine\File Shredder Library.ps1', 'Tests\File Shredder Tests.ps1') {
        $s = Get-Content -LiteralPath (Join-Path $root $f) -Raw; $e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$e)
        Assert (@($e).Count -eq 0 -and $s -notmatch '[^\x00-\x7F]') "$f parses and is ASCII"
    }
} finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }

if ($script:Failures -gt 0) { Write-Host "`n$script:Failures File Shredder test(s) failed." -ForegroundColor Red; exit 1 }
Write-Host "`nAll File Shredder tests passed." -ForegroundColor Green
