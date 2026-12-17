<#
  Get MAC Vendor Data.ps1 - downloads the IEEE list of who makes which network card, once,
  so Home Network can show "NETGEAR" or "Apple" next to each device OFFLINE.

  - Source: IEEE Registration Authority public listings (MA-L, MA-M, MA-S), standards-oui.ieee.org
  - Only these three files are downloaded. After this, no MAC address is ever looked up online.
  - Output (git-ignored): Tools\MacVendors\oui.tsv (prefix<TAB>maker) and manifest.json
  - Run again every few months to pick up new makers. Takes about a minute.
#>
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'MacVendors'
New-Item -ItemType Directory -Force -Path $out | Out-Null
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Engine\Home Network Library.ps1')

$sources = @(
    @{ Name = 'MA-L'; Url = 'https://standards-oui.ieee.org/oui/oui.csv' },
    @{ Name = 'MA-M'; Url = 'https://standards-oui.ieee.org/oui28/mam.csv' },
    @{ Name = 'MA-S'; Url = 'https://standards-oui.ieee.org/oui36/oui36.csv' })
$table = @{}
$manifest = @()
foreach ($s in $sources) {
    $tmp = Join-Path $out "$($s.Name).csv"
    Write-Host "Downloading $($s.Url)" -ForegroundColor Cyan
    try {
        Invoke-WebRequest -Uri $s.Url -OutFile $tmp -UseBasicParsing -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) PC-Security-Toolkit'
    } catch {
        if ($s.Name -eq 'MA-L') { throw "Could not download the main IEEE list ($($_.Exception.Message)). Check the internet connection and try again." }
        Write-Host "  skipped ($($_.Exception.Message))" -ForegroundColor DarkGray; continue
    }
    $t = ConvertFrom-OuiCsv ([IO.File]::ReadAllLines($tmp))
    foreach ($k in $t.Keys) { $table[$k] = $t[$k] }
    $manifest += [ordered]@{ List = $s.Name; Url = $s.Url; Entries = $t.Count; Sha256 = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash }
    Remove-Item -LiteralPath $tmp -Force
    Write-Host "  $($s.Name): $($t.Count) makers" -ForegroundColor Green
}
if ($table.Count -lt 10000) { throw "The IEEE list looks too small ($($table.Count) entries); nothing was saved." }
$w = New-Object IO.StreamWriter((Join-Path $out 'oui.tsv'), $false, (New-Object Text.UTF8Encoding $false))
try { foreach ($k in ($table.Keys | Sort-Object)) { $w.WriteLine("$k`t$($table[$k] -replace '[\t\r\n]', ' ')") } } finally { $w.Close() }
[ordered]@{ Downloaded = (Get-Date).ToString('s'); Total = $table.Count; Sources = $manifest } | ConvertTo-Json -Depth 4 | Out-File (Join-Path $out 'manifest.json') -Encoding utf8
Write-Host "Saved $($table.Count) makers to $out\oui.tsv. Home Network now shows makers offline." -ForegroundColor Green
