<#
  Get GeoIP Data.ps1 - downloads the free DB-IP "IP to Country Lite" and "IP to ASN Lite" databases
  so Watch Mode can show which country and network owner a connection goes to, OFFLINE.

  - Source: https://db-ip.com/db/lite.php  (Creative Commons Attribution 4.0 - see ATTRIBUTION.txt)
  - Only these two files are downloaded. After this, no IP address is ever looked up online.
  - Output (git-ignored): Tools\GeoIP\country-v4.tsv, asn-v4.tsv, ATTRIBUTION.txt, manifest.json
  - Run again once a month to refresh. Takes about a minute.
#>
param([string]$Month = '')
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'GeoIP'
New-Item -ItemType Directory -Force -Path $out | Out-Null
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

function ConvertTo-Num([string]$Ip) { $p = $Ip.Split('.'); ([uint32]$p[0] -shl 24) + ([uint32]$p[1] -shl 16) + ([uint32]$p[2] -shl 8) + [uint32]$p[3] }

function Get-DbipFile([string]$Kind) {
    $months = if ($Month) { @($Month) } else { @((Get-Date).ToString('yyyy-MM'), (Get-Date).AddMonths(-1).ToString('yyyy-MM')) }
    foreach ($m in $months) {
        $url = "https://download.db-ip.com/free/dbip-$Kind-lite-$m.csv.gz"
        $gz = Join-Path $out "dbip-$Kind-lite-$m.csv.gz"
        try {
            Write-Host "Downloading $url" -ForegroundColor Cyan
            Invoke-WebRequest -Uri $url -OutFile $gz -UseBasicParsing
            return @{ File = $gz; Url = $url; Month = $m; Sha256 = (Get-FileHash -LiteralPath $gz -Algorithm SHA256).Hash }
        } catch { Write-Host "  not available ($($_.Exception.Message))" -ForegroundColor DarkGray }
    }
    throw "Could not download the $Kind database. Check the internet connection, or download it yourself from https://db-ip.com/db/lite.php"
}

# Reads the gzip CSV, keeps IPv4 rows, merges neighbouring ranges with the same value, writes start<TAB>end<TAB>value.
function Convert-DbipFile($Info, [string]$Target, [scriptblock]$ValueOf) {
    $fs = [IO.File]::OpenRead($Info.File)
    $gzs = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
    $rd = New-Object IO.StreamReader($gzs, [Text.Encoding]::UTF8)
    $w = New-Object IO.StreamWriter($Target, $false, (New-Object Text.UTF8Encoding $false))
    $ps = $null; $pe = $null; $pv = $null; $rows = 0
    try {
        while ($null -ne ($line = $rd.ReadLine())) {
            if ($line.IndexOf(':') -ge 0) { continue }                     # IPv6
            $c1 = $line.IndexOf(','); $c2 = $line.IndexOf(',', $c1 + 1)
            if ($c1 -lt 0 -or $c2 -lt 0) { continue }
            $s = ConvertTo-Num $line.Substring(0, $c1); $e = ConvertTo-Num $line.Substring($c1 + 1, $c2 - $c1 - 1)
            $v = & $ValueOf $line.Substring($c2 + 1)
            if ($null -ne $pv -and $v -eq $pv -and $s -eq ($pe + 1)) { $pe = $e; continue }
            if ($null -ne $pv) { $w.WriteLine("$ps`t$pe`t$pv"); $rows++ }
            $ps = $s; $pe = $e; $pv = $v
        }
        if ($null -ne $pv) { $w.WriteLine("$ps`t$pe`t$pv"); $rows++ }
    } finally { $w.Close(); $rd.Close() }
    Remove-Item -LiteralPath $Info.File -Force
    return $rows
}

$country = Get-DbipFile 'country'
$n1 = Convert-DbipFile $country (Join-Path $out 'country-v4.tsv') { param($rest) $rest.Trim().Trim('"') }
Write-Host "  country-v4.tsv: $n1 ranges" -ForegroundColor Green

$asn = Get-DbipFile 'asn'
$n2 = Convert-DbipFile $asn (Join-Path $out 'asn-v4.tsv') {
    param($rest)
    $i = $rest.IndexOf(',')
    $num = if ($i -ge 0) { $rest.Substring(0, $i) } else { $rest }
    $org = if ($i -ge 0) { $rest.Substring($i + 1).Trim().Trim('"') -replace '""', '"' } else { '' }
    $org = $org -replace "`t", ' '
    if ($org) { "$org (AS$num)" } else { "AS$num" }
}
Write-Host "  asn-v4.tsv: $n2 ranges" -ForegroundColor Green

@"
IP geolocation and network-owner data by DB-IP (https://db-ip.com), licensed under
Creative Commons Attribution 4.0 International (https://creativecommons.org/licenses/by/4.0/).
Converted to IPv4-only, merged ranges by PC Security Toolkit\Tools\Get GeoIP Data.ps1.
Country and network owner are approximate and are NOT proof of who is behind a connection.
"@ | Out-File -LiteralPath (Join-Path $out 'ATTRIBUTION.txt') -Encoding utf8

[ordered]@{
    Downloaded = (Get-Date).ToString('s')
    Country = [ordered]@{ Url = $country.Url; Month = $country.Month; Sha256OfDownload = $country.Sha256; Ranges = $n1 }
    Asn     = [ordered]@{ Url = $asn.Url; Month = $asn.Month; Sha256OfDownload = $asn.Sha256; Ranges = $n2 }
} | ConvertTo-Json -Depth 4 | Out-File -LiteralPath (Join-Path $out 'manifest.json') -Encoding utf8
Write-Host "Done. Watch Mode will use $out" -ForegroundColor Green
