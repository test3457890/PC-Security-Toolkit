# Read-only metadata for conventional browser profile locations of the current user.
# No database, cookie, cache or extension contents are read. No recursive traversal.
function Get-ToolkitLocalItem([string]$Path) {
    try {
        $full = [IO.Path]::GetFullPath($Path)
        if ($full -notmatch '^[A-Za-z]:\\' -or $full.Substring(2).Contains(':')) { return $null }
        $root = [IO.Path]::GetPathRoot($full)
        $current = $root
        foreach ($part in ($full.Substring($root.Length) -split '\\' | Where-Object { $_ })) {
            $current = Join-Path $current $part
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $null }
        }
        return $item
    } catch { return $null }
}

function Get-ToolkitBrowserInventory {
    param([string]$LocalRoot = $env:LOCALAPPDATA, [string]$RoamingRoot = $env:APPDATA, [switch]$IncludeScanTargets)
    $specs = @(
        @{ Browser = 'Chrome'; Root = 'Google\Chrome\User Data'; Kind = 'chromium' },
        @{ Browser = 'Edge'; Root = 'Microsoft\Edge\User Data'; Kind = 'chromium' },
        @{ Browser = 'Brave'; Root = 'BraveSoftware\Brave-Browser\User Data'; Kind = 'chromium' },
        @{ Browser = 'Chromium'; Root = 'Chromium\User Data'; Kind = 'chromium' },
        @{ Browser = 'Firefox'; Root = 'Mozilla\Firefox\Profiles'; Kind = 'firefox' }
    )
    foreach ($spec in $specs) {
        $row = @{ browser = $spec.Browser; status = 'not_observed'; profiles = 0; cookieStores = 0; cacheFolders = 0; extensionFolders = 0 }
        $targets = New-Object 'System.Collections.Generic.List[string]'
        $base = if ($spec.Kind -eq 'firefox') { $RoamingRoot } else { $LocalRoot }
        if (-not $base) { $row.status = 'unknown'; if ($IncludeScanTargets) { $row.targets = @() }; $row; continue }
        $profileRoot = Get-ToolkitLocalItem (Join-Path $base $spec.Root)
        if ($profileRoot -and $profileRoot.PSIsContainer) {
            try {
                $row.status = 'observed'
                $entries = @(Get-ChildItem -LiteralPath $profileRoot.FullName -Directory -Force -ErrorAction Stop | Select-Object -First 257)
                $children = @($entries | Where-Object { $spec.Kind -eq 'firefox' -or $_.Name -match '^(Default|Profile [0-9]+)$' } | Select-Object -First 33)
                if ($children.Count -gt 32 -or $entries.Count -gt 256) { $row.status = 'partial' }
                foreach ($child in ($children | Select-Object -First 32)) {
                    $profile = Get-ToolkitLocalItem $child.FullName
                    if (-not $profile -or -not $profile.PSIsContainer) { $row.status = 'partial'; continue }
                    $row.profiles++
                    $cookieNames = if ($spec.Kind -eq 'firefox') { @('cookies.sqlite') } else { @('Network\Cookies','Cookies') }
                    foreach ($name in $cookieNames) {
                        $cookie = Get-ToolkitLocalItem (Join-Path $profile.FullName $name)
                        if ($cookie -and -not $cookie.PSIsContainer) { $row.cookieStores++; break }
                    }
                    $ext = Get-ToolkitLocalItem (Join-Path $profile.FullName 'Extensions')
                    if ($ext -and $ext.PSIsContainer) { $row.extensionFolders++ }
                    if ($spec.Kind -eq 'firefox') {
                        if (-not $LocalRoot) { $row.status = 'partial'; continue }
                        $cacheBase = Join-Path (Join-Path $LocalRoot $spec.Root) $profile.Name
                        $cacheNames = @('cache2')
                    } else {
                        $cacheBase = $profile.FullName
                        $cacheNames = @('Cache','Code Cache','GPUCache')
                    }
                    foreach ($name in $cacheNames) {
                        $cache = Get-ToolkitLocalItem (Join-Path $cacheBase $name)
                        if ($cache -and $cache.PSIsContainer) { $row.cacheFolders++; $targets.Add($cache.FullName) }
                    }
                }
            } catch { $row.status = 'partial' }
        }
        if ($IncludeScanTargets) { $row.targets = @($targets.ToArray()) }
        $row
    }
}
