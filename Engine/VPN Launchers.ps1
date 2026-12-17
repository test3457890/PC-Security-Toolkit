# VPN launchers: open an installed VPN app, or install it through winget.
# Pure functions only. The server does the file checks and starts processes.
#
# Rules:
# - Only the three VPNs in this catalog. The id from the dashboard must match exactly.
# - An installed VPN is started only after Vendor Verification.ps1 checks its signature.
# - Installs run through Verified Run (snapshot, script shown, type RUN). winget checks each
#   installer against the SHA-256 in its manifest and shows the vendor's licence for you to
#   accept in that window. The toolkit never accepts it for you.

function Get-VpnCatalog {
    return @(
        [ordered]@{
            id = 'proton'; name = 'Proton VPN'; vendor = 'ProtonVPN'; wingetId = 'Proton.ProtonVPN'
            site = 'https://protonvpn.com/download'
            note = 'Free plan with no data limit. Swiss company, audited no-logs policy.'
            paths = @('%ProgramFiles%\Proton\VPN\ProtonVPN.Launcher.exe',
                      '%ProgramFiles(x86)%\Proton\VPN\ProtonVPN.Launcher.exe',
                      '%ProgramFiles(x86)%\Proton Technologies\ProtonVPN\ProtonVPN.exe')
        },
        [ordered]@{
            id = 'mullvad'; name = 'Mullvad VPN'; vendor = 'MullvadVPN'; wingetId = 'MullvadVPN.MullvadVPN'
            site = 'https://mullvad.net/download'
            note = 'No email or account details needed. Flat monthly price, audited.'
            paths = @('%ProgramFiles%\Mullvad VPN\Mullvad VPN.exe')
        },
        [ordered]@{
            id = 'ivpn'; name = 'IVPN'; vendor = 'IVPN'; wingetId = 'IVPN.IVPN'
            site = 'https://www.ivpn.net/apps-windows/'
            note = 'No email needed, open-source apps, audited.'
            paths = @('%ProgramFiles%\IVPN Client\ui\IVPN Client.exe',
                      '%ProgramFiles%\IVPN Client\IVPN Client.exe')
        }
    )
}

function Get-VpnDefinition([string]$Id) {
    foreach ($d in Get-VpnCatalog) { if ($d.id -ceq $Id) { return $d } }
    return $null
}

# $Folders: hashtable of folder name -> real path, for example @{ 'ProgramFiles' = 'C:\Program Files' }.
function Resolve-VpnPath([string]$Template, [hashtable]$Folders) {
    $out = $Template
    foreach ($m in [regex]::Matches($Template, '%([^%]+)%')) {
        $name = $m.Groups[1].Value
        if (-not $Folders.ContainsKey($name) -or -not $Folders[$name]) { return $null }
        $out = $out.Replace($m.Value, $Folders[$name])
    }
    return $out
}

# $TestPath: scriptblock that takes a path and returns $true if that file exists.
function Find-VpnClient($Definition, [hashtable]$Folders, [scriptblock]$TestPath) {
    foreach ($t in $Definition.paths) {
        $p = Resolve-VpnPath $t $Folders
        if ($p -and (& $TestPath $p)) { return $p }
    }
    return $null
}

function Get-VpnInstallScript($Definition) {
    if (-not $Definition -or $Definition.wingetId -notmatch '^[A-Za-z0-9]+\.[A-Za-z0-9.]+$') { return $null }
    $id = $Definition.wingetId
    $name = $Definition.name
    $lines = @(
        "# Install $name from the winget community repository.",
        "# winget checks the installer's SHA-256 against its manifest and asks you to accept the licence.",
        '$winget = Get-Command winget.exe -ErrorAction SilentlyContinue',
        'if (-not $winget) {',
        "    Write-Host 'winget (App Installer) is not available on this PC. Opening the official download page instead.' -ForegroundColor Yellow",
        "    Start-Process '$($Definition.site)'",
        '    return',
        '}',
        "winget install --id $id --exact --source winget",
        'if ($LASTEXITCODE -eq 0) {',
        "    Write-Host '$name is installed. Go back to the toolkit and click Open.' -ForegroundColor Green",
        '} else {',
        "    Write-Host ('winget finished with code ' + `$LASTEXITCODE + '. If it did not install, use the official page: $($Definition.site)') -ForegroundColor Yellow",
        '}'
    )
    return ($lines -join "`r`n")
}

function Get-VpnStatusList([hashtable]$Folders, [scriptblock]$TestPath) {
    $list = @()
    foreach ($d in Get-VpnCatalog) {
        $p = Find-VpnClient $d $Folders $TestPath
        $list += [ordered]@{ id = $d.id; name = $d.name; note = $d.note; site = $d.site; installed = [bool]$p }
    }
    return $list
}
