# Pure request policy. This file must not read or change host configuration.
function ConvertFrom-GuestJson([string]$Text) {
    if (-not $Text) { return [pscustomobject]@{} }
    # PowerShell otherwise unwraps a one-item JSON array during assignment.
    if (-not $Text.TrimStart().StartsWith('{')) { throw 'JSON object required.' }
    $value = ConvertFrom-Json -InputObject $Text -ErrorAction Stop
    if ($value -isnot [System.Management.Automation.PSCustomObject]) { throw 'JSON object required.' }
    return $value
}

function Get-ObservedFlag($Value, $Expected = 1) {
    if ($null -eq $Value) { return $null }
    return ($Value -eq $Expected)
}

function Get-ObservedFirewall($Profiles) {
    # All three Windows profiles must be readable before claiming protection.
    foreach ($name in @('Domain', 'Private', 'Public')) {
        $profile = @($Profiles | Where-Object { $_.Name -eq $name })
        if ($profile.Count -ne 1 -or "$($profile[0].Enabled)" -notin @('True', 'False')) { return $null }
    }
    return (@($Profiles | Where-Object { "$($_.Enabled)" -eq 'False' }).Count -eq 0)
}

# Organization (O=) values from a certificate subject. Accepts either the newline form from
# X500DistinguishedName.Decode(UseNewLines) or the comma form of .Subject. Commas inside
# double quotes or escaped with a backslash do not split, so "O=Evil, O=Sophos Ltd" yields
# two organizations and 'O="Sophos Ltd, Fake"' yields one value that matches nothing.
function Get-CertificateOrganizations([string]$Subject) {
    if (-not $Subject) { return @() }
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $current = New-Object Text.StringBuilder
    $quoted = $false
    for ($i = 0; $i -lt $Subject.Length; $i++) {
        $c = $Subject[$i]
        if ($c -eq '\' -and $i + 1 -lt $Subject.Length) { [void]$current.Append($c).Append($Subject[$i + 1]); $i++; continue }
        if ($c -eq '"') { $quoted = -not $quoted; [void]$current.Append($c); continue }
        if (-not $quoted -and ($c -eq ',' -or $c -eq ';' -or $c -eq "`n" -or $c -eq "`r")) { $parts.Add($current.ToString()); [void]$current.Clear(); continue }
        [void]$current.Append($c)
    }
    $parts.Add($current.ToString())
    $orgs = @()
    foreach ($part in $parts) {
        $t = $part.Trim()
        if ($t -cmatch '^O=(.*)$') {
            $v = $Matches[1].Trim()
            if ($v.Length -ge 2 -and $v.StartsWith('"') -and $v.EndsWith('"')) { $v = $v.Substring(1, $v.Length - 2).Replace('""', '"') }
            $v = [regex]::Replace($v, '\\(.)', '$1')
            $orgs += $v
        }
    }
    return $orgs
}

# Pure check of an Authenticode result for a known security vendor. Exactly one O= value
# is allowed and it must equal a known vendor name; look-alikes and extra O= values fail.
function Test-VendorSigner {
    param([string]$Vendor, [string]$Status, [string]$Subject)
    $known = @{
        'Malwarebytes' = @('Malwarebytes Inc', 'Malwarebytes Inc.', 'Malwarebytes Corporation')
        'HitmanPro' = @('Sophos Ltd', 'SurfRight B.V.')
        'Microsoft' = @('Microsoft Corporation')
    }
    if (-not $known.ContainsKey($Vendor) -or $Status -cne 'Valid' -or -not $Subject) { return $false }
    $orgs = @(Get-CertificateOrganizations $Subject)
    return ($orgs.Count -eq 1 -and ($known[$Vendor] -ccontains $orgs[0]))
}

# Decide whether an already-running local toolkit may be reopened. Only a server that
# declares exactly the requested mode qualifies. A missing or different mode (an older
# copy, or Owner Mode when Guest was asked for) is never reopened: start a new session.
function Test-ToolkitReuse {
    param([string]$RequestedMode, [string]$ObservedMode, [int]$StatusCode)
    if ($StatusCode -ne 200) { return $false }
    if ($RequestedMode -cnotin @('guest','owner')) { return $false }
    return ($ObservedMode -ceq $RequestedMode)
}

function Get-GuestRequestDecision {
    param([string]$Path, [string]$Method, [bool]$Consented)
    $routes = @{
        '/api/settings' = 'GET'
        '/api/session' = 'GET'
        '/api/consent' = 'POST'
        '/api/scan' = 'GET'
        '/api/cache-sizes' = 'GET'
        '/api/shutdown' = 'POST'
    }
    if (-not $routes.ContainsKey($Path)) {
        return @{ Allowed = $false; Status = 403; Code = 'guest_read_only'; Message = 'Scan only. Changes, external tools and persistent data are unavailable in this preview.' }
    }
    if ($Method -cne $routes[$Path]) {
        return @{ Allowed = $false; Status = 405; Code = 'method_not_allowed'; Message = 'Method not allowed.' }
    }
    if ($Path -in @('/api/scan', '/api/cache-sizes') -and -not $Consented) {
        return @{ Allowed = $false; Status = 409; Code = 'consent_required'; Message = 'Choose Scan this PC and confirm permission before collecting system information.' }
    }
    return @{ Allowed = $true; Status = 200 }
}
