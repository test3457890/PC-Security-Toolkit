# Owner Mode only. Verifies a security vendor's executable and launches it without a gap
# in which the file could be swapped. Not part of the Guest package.
#
# Steps, all while one read handle that denies writes, renames and deletes is held open:
#   1. the path must be a local regular file with no reparse point anywhere on the way
#   2. SHA-256 of the exact bytes
#   3. Authenticode status must be Valid and the signer certificate must carry an Enhanced Key
#      Usage extension that includes Code Signing (1.3.6.1.5.5.7.3.3). A certificate with no EKU
#      extension (which X.509 would allow for any purpose) or with only other usages is refused.
#   4. the signer certificate's Organization (O=) attribute, read from the certificate's own
#      subject fields, must exactly equal one of the vendor's known names
#   5. the file must be unchanged (size, write time) since step 1, then it is launched
# Windows keeps an image file locked against writes while the process runs.

function Get-VendorOrganizationList([string]$Vendor) {
    switch -CaseSensitive ($Vendor) {
        'Malwarebytes' { return @('Malwarebytes Inc', 'Malwarebytes Inc.', 'Malwarebytes Corporation') }
        'HitmanPro' { return @('Sophos Ltd', 'SurfRight B.V.') }
        'Microsoft' { return @('Microsoft Corporation') }
        'ProtonVPN' { return @('Proton AG', 'Proton Technologies AG') }
        'MullvadVPN' { return @('Mullvad VPN AB', 'Amagicom AB') }
        'IVPN' { return @('Privatus Limited', 'IVPN Limited') }
        default { return @() }
    }
}

# Pure decision: $EkuExtensionCount is the number of EKU extensions on the certificate and $Oids
# the usages they list. Exactly one EKU extension, and it must include Code Signing.
function Test-CodeSigningEku {
    param([int]$EkuExtensionCount, [string[]]$Oids)
    if ($EkuExtensionCount -ne 1) { return $false }
    return (@($Oids) -ccontains '1.3.6.1.5.5.7.3.3')
}

function Get-CertificateEkuState {
    param([Parameter(Mandatory)][Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    $ekus = @($Certificate.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] })
    $oids = @($ekus | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { [string]$_.Value })
    return @{ count = $ekus.Count; oids = $oids }
}

function Open-VerifiedVendorExecutable {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Vendor)
    $result = @{ ok = $false; reason = ''; sha256 = $null; handle = $null; path = $null }
    $allowed = @(Get-VendorOrganizationList $Vendor)
    if (-not $allowed.Count) { $result.reason = 'unknown_vendor'; return $result }
    $item = Get-ToolkitLocalItem $Path
    if (-not $item -or $item.PSIsContainer) { $result.reason = 'not_a_local_regular_file'; return $result }
    $full = $item.FullName
    $before = @{ length = $item.Length; written = $item.LastWriteTimeUtc }
    $handle = $null
    try {
        $handle = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $result.sha256 = ([BitConverter]::ToString($sha.ComputeHash($handle))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
        $sig = Get-AuthenticodeSignature -LiteralPath $full -ErrorAction Stop
        if ([string]$sig.Status -ne 'Valid' -or -not $sig.SignerCertificate) { throw "signature_$([string]$sig.Status)" }
        $cert = $sig.SignerCertificate
        $eku = Get-CertificateEkuState -Certificate $cert
        if ($eku.count -eq 0) { throw 'certificate_without_code_signing_eku' }
        if (-not (Test-CodeSigningEku -EkuExtensionCount $eku.count -Oids $eku.oids)) { throw 'certificate_not_for_code_signing' }
        $decoded = $cert.SubjectName.Decode([Security.Cryptography.X509Certificates.X500DistinguishedNameFlags]::UseNewLines)
        $orgs = @(Get-CertificateOrganizations $decoded)
        if ($orgs.Count -ne 1 -or -not ($allowed -ccontains $orgs[0])) { throw 'unexpected_signer_organization' }
        $after = Get-Item -LiteralPath $full -Force -ErrorAction Stop
        if ($after.Length -ne $before.length -or $after.LastWriteTimeUtc -ne $before.written) { throw 'file_changed_during_check' }
        $result.ok = $true; $result.handle = $handle; $result.path = $full; $result.organization = $orgs[0]
        return $result
    } catch {
        if ($handle) { $handle.Dispose() }
        $result.reason = $(if ($_.Exception.Message -match '^[a-z_A-Z]+$') { $_.Exception.Message } else { 'verification_failed' })
        return $result
    }
}

# Verifies, launches while the handle is still held, then releases the handle.
function Start-VerifiedVendorProcess {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Vendor, [string]$Arguments = '', [switch]$PassThru, [switch]$RedirectStandardOutput)
    $check = Open-VerifiedVendorExecutable -Path $Path -Vendor $Vendor
    if (-not $check.ok) { return @{ ok = $false; reason = $check.reason } }
    try {
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = $check.path
        $psi.Arguments = $Arguments
        $psi.UseShellExecute = $false
        if ($RedirectStandardOutput) { $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true }
        $process = [Diagnostics.Process]::Start($psi)
        if ($PassThru) { return @{ ok = $true; process = $process; sha256 = $check.sha256; organization = $check.organization } }
        $process.Dispose()
        return @{ ok = $true; sha256 = $check.sha256; organization = $check.organization }
    } catch {
        return @{ ok = $false; reason = 'launch_failed' }
    } finally { $check.handle.Dispose() }
}
