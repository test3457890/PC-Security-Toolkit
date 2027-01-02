@echo off
setlocal
set "PCST_SETUP_SCRIPT=%~f0"
set "PCST_SETUP_ARGS=%*"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command "$source = [IO.File]::ReadAllText($env:PCST_SETUP_SCRIPT); & ([scriptblock]::Create(($source -split '(?m)^# PC Security Toolkit setup\r?$', 2)[1]))"
set "SETUP_EXIT=%ERRORLEVEL%"
if not "%SETUP_EXIT%"=="0" echo %PCST_SETUP_ARGS% | findstr /i /c:"--check-install" /c:"--no-launch" >nul || pause
exit /b %SETUP_EXIT%
# PC Security Toolkit setup
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$argsList = @()
if ($env:PCST_SETUP_ARGS) {
    $argsList = @($env:PCST_SETUP_ARGS -split '\s+' | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() })
}
$checkOnly = ($argsList -contains '--check-install')
$forceUpdate = ($argsList -contains '--update')
$noLaunch = ($argsList -contains '--no-launch')
$unknownArgs = @($argsList | Where-Object { $_ -notin @('--check-install', '--update', '--no-launch') })

$zipUrl = 'https://github.com/test3457890/PC-Security-Toolkit/archive/refs/heads/main.zip'
if ($env:PCST_SOURCE_ZIP_URL) { $zipUrl = $env:PCST_SOURCE_ZIP_URL }

$system = Join-Path $env:SystemRoot 'System32'
$curl = Join-Path $system 'curl.exe'
$tar = Join-Path $system 'tar.exe'

$install = Join-Path $env:LOCALAPPDATA 'PCSecurityToolkit'
if ($env:PCST_INSTALL_ROOT) { $install = [IO.Path]::GetFullPath($env:PCST_INSTALL_ROOT) }
$appDir = Join-Path $install 'app'
$ready = Join-Path $install 'installed.json'

$requiredFiles = @(
    'START HERE Windows.bat',
    'START HERE Owner Mode Windows.bat',
    'Engine\Toolkit Server.ps1',
    'Engine\Guest Policy.ps1',
    'Engine\Guest Dashboard.html',
    'Engine\Live Toolkit.html'
)

function Invoke-Checked($command, $arguments) {
    & $command @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$(Split-Path $command -Leaf) failed (exit code $LASTEXITCODE)."
    }
}

function Test-InstalledApp($rootDir) {
    foreach ($rel in $requiredFiles) {
        $full = Join-Path $rootDir $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "Installed toolkit is missing required file: $rel"
        }
    }
    $serverScript = Join-Path $rootDir 'Engine\Toolkit Server.ps1'
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($serverScript, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors -and $errors.Count -gt 0) {
        throw "Toolkit Server.ps1 has PowerShell syntax errors: $($errors[0].Message)"
    }
}

$lock = $null
$stage = $null
$keepStage = $false
$status = 0

try {
    if ($unknownArgs.Count -gt 0) {
        throw "Unknown setup option(s): $($unknownArgs -join ', '). Supported: --check-install, --update, --no-launch"
    }
    if (-not (Test-Path -LiteralPath $curl -PathType Leaf)) {
        throw 'Windows built-in curl.exe was not found (Windows 10 1803+ or Windows 11 required).'
    }
    if (-not (Test-Path -LiteralPath $tar -PathType Leaf)) {
        throw 'Windows built-in tar.exe was not found (Windows 10 1803+ or Windows 11 required).'
    }

    [IO.Directory]::CreateDirectory($install) | Out-Null
    $lock = [IO.File]::Open((Join-Path $install 'setup.lock'), 'OpenOrCreate', 'ReadWrite', 'None')

    if ($checkOnly) {
        if (-not (Test-Path -LiteralPath $ready -PathType Leaf)) {
            throw "PC Security Toolkit is not installed at: $install"
        }
        Test-InstalledApp $appDir
        Write-Host "OK: PC Security Toolkit install verified at $appDir"
    } else {
        $needsInstall = $forceUpdate -or (-not (Test-Path -LiteralPath $ready -PathType Leaf)) -or (-not (Test-Path -LiteralPath $appDir -PathType Container))
        if ($needsInstall) {
            $stage = Join-Path $install ('setup-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            [IO.Directory]::CreateDirectory($stage) | Out-Null
            $archive = Join-Path $stage 'pcst-main.zip'
            $unpack = Join-Path $stage 'unpacked'
            [IO.Directory]::CreateDirectory($unpack) | Out-Null

            Write-Host 'Downloading PC Security Toolkit from GitHub...'
            Invoke-Checked $curl @(
                '--fail', '--location', '--silent', '--show-error',
                '--retry', '2', '--connect-timeout', '20', '--max-time', '180',
                '--output', $archive, $zipUrl
            )

            $digest = [Security.Cryptography.SHA256]::Create()
            $stream = [IO.File]::OpenRead($archive)
            try {
                $zipSha256 = [BitConverter]::ToString($digest.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
            } finally {
                $stream.Dispose()
                $digest.Dispose()
            }

            Write-Host 'Extracting package...'
            Invoke-Checked $tar @('-xf', $archive, '-C', $unpack)

            $extractedDirs = @(Get-ChildItem -LiteralPath $unpack -Directory)
            if ($extractedDirs.Count -ne 1) {
                throw "Expected one root directory inside archive, found $($extractedDirs.Count)."
            }
            $stagedApp = $extractedDirs[0].FullName
            Test-InstalledApp $stagedApp

            # Preserve user data folders on update: your reports, settings, logs, recovery backups and
            # the big downloads you chose (offline voice, GeoIP, MAC makers, adb tools). Keep in step with
            # Get-InstallDataFolders in Installer\Install Steps.ps1 (a test checks this).
            $preserveDirs = @('Reports', 'Config', 'Logs', 'Backups', 'Tools\Offline Voice', 'Tools\GeoIP', 'Tools\MacVendors', 'Tools\adb', 'Tools\androidqf')
            $backupDir = $null
            if (Test-Path -LiteralPath $appDir -PathType Container) {
                foreach ($sub in $preserveDirs) {
                    $existingSub = Join-Path $appDir $sub
                    if (Test-Path -LiteralPath $existingSub -PathType Container) {
                        $dest = Join-Path $stagedApp $sub
                        New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
                        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
                        Copy-Item -LiteralPath $existingSub -Destination $dest -Recurse -Force
                    }
                }
                $backupDir = Join-Path $stage 'previous-app'
                [IO.Directory]::Move($appDir, $backupDir)
            }

            try {
                [IO.Directory]::Move($stagedApp, $appDir)
                Test-InstalledApp $appDir
            } catch {
                # Put the working version back. It holds your reports, settings and recovery backups.
                $why = $_.Exception.Message
                if (-not $backupDir) { throw }
                $keepStage = $true
                try {
                    if (Test-Path -LiteralPath $appDir) { [IO.Directory]::Move($appDir, (Join-Path $stage 'failed-app')) }
                    [IO.Directory]::Move($backupDir, $appDir)
                    $keepStage = $false
                } catch { throw "$why The previous version is safe in: $backupDir" }
                throw "$why The previous version was put back."
            }

            $meta = @{
                source_url   = $zipUrl
                zip_sha256   = $zipSha256
                installed_at = (Get-Date).ToUniversalTime().ToString('o')
                app_dir      = $appDir
            } | ConvertTo-Json -Depth 3
            [IO.File]::WriteAllText($ready, $meta)
            Write-Host "Installed PC Security Toolkit to $appDir (ZIP SHA-256: $zipSha256)"
        } else {
            Test-InstalledApp $appDir
            Write-Host "PC Security Toolkit is already installed at $appDir"
        }

        if (-not $env:PCST_SKIP_SHORTCUT) {
            $iconPath = Join-Path $appDir 'Engine\pcst-app.ico'
            $programs = [Environment]::GetFolderPath('Programs')
            $desktop = [Environment]::GetFolderPath('Desktop')
            $shell = New-Object -ComObject WScript.Shell
            # Owner Mode starts with no console window: conhost --headless runs PowerShell with no
            # window at all (Windows 10 1809+ / 11); the server shows dialogs and stops by itself
            # when the dashboard closes. Without conhost the visible batch file is used.
            $conhost = Join-Path $system 'conhost.exe'
            $psExe = Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe'
            $serverPs1 = Join-Path $appDir 'Engine\Toolkit Server.ps1'
            foreach ($dir in @($programs, $desktop)) {
                $shortcutPath = Join-Path $dir 'PC Security Toolkit.lnk'
                $shortcut = $shell.CreateShortcut($shortcutPath)
                $shortcut.TargetPath = (Join-Path $appDir 'START HERE Windows.bat')
                $shortcut.WorkingDirectory = $appDir
                $shortcut.Description = 'PC Security Toolkit (Guest Mode - scan-only default)'
                if (Test-Path -LiteralPath $iconPath -PathType Leaf) {
                    $shortcut.IconLocation = "$iconPath,0"
                }
                $shortcut.Save()

                $ownerPath = Join-Path $dir 'PC Security Toolkit (Owner Mode).lnk'
                $owner = $shell.CreateShortcut($ownerPath)
                if (Test-Path -LiteralPath $conhost -PathType Leaf) {
                    $owner.TargetPath = $conhost
                    $owner.Arguments = "--headless `"$psExe`" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$serverPs1`" -Mode Owner -Hidden"
                    $owner.WindowStyle = 7
                } else {
                    $owner.TargetPath = (Join-Path $appDir 'START HERE Owner Mode Windows.bat')
                    $owner.Arguments = ''
                }
                $owner.WorkingDirectory = $appDir
                $owner.Description = 'PC Security Toolkit (Owner Mode - your own PC, no console window)'
                if (Test-Path -LiteralPath $iconPath -PathType Leaf) {
                    $owner.IconLocation = "$iconPath,0"
                }
                $owner.Save()
            }
            Write-Host "Shortcuts ready in Start Menu and Desktop."
        }

        if (-not $noLaunch) {
            $launcher = Join-Path $appDir 'START HERE Windows.bat'
            Write-Host 'Launching PC Security Toolkit (Guest Mode)...'
            Start-Process -FilePath $launcher -WorkingDirectory $appDir
        }
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    [Console]::Error.WriteLine('Setup did not finish. Resolve the error above and run setup again.')
    $status = 1
} finally {
    if ($stage -and -not $keepStage -and (Split-Path -LiteralPath $stage) -eq $install -and (Test-Path -LiteralPath $stage)) {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($lock) { $lock.Dispose() }
}
exit $status
