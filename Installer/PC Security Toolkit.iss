; PC Security Toolkit - Inno Setup 6 script (Master Build Plan, Phase 0).
; Build:  ISCC.exe /DAppVersion=1.0.0 "Installer\PC Security Toolkit.iss"
; Output: Installer\Output\PC Security Toolkit Setup.exe
;
; Installs per-machine to Program Files (admin), so malware running as you cannot edit the
; program. Install Steps.ps1 then makes only the data folders writable.

#ifndef AppVersion
  #define AppVersion "0.0.0-dev"
#endif
#ifndef Signed
  #define Signed "0"
#endif

[Setup]
AppId={{6F1C2B4E-8C1D-4E7B-9A55-2D0B7C3E91A4}
AppName=PC Security Toolkit
AppVersion={#AppVersion}
AppPublisher=PC Security Toolkit
AppPublisherURL=https://github.com/test3457890/PC-Security-Toolkit
DefaultDirName={autopf}\PC Security Toolkit
DefaultGroupName=PC Security Toolkit
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=PC Security Toolkit Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=PC Security Toolkit
SetupLogging=yes

[Files]
; Everything the launchers need. Never: your data, downloads, git, tests, build output.
Source: "..\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion; \
  Excludes: "\.git,\.git\*,\.github,\.github\*,\.claude,\.claude\*,\Reports,\Reports\*,\Logs,\Logs\*,\Config,\Config\*,\Backups,\Backups\*,\Dist,\Dist\*,\Tests,\Tests\*,\Installer\Output,\Installer\Output\*,\Tools\GeoIP,\Tools\GeoIP\*,\Tools\MacVendors,\Tools\MacVendors\*,\Tools\Offline Voice,\Tools\Offline Voice\*,\Tools\adb,\Tools\adb\*,\Tools\androidqf,\Tools\androidqf\*,\Tools\HitmanPro*.exe,\Tools\Install offline voice.ps1,__pycache__,*.pyc,Thumbs.db,desktop.ini,.DS_Store,*.docx"

[Icons]
Name: "{group}\Start Here"; Filename: "{app}\START HERE Windows.bat"; WorkingDir: "{app}"
Name: "{group}\Watch Mode"; Filename: "{app}\WATCH MODE Windows.bat"; WorkingDir: "{app}"
Name: "{group}\Network Rescue"; Filename: "{app}\NETWORK RESCUE Windows.bat"; WorkingDir: "{app}"
Name: "{group}\Recovery Mode"; Filename: "{app}\RECOVERY MODE Windows.bat"; WorkingDir: "{app}"
Name: "{group}\Check for updates"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Engine\Update Check.ps1"""; WorkingDir: "{app}"
Name: "{group}\Uninstall PC Security Toolkit"; Filename: "{uninstallexe}"

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\Installer\Install Steps.ps1"" -AppDir ""{app}"" -Version ""{#AppVersion}""{#Signed == "1" ? " -Signed" : ""}"; \
  StatusMsg: "Finishing setup..."; Flags: runhidden waituntilterminated
Filename: "{app}\START HERE Windows.bat"; Description: "Open PC Security Toolkit now"; \
  Flags: postinstall nowait skipifsilent shellexec unchecked

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Tools\GeoIP"
Type: filesandordirs; Name: "{app}\Tools\MacVendors"
Type: filesandordirs; Name: "{app}\Tools\Offline Voice"
Type: filesandordirs; Name: "{app}\Tools\adb"
Type: filesandordirs; Name: "{app}\Tools\androidqf"
Type: files; Name: "{app}\Installer\install.json"
Type: dirifempty; Name: "{app}"

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  Extra: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    Extra := '';
    if not UninstallSilent then
      if MsgBox('Remove my settings and logs too?' + #13#10 + #13#10 +
                'No (recommended): your reports, settings and backups are kept in' + #13#10 +
                ExpandConstant('{localappdata}') + '\PC Security Toolkit\Kept after uninstall' + #13#10 + #13#10 +
                'Yes: they are deleted, together with ' + ExpandConstant('{localappdata}') + '\PC Security Toolkit.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        Extra := ' -RemoveUserData';
    Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
         '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\Installer\Uninstall Steps.ps1') +
         '" -AppDir "' + ExpandConstant('{app}') + '" -KeepTo "' + ExpandConstant('{localappdata}\PC Security Toolkit') + '"' + Extra,
         '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;
