@echo off
title PC Security Toolkit - Network Rescue
set "PSModulePath="
set "ENGINE=%~dp0Engine"
:menu
echo.
echo  ==================== NETWORK RESCUE ====================
echo   For a PC with no Wi-Fi or no internet. Works offline.
echo.
echo   On THIS PC:
echo    1. Diagnose      find out what is wrong (read-only)
echo    2. Check         test Wi-Fi, DNS and HTTPS (read-only)
echo    3. Fix           put disabled network services back (asks first)
echo    4. Tweak audit   was a debloat/tweak tool used? (read-only)
echo    5. Collect       save everything to this USB for a helper or AI (read-only)
echo.
echo   Two-PC Rescue Link (one Ethernet cable between the PCs):
echo    6. Open link     run on the BROKEN PC
echo    7. Close link    run on the BROKEN PC when finished
echo    8. Helper        run on the WORKING PC
echo    9. Helper close  run on the WORKING PC when finished
echo.
echo    Q. Quit
echo  =========================================================
set "choice="
set /p "choice=  Choice: "
if /i "%choice%"=="1" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Network Rescue.ps1" -Mode Diagnose & goto menu
if /i "%choice%"=="2" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Network Rescue.ps1" -Mode Check & goto menu
if /i "%choice%"=="3" call :admin "Network Rescue.ps1" "-Mode Fix" & goto menu
if /i "%choice%"=="4" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Tweak Tool Audit.ps1" & goto menu
if /i "%choice%"=="5" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Rescue Link.ps1" -Role Collect & goto menu
if /i "%choice%"=="6" call :admin "Rescue Link.ps1" "-Role Target" & goto menu
if /i "%choice%"=="7" call :admin "Rescue Link.ps1" "-Role Undo" & goto menu
if /i "%choice%"=="8" call :admin "Rescue Link.ps1" "-Role Helper" & goto menu
if /i "%choice%"=="9" call :admin "Rescue Link.ps1" "-Role HelperUndo" & goto menu
if /i "%choice%"=="q" exit /b 0
goto menu

:admin
echo  Opening an administrator window. Click Yes on the Windows prompt.
powershell.exe -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%ENGINE%\%~1\" %~2'"
exit /b 0
