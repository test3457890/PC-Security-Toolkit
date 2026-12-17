@echo off
title PC Security Toolkit - Watch Mode
set "PSModulePath="
set "ENGINE=%~dp0Engine"
:menu
echo.
echo  ======================= WATCH MODE =======================
echo   Watches THIS PC while you use it. Read-only. Never blocks,
echo   deletes or uploads anything. Only use it on your own PC.
echo.
echo    1. Start Watch Mode      (shield icon appears near the clock)
echo    2. Who is my PC talking to, and is anyone watching my traffic?   (one look)
echo    3. Start Watch Mode every time I sign in
echo    4. Stop starting at sign-in
echo    5. Get country / network-owner data      (free, about 1 minute)
echo    6. Open the Watch Mode log folder
echo    7. Label this network: Home, School, Work or Public
echo    8. Devices on my home network            (Home networks only)
echo    9. Get device-maker names                (free, about 1 minute)
echo.
echo    Q. Quit
echo  ==========================================================
set "choice="
set /p "choice=  Choice: "
if /i "%choice%"=="1" start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%ENGINE%\Watch Mode.ps1" & goto menu
if /i "%choice%"=="2" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Watch Mode.ps1" -Once & goto menu
if /i "%choice%"=="3" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Watch Mode.ps1" -Install & goto menu
if /i "%choice%"=="4" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Watch Mode.ps1" -Uninstall & goto menu
if /i "%choice%"=="5" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Tools\Get GeoIP Data.ps1" & goto menu
if /i "%choice%"=="6" if not exist "%~dp0Reports\Watch Mode" mkdir "%~dp0Reports\Watch Mode"
if /i "%choice%"=="6" start "" explorer.exe "%~dp0Reports\Watch Mode" & goto menu
if /i "%choice%"=="7" goto label
if /i "%choice%"=="8" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Home Network.ps1" -Scan & pause & goto menu
if /i "%choice%"=="9" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Tools\Get MAC Vendor Data.ps1" & pause & goto menu
if /i "%choice%"=="q" exit /b 0
goto menu
:label
echo.
echo    Home   = your own home network (allows home-only checks later)
echo    School / Work = protect this PC only
echo    Public = cafes, hotels, airports (the safe default)
set "lab="
set /p "lab=  Label (Home, School, Work, Public): "
if /i "%lab%"=="Home"   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Watch Mode.ps1" -Label Home & goto menu
if /i "%lab%"=="School" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Watch Mode.ps1" -Label School & goto menu
if /i "%lab%"=="Work"   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Watch Mode.ps1" -Label Work & goto menu
if /i "%lab%"=="Public" powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%\Watch Mode.ps1" -Label Public & goto menu
echo    Not changed.
goto menu
