@echo off
title PC Security Toolkit - Owner Mode
echo ==================================================================
echo   PC Security Toolkit - OWNER MODE (full toolkit with fix buttons)
echo ==================================================================
echo.
echo Owner Mode can change this computer's settings. Every change shows
echo you its script first and only runs after you type RUN.
echo.
echo Use it ONLY on a computer you own (or are responsible for).
echo On a friend's, school or work PC, close this and use
echo "START HERE Windows.bat" instead: it only scans and changes nothing.
echo.
set "PSModulePath="
if not exist "%~dp0Engine\Toolkit Server.ps1" goto missing
if not exist "%~dp0Engine\Guest Policy.ps1" goto missing
if not exist "%~dp0Engine\Live Toolkit.html" goto missing
set "OWNER_OK="
set /p "OWNER_OK=Is this your own computer? Type YES to continue: "
if /i not "%OWNER_OK%"=="YES" goto cancelled
echo Starting... your browser will open by itself. Keep this window open.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Engine\Toolkit Server.ps1" -Mode Owner
pause
exit /b
:cancelled
echo Nothing was started. For a scan-only check, use "START HERE Windows.bat".
pause
exit /b
:missing
echo Owner Mode needs the full toolkit (Engine\Live Toolkit.html is missing).
echo The downloadable preview ZIP is scan-only; get the full toolkit with git clone.
pause
exit /b 1
