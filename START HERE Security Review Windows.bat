@echo off
title PC Security Toolkit - Owner Security Review
echo Windows Owner Security Review. Use only on a computer you own and control.
echo Scheduled actions are optional and visible in Windows Task Scheduler.
powershell.exe -NoProfile -File "%~dp0Engine\Owner Security Review.ps1"
pause
