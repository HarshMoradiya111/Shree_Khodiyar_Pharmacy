@echo off
setlocal
title Shree Khodiyar Medical Pharma
echo.
echo   ==========================================
echo       SHREE KHODIYAR
echo        MEDICAL PHARMA
echo           [ S K M ]
echo   ==========================================
echo.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start_Pharmacy.ps1"
set "START_EXIT=%ERRORLEVEL%"
if not "%START_EXIT%"=="0" pause
exit /b %START_EXIT%
