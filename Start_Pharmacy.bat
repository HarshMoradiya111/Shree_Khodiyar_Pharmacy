@echo off
cd /d "%~dp0"

set "NODE_BIN="
if exist "%~dp0runtime\node.exe" (
  set "NODE_BIN=%~dp0runtime\node.exe"
) else (
  for /f "delims=" %%i in ('where node 2^>nul') do set "NODE_BIN=%%i"
)

if "%NODE_BIN%"=="" (
  echo First-time setup: downloading portable Node.js runtime...
  if not exist "%~dp0runtime" mkdir "%~dp0runtime"
  powershell -NoProfile -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri 'https://nodejs.org/dist/v24.19.0/win-x64/node.exe' -OutFile '%~dp0runtime\node.exe'"
  set "NODE_BIN=%~dp0runtime\node.exe"
)

powershell -NoProfile -Command "if (-not (Get-NetTCPConnection -LocalPort 3000 -ErrorAction SilentlyContinue)) { Start-Process -FilePath '%NODE_BIN%' -ArgumentList 'src/server.js' -WindowStyle Hidden }"
timeout /t 2 /nobreak >nul

if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" (
  start "" "%ProgramFiles%\Google\Chrome\Application\chrome.exe" --app=http://localhost:3000
) else if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" (
  start "" "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" --app=http://localhost:3000
) else (
  start "" http://localhost:3000
)
