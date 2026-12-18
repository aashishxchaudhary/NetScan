@echo off
rem Runs NetScan inside its own virtual environment (no activation needed).
rem   run.bat --demo
rem   run.bat -t 192.168.1.0/24
setlocal
set "DIR=%~dp0"
set "PYTHONUTF8=1"

if not exist "%DIR%.venv\Scripts\python.exe" (
    echo [*] First run - setting things up ...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%DIR%setup.ps1" -Yes
    if errorlevel 1 exit /b 1
    echo.
)

"%DIR%.venv\Scripts\python.exe" "%DIR%netscan.py" %*
exit /b %ERRORLEVEL%
