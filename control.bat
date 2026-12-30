@echo off
setlocal EnableExtensions
title SHA-256d Worker - Local Owner Controls
cd /d "%~dp0"

where py >nul 2>nul
if %ERRORLEVEL%==0 (set "PY=py") else (set "PY=python")

:menu
cls
echo ============================================================
echo   SHA-256d Worker - Local Owner Controls
echo ============================================================
echo   [1] View Current Status
echo   [2] Pause Mining (local override)
echo   [3] Resume Mining
echo   [4] Stop Mining (keep worker online and idle)
echo   [5] Change Local Resource Limits
echo   [6] Disable Automatic Startup
echo   [7] Stop Background Worker App (go OFFLINE now)
echo   [0] Exit
echo.
set /p "CHOICE=Choose an option: "

if "%CHOICE%"=="1" ("%PY%" worker.py --status & pause & goto menu)
if "%CHOICE%"=="2" ("%PY%" worker.py --pause & pause & goto menu)
if "%CHOICE%"=="3" ("%PY%" worker.py --resume & pause & goto menu)
if "%CHOICE%"=="4" ("%PY%" worker.py --stop & pause & goto menu)
if "%CHOICE%"=="5" (
    set /p "MCPU=Max CPU percent (5-100): "
    set /p "MTHR=Max threads: "
    set /p "MRAM=Max RAM percent (50-99): "
    set /p "MTMP=Max Temp C (45-105): "
    "%PY%" worker.py --set-limits --max-cpu %MCPU% --max-threads %MTHR% --max-ram %MRAM% --max-temp %MTMP%
    pause
    goto menu
)
if "%CHOICE%"=="6" ("%PY%" worker.py --disable-startup & pause & goto menu)
if "%CHOICE%"=="7" (
    powershell -NoProfile -Command "Stop-ScheduledTask -TaskName 'SHA256dWorkerService' -ErrorAction SilentlyContinue"
    echo Background worker stopped. Coordinator will mark it OFFLINE automatically.
    pause
    goto menu
)
if "%CHOICE%"=="0" exit /b 0
goto menu
