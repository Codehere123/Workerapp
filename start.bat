@echo off
title SHA-256d Worker
cd /d "%~dp0"

where py >nul 2>nul
if %ERRORLEVEL%==0 (
    set "PY=py"
) else (
    set "PY=python"
)

%PY% -c "import aiohttp, psutil" >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo Installing aiohttp and psutil...
    %PY% -m pip install -r requirements.txt
    if %ERRORLEVEL% neq 0 (
        echo Failed to install dependencies.
        pause
        exit /b 1
    )
)

if "%COORDINATOR_URL%"=="" (
    set /p COORDINATOR_URL=Coordinator URL [https://sha256-worker-coordinator.onrender.com]: 
)
if "%COORDINATOR_URL%"=="" set "COORDINATOR_URL=https://sha256-worker-coordinator.onrender.com"

if "%WORKER_NAME%"=="" (
    set /p WORKER_NAME=Worker name [worker-1]: 
)
if "%WORKER_NAME%"=="" set "WORKER_NAME=worker-1"

if "%WORKER_TOKEN%"=="" (
    for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "$s=Read-Host 'Worker token (hidden)' -AsSecureString; $p=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); try{[Runtime.InteropServices.Marshal]::PtrToStringAuto($p)}finally{[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p)}"`) do set "WORKER_TOKEN=%%T"
)

echo.
%PY% worker.py
echo.
pause
