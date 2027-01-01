@echo off
setlocal EnableExtensions
title SHA-256d Worker - One-Time Setup
cd /d "%~dp0"

set "APP_DIR=%CD%"
set "TASK_NAME=SHA256dWorkerService"
set "CRED_FILE=%APP_DIR%\data\credentials.env"

:: Allow "setup.bat uninstall" to stop and remove auto-startup cleanly.
if /I "%~1"=="uninstall" goto do_uninstall

echo ============================================================
echo   SHA-256d Worker - Complete One-Time Setup
echo ============================================================
echo   Folder: %APP_DIR%
echo.

:: 1. Detect Python 3.10+ (ignores empty Windows Store python stub)
set "PY="
call :find_python
if defined PY goto have_python

echo [1/5] Python 3.10+ not found. Installing official Python 3.12...
where winget >nul 2>nul
if errorlevel 1 goto download_python
winget install -e --id Python.Python.3.12 --scope user --accept-source-agreements --accept-package-agreements
goto refresh_path

:download_python
echo Downloading official Python 3.12.8 installer from python.org...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe' -OutFile ($env:TEMP + '\python-3.12.8-amd64.exe')"
if not exist "%TEMP%\python-3.12.8-amd64.exe" (
    echo ERROR: Could not download Python installer. Check internet and retry.
    pause
    exit /b 1
)
"%TEMP%\python-3.12.8-amd64.exe" /quiet InstallAllUsers=0 PrependPath=1 Include_test=0
del /f /q "%TEMP%\python-3.12.8-amd64.exe" >nul 2>nul

:refresh_path
powershell -NoProfile -Command "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')" > "%TEMP%\sha256_path.txt"
set /p "PATH="<"%TEMP%\sha256_path.txt"
del /f /q "%TEMP%\sha256_path.txt" >nul 2>nul
call :find_python
if not defined PY (
    echo ERROR: Python installation did not finish cleanly. Restart this window and run setup.bat again.
    pause
    exit /b 1
)

:have_python
echo [1/5] Using Python: %PY%

:: 2. Install Python dependencies (aiohttp, psutil)
echo [2/5] Checking dependencies (aiohttp, psutil)...
"%PY%" -c "import aiohttp, psutil" >nul 2>nul
if not errorlevel 1 goto deps_ready
"%PY%" -m pip install -r "%APP_DIR%\requirements.txt"
if errorlevel 1 (
    echo ERROR: Failed to install Python dependencies.
    pause
    exit /b 1
)

:deps_ready
echo       Dependencies ready.

:: 3. Ask for credentials ONCE (or when "setup.bat reset" is passed)
if /I "%~1"=="reset" del /f /q "%CRED_FILE%" >nul 2>nul
if not exist "%APP_DIR%\data" mkdir "%APP_DIR%\data"
if not exist "%APP_DIR%\logs" mkdir "%APP_DIR%\logs"

if exist "%CRED_FILE%" goto have_creds

echo.
echo [3/5] Enter your worker credentials ONCE - saved privately in data\credentials.env
set "C_URL="
set /p "C_URL=      Coordinator URL [https://sha256-worker-coordinator.onrender.com]: "
if not defined C_URL set "C_URL=https://sha256-worker-coordinator.onrender.com"

set "W_NAME="
set /p "W_NAME=      Worker name [worker-1]: "
if not defined W_NAME set "W_NAME=worker-1"

set "CRED_SCRIPT=$u=$env:C_URL.Trim().TrimEnd('/'); $n=$env:W_NAME.Trim(); $s=Read-Host '      Worker token (shown once in Admin Dashboard -> Workers, hidden)' -AsSecureString; $p=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); try{$t=[Runtime.InteropServices.Marshal]::PtrToStringAuto($p).Trim().Trim([char]34,[char]39)}finally{[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p)}; if(-not $t){Write-Host 'ERROR: Token cannot be empty.' -ForegroundColor Red; exit 1}; $nl=[Environment]::NewLine; [IO.File]::WriteAllText($env:CRED_FILE, 'COORDINATOR_URL='+$u+$nl+'WORKER_NAME='+$n+$nl+'WORKER_TOKEN='+$t+$nl, [Text.UTF8Encoding]::new($false)); & icacls.exe $env:CRED_FILE /inheritance:r /grant:r ($env:USERNAME+':(R,W)') | Out-Null"
powershell -NoProfile -ExecutionPolicy Bypass -Command "%CRED_SCRIPT%"
if errorlevel 1 (
    pause
    exit /b 1
)
echo       Saved credentials for this PC (restricted to %USERNAME%).
goto test_auth

:have_creds
echo [3/5] Using existing saved credentials in data\credentials.env.
echo       Run "setup.bat reset" anytime to change URL, name, or token.

:test_auth
:: 4. Verify connection and token BEFORE registering background task
echo [4/5] Testing connection and token with coordinator...
"%PY%" -c "import json, urllib.request, urllib.error, pathlib; env={}; [env.setdefault(k.strip(),v.strip()) for l in pathlib.Path(r'%CRED_FILE%').read_text(encoding='utf-8-sig').splitlines() if '=' in l and not l.strip().startswith('#') for k,v in [l.split('=',1)]]; url=env['COORDINATOR_URL'].rstrip('/')+'/api/heartbeat'; req=urllib.request.Request(url, data=json.dumps({'worker':env['WORKER_NAME'],'state':'CONNECTING'}).encode(), headers={'Content-Type':'application/json','X-Worker-Token':env['WORKER_TOKEN']}, method='POST'); urllib.request.urlopen(req, timeout=60).read(); print('      SUCCESS: Connected and authenticated as ' + env['WORKER_NAME'] + '!')"
if not errorlevel 1 goto register_task

echo.
echo ERROR: Could not authenticate with the coordinator.
echo        Double-check Worker Name and Token in Admin Dashboard - Workers.
echo        Run "setup.bat reset" to re-enter your credentials.
pause
exit /b 1

:register_task
:: Measure quick one-time single-core SHA-256d speed and save data\bench.json (shown in Resource Monitor).
echo       Measuring one-time PC hash speed benchmark...
"%PY%" -c "import hashlib, json, pathlib, struct, time; prefix=bytes(76); mid=hashlib.sha256(prefix); sha=hashlib.sha256; pack=struct.Struct('<I').pack; n=100000; t0=time.perf_counter(); [sha(h.digest()).digest() for i in range(n) for h in (mid.copy(),) if not h.update(pack(i))]; el=time.perf_counter()-t0; rate=round(n/el,2); p=pathlib.Path(r'%APP_DIR%\data\bench.json'); p.parent.mkdir(parents=True,exist_ok=True); p.write_text(json.dumps({'bench_hashrate_hps':rate,'hashes':n,'seconds':round(el,4),'ts':time.time()},indent=2)+'\n',encoding='utf-8'); print(f'      PC benchmark: {rate:,.0f} H/s (single core, cached in data\\bench.json)')"

:: 5. Register silent auto-startup on Windows logon (official signed pythonw.exe)
echo [5/5] Enabling automatic background startup and starting worker now...
set "PYW="
"%PY%" -c "import pathlib, sys; p=pathlib.Path(sys.executable); w=p.with_name('pythonw.exe'); print(w if w.is_file() else p)" > "%TEMP%\sha256_pyw.txt"
set /p "PYW="<"%TEMP%\sha256_pyw.txt"
del /f /q "%TEMP%\sha256_pyw.txt" >nul 2>nul

set "TASK_SCRIPT=Stop-ScheduledTask -TaskName $env:TASK_NAME -ErrorAction SilentlyContinue; $arg = [char]34 + $env:APP_DIR + '\worker.py' + [char]34; $a = New-ScheduledTaskAction -Execute $env:PYW -Argument $arg -WorkingDirectory $env:APP_DIR; $t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0); Register-ScheduledTask -TaskName $env:TASK_NAME -Action $a -Trigger $t -Settings $s -Description 'SHA-256d worker (auto-start, reconnects automatically)' -Force | Out-Null; Start-ScheduledTask -TaskName $env:TASK_NAME"
powershell -NoProfile -ExecutionPolicy Bypass -Command "%TASK_SCRIPT%"
if errorlevel 1 (
    echo ERROR: Failed to register Windows startup task.
    pause
    exit /b 1
)

timeout /t 3 /nobreak >nul
echo.
echo ============================================================
echo   DONE! Worker is running in the background and will
echo   auto-start and reconnect every time this PC turns on.
echo ============================================================
echo   View logs : type "%APP_DIR%\logs\worker.log"
echo   Controls  : control.bat
echo   Change key: setup.bat reset
echo   Remove    : setup.bat uninstall
echo.
pause
exit /b 0

:do_uninstall
echo Removing automatic startup task "%TASK_NAME%"...
powershell -NoProfile -Command "Stop-ScheduledTask -TaskName '%TASK_NAME%' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '%TASK_NAME%' -Confirm:$false -ErrorAction SilentlyContinue"
echo Done. Background worker stopped and removed from startup.
pause
exit /b 0

:find_python
set "PY="
for /f "usebackq delims=" %%I in (`where py 2^>nul`) do (
    "%%~I" -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
    if not errorlevel 1 (
        "%%~I" -3 -c "import sys; print(sys.executable)" > "%TEMP%\sha256_py.txt"
        set /p "PY="<"%TEMP%\sha256_py.txt"
        del /f /q "%TEMP%\sha256_py.txt" >nul 2>nul
        if defined PY exit /b 0
    )
)
for /f "usebackq delims=" %%I in (`where python 2^>nul`) do (
    "%%~I" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
    if not errorlevel 1 (
        set "PY=%%~I"
        exit /b 0
    )
)
for %%D in ("%LOCALAPPDATA%\Programs\Python\Python312\python.exe" "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" "C:\Program Files\Python312\python.exe" "C:\Program Files\Python314\python.exe") do (
    if exist "%%~D" (
        "%%~D" -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
        if not errorlevel 1 (
            set "PY=%%~D"
            exit /b 0
        )
    )
)
exit /b 0
