# SHA-256d Worker (Lightweight Pure-Python Edition)

Lightweight, owner-controlled distributed SHA-256d worker. No C++ compiler, no heavy GUI, and no unsigned `.exe` required.

```text
sha256_worker_app/
├── worker.py        # ConnectionManager, TaskExecutor, ResourceMonitor, LocalStateStore
├── miner.py         # Pure Python hashlib SHA-256d engine (runs ONLY when assigned)
├── config.json      # Local settings & hard CPU/RAM/temp limits (no secrets)
├── setup.bat        # One-time Windows setup (installs Python 3.12 if missing + deps + auto-start)
├── start.bat        # Optional manual foreground launcher
├── control.bat      # Interactive local owner control menu
├── requirements.txt # aiohttp, psutil
└── README.md
```

## One-Time Setup on Any Windows PC

1. In the Coordinator Admin Dashboard → **Workers** → **Add Worker**, create a worker and copy its one-time token.
2. Copy this clean folder to the authorized worker PC and double-click **`setup.bat`**.
3. Enter the Coordinator URL, Worker Name, and Worker Token **once** (saved privately in `data\credentials.env`, restricted to your Windows user account).
4. `setup.bat` verifies authentication against the coordinator and registers optional silent auto-startup on Windows logon (`SHA256dWorkerService` using official signed `pythonw.exe`).

## Local Owner Controls (Server Cannot Override)

Double-click **`control.bat`**, or run inside this folder:

```powershell
py worker.py --status
py worker.py --pause
py worker.py --resume
py worker.py --stop
py worker.py --set-limits --max-cpu 60 --max-threads 2 --max-ram 85 --max-temp 80
py worker.py --disable-startup
```

- **Hard limits:** Local CPU, thread, RAM, and temperature limits in `config.json` can never be overridden by the coordinator.
- **Stop / Pause override:** If the PC owner runs `--stop` or `--pause`, remote `START_JOB` / `RESUME_JOB` commands are rejected until the owner runs `--resume`.
- **Zero idle mining:** `miner.py` runs as a separate subprocess only while a valid task is assigned and terminates completely when idle.
- **Reliable recovery:** Checkpoints, failed submissions, and pending command acknowledgements persist atomically in `data\worker.db` (SQLite WAL).

## Setup Utility Commands

- `setup.bat reset` — replace saved URL / worker name / token.
- `setup.bat uninstall` — stop the background worker and remove Windows auto-startup.

## Ubuntu / Linux

```bash
python3 -m pip install -r requirements.txt
export COORDINATOR_URL="https://YOUR-SERVICE.onrender.com"
export WORKER_NAME="worker-1"
export WORKER_TOKEN="YOUR_ONE_TIME_TOKEN"
python3 worker.py
```

## Authorized Use Only

Only install and run this worker on computers whose owners have explicitly authorized participation. Never commit or share `data\credentials.env`, `data\worker.db`, or `logs\`.
