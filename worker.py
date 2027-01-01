"""Lightweight pure-Python SHA-256d distributed worker.

Organized into four clear components:
  1. LocalStateStore   - Atomic SQLite WAL store (checkpoints, failed submissions, pending acks, owner controls)
  2. ResourceMonitor   - Lightweight cached psutil metrics + hard local CPU/RAM/temp ceilings
  3. TaskExecutor      - Subprocess lifecycle for miner.py (stopped completely when idle)
  4. ConnectionManager - Event-driven SSE + heartbeat + backoff + retry queues

Local owner controls (coordinator cannot override local stop/pause or local limits):
  py worker.py --status
  py worker.py --pause
  py worker.py --resume
  py worker.py --stop
  py worker.py --set-limits --max-cpu 60 --max-threads 2 --max-ram 85 --max-temp 80
  py worker.py --install-startup
  py worker.py --remove-startup
"""
from __future__ import annotations

import asyncio
import json
import logging
import multiprocessing
import os
import platform
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import aiohttp

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None

from miner import MAX_UINT32, expected_target_from_bits

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "data"
LOGS_DIR = APP_DIR / "logs"
CONFIG_PATH = APP_DIR / "config.json"
CRED_PATH = DATA_DIR / "credentials.env"
TASK_NAME = "SHA256dWorkerService"

ALLOWED_COMMANDS = frozenset({
    "START_JOB", "STOP_JOB", "PAUSE_JOB", "RESUME_JOB",
    "UPDATE_JOB", "GET_STATUS", "GET_PROGRESS", "SET_CPU_LIMIT",
})
WIN_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


# ---------------------------------------------------------------------------
# Helpers: Logging, Config, Credentials, Single-Instance Lock, Auto-Startup
# ---------------------------------------------------------------------------
def setup_logger(worker_name: str, level: str = "INFO") -> logging.Logger:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("sha256d-worker")
    log.setLevel(getattr(logging, level.upper(), logging.INFO))
    log.handlers.clear()
    log.propagate = False
    fmt = logging.Formatter(f"%(asctime)s [%(levelname)s] [{worker_name}] %(message)s", "%Y-%m-%d %H:%M:%S")
    fh = RotatingFileHandler(LOGS_DIR / "worker.log", maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
    fh.setFormatter(fmt)
    log.addHandler(fh)
    if sys.stderr is not None:
        ch = logging.StreamHandler()
        ch.setFormatter(fmt)
        log.addHandler(ch)
    return log


def load_config() -> dict[str, Any]:
    if not CONFIG_PATH.is_file():
        return {}
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"ERROR: Invalid config.json: {exc}") from exc


def save_config(cfg: dict[str, Any]) -> None:
    tmp = CONFIG_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(cfg, indent=4) + "\n", encoding="utf-8")
    os.replace(tmp, CONFIG_PATH)


def load_env_file(path: Path) -> None:
    if not path.is_file():
        return
    try:
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except OSError:
        pass


class InstanceLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh: Any = None

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "a+", encoding="utf-8")
        try:
            if sys.platform == "win32":
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._fh.seek(0); self._fh.truncate(); self._fh.write(str(os.getpid())); self._fh.flush()
            return True
        except OSError:
            self._fh.close(); self._fh = None
            return False

    def release(self) -> None:
        if not self._fh:
            return
        try:
            if sys.platform == "win32":
                import msvcrt
                self._fh.seek(0); msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            self._fh.close()
        except OSError:
            pass
        self._fh = None


def _is_startup_enabled() -> bool:
    if sys.platform != "win32":
        return False
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"if (Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue) {{ 'YES' }} else {{ 'NO' }}"],
            capture_output=True, text=True, timeout=5, creationflags=WIN_NO_WINDOW,
        )
        return res.stdout.strip() == "YES"
    except Exception:
        return False


def install_windows_startup() -> int:
    if sys.platform != "win32":
        print("Auto-startup flag is for Windows. On Linux use systemd.")
        return 1
    import getpass
    confirm = input(f"Enable automatic background startup for '{TASK_NAME}' at Windows logon? (y/N): ").strip().lower()
    if confirm not in ("y", "yes"):
        print("Cancelled.")
        return 0
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not CRED_PATH.is_file():
        url = input("Coordinator URL (e.g. https://sha256-worker-coordinator.onrender.com): ").strip().rstrip("/")
        name = input("Worker name (e.g. worker-1): ").strip()
        token = getpass.getpass("Worker token (hidden): ").strip()
        CRED_PATH.write_text(f"COORDINATOR_URL={url}\nWORKER_NAME={name}\nWORKER_TOKEN={token}\n", encoding="utf-8")
        subprocess.run(["icacls", str(CRED_PATH), "/inheritance:r", "/grant:r", f"{os.environ.get('USERNAME', '')}:(R,W)"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    py_exe = shutil.which("pythonw.exe") or sys.executable
    if py_exe.lower().endswith("python.exe"):
        cand = Path(py_exe).with_name("pythonw.exe")
        if cand.is_file():
            py_exe = str(cand)
    env = os.environ.copy()
    env.update({"TASK_NAME": TASK_NAME, "APP_DIR": str(APP_DIR), "PYW": py_exe})
    ps_script = (
        "$arg = [char]34 + $env:APP_DIR + '\\worker.py' + [char]34; "
        "$a = New-ScheduledTaskAction -Execute $env:PYW -Argument $arg -WorkingDirectory $env:APP_DIR; "
        "$t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME; "
        "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable "
        "-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Seconds 0); "
        "Register-ScheduledTask -TaskName $env:TASK_NAME -Action $a -Trigger $t -Settings $s "
        "-Description 'SHA-256d worker (opt-in)' -Force | Out-Null; "
        "Start-ScheduledTask -TaskName $env:TASK_NAME"
    )
    res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], env=env)
    if res.returncode == 0:
        print(f"Installed & started '{TASK_NAME}'. To remove: py worker.py --remove-startup")
    return res.returncode


def remove_windows_startup() -> int:
    if sys.platform != "win32":
        return 1
    env = os.environ.copy()
    env["TASK_NAME"] = TASK_NAME
    subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "Stop-ScheduledTask -TaskName $env:TASK_NAME -ErrorAction SilentlyContinue; "
         "Unregister-ScheduledTask -TaskName $env:TASK_NAME -Confirm:$false -ErrorAction SilentlyContinue"],
        env=env,
    )
    print(f"Removed '{TASK_NAME}' from Windows Task Scheduler.")
    return 0


# ---------------------------------------------------------------------------
# 1. LocalStateStore (SQLite WAL: checkpoints, submissions, acks, owner state)
# ---------------------------------------------------------------------------
class LocalStateStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), timeout=15, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS checkpoint (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    worker_id TEXT NOT NULL, job_id INTEGER NOT NULL, task_id TEXT NOT NULL,
                    job_token TEXT NOT NULL, job_ref TEXT NOT NULL, extranonce2 TEXT,
                    start_nonce INTEGER NOT NULL, end_nonce INTEGER NOT NULL,
                    next_nonce INTEGER NOT NULL, hashes_checked INTEGER NOT NULL,
                    status TEXT NOT NULL, updated_at REAL NOT NULL
                )
            """)
            self._conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS pending_submissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id INTEGER NOT NULL, task_id TEXT NOT NULL, job_token TEXT NOT NULL,
                    nonce INTEGER NOT NULL, hash TEXT NOT NULL, target TEXT NOT NULL,
                    attempts INTEGER NOT NULL, time_seconds REAL NOT NULL, hashrate REAL NOT NULL,
                    is_block INTEGER NOT NULL, status TEXT NOT NULL,
                    retry_count INTEGER NOT NULL DEFAULT 0, last_error TEXT,
                    created_at REAL NOT NULL, updated_at REAL NOT NULL
                )
            """)
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS pending_acks (
                    command_id INTEGER PRIMARY KEY,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
            """)
            self._conn.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def get_worker_id(self, configured: str) -> str:
        if configured:
            self.set_meta("worker_id", configured)
            return configured
        existing = self.get_meta("worker_id")
        if existing:
            return existing
        wid = f"wid-{uuid.uuid4().hex[:12]}"
        self.set_meta("worker_id", wid)
        return wid

    def get_owner_control(self) -> str:
        """running | paused | stopped (local owner decision; server cannot override)."""
        val = self.get_meta("owner_control", "running")
        return val if val in ("running", "paused", "stopped") else "running"

    def set_owner_control(self, mode: str) -> None:
        if mode not in ("running", "paused", "stopped"):
            return
        self.set_meta("owner_control", mode)
        self.set_meta("control_updated_at", str(time.time()))

    def save_checkpoint(self, worker_id: str, job: dict[str, Any], next_nonce: int, hashes: int, status: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """INSERT INTO checkpoint VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                     worker_id=excluded.worker_id, job_id=excluded.job_id, task_id=excluded.task_id,
                     job_token=excluded.job_token, job_ref=excluded.job_ref, extranonce2=excluded.extranonce2,
                     start_nonce=excluded.start_nonce, end_nonce=excluded.end_nonce,
                     next_nonce=excluded.next_nonce, hashes_checked=excluded.hashes_checked,
                     status=excluded.status, updated_at=excluded.updated_at""",
                (
                    worker_id, int(job["job_id"]), str(job["task_id"]), str(job["job_token"]),
                    json.dumps(job, separators=(",", ":")), job.get("extranonce2"),
                    int(job["start"]), int(job["end"]), int(next_nonce), int(hashes), status, time.time(),
                ),
            )

    def update_checkpoint(self, next_nonce: int, hashes: int, status: str | None = None) -> None:
        with self._lock, self._conn:
            if status:
                self._conn.execute(
                    "UPDATE checkpoint SET next_nonce=?, hashes_checked=?, status=?, updated_at=? WHERE id=1",
                    (int(next_nonce), int(hashes), status, time.time()),
                )
            else:
                self._conn.execute(
                    "UPDATE checkpoint SET next_nonce=?, hashes_checked=?, updated_at=? WHERE id=1",
                    (int(next_nonce), int(hashes), time.time()),
                )

    def load_checkpoint(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM checkpoint WHERE id=1").fetchone()
            if not row:
                return None
            try:
                ref = json.loads(row["job_ref"])
            except json.JSONDecodeError:
                self.clear_checkpoint()
                return None
            return {**dict(row), "job_ref": ref}

    def clear_checkpoint(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM checkpoint WHERE id=1")

    # Bug #4 fix: persist submissions until definitively accepted/rejected by server
    def save_submission(self, payload: dict[str, Any]) -> int:
        now = time.time()
        with self._lock, self._conn:
            cur = self._conn.execute(
                """INSERT INTO pending_submissions
                   (job_id, task_id, job_token, nonce, hash, target, attempts, time_seconds, hashrate, is_block, status, retry_count, last_error, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,0,NULL,?,?)""",
                (
                    int(payload["job_id"]), str(payload["task_id"]), str(payload["job_token"]),
                    int(payload["nonce"]), str(payload["hash"]), str(payload["target"]),
                    int(payload["attempts"]), float(payload["time_seconds"]), float(payload["hashrate"]),
                    1 if payload.get("is_block", True) else 0, "Pending Verification", now, now,
                ),
            )
            return int(cur.lastrowid)

    def mark_submission_failed(self, sub_id: int, error: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE pending_submissions SET status='Submission Failed', retry_count=retry_count+1, last_error=?, updated_at=? WHERE id=?",
                (error[:300], time.time(), int(sub_id)),
            )

    def delete_submission(self, sub_id: int) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM pending_submissions WHERE id=?", (int(sub_id),))

    def list_pending_submissions(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM pending_submissions ORDER BY id ASC LIMIT 20"
            ).fetchall()
            return [dict(r) for r in rows]

    def count_pending_submissions(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM pending_submissions").fetchone()
            return int(row["c"]) if row else 0

    # Bug #9 fix: retry failed command acknowledgements
    def save_ack(self, command_id: int, status: str, detail: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO pending_acks(command_id,status,detail,created_at) VALUES(?,?,?,?) "
                "ON CONFLICT(command_id) DO UPDATE SET status=excluded.status, detail=excluded.detail",
                (int(command_id), status[:20], detail[:500], time.time()),
            )

    def delete_ack(self, command_id: int) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM pending_acks WHERE command_id=?", (int(command_id),))

    def list_pending_acks(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM pending_acks ORDER BY command_id ASC LIMIT 25").fetchall()]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# ---------------------------------------------------------------------------
# 2. ResourceMonitor (lightweight, cached static metadata, hard local limits)
# ---------------------------------------------------------------------------
class ResourceMonitor:
    def __init__(self, cfg: dict[str, Any], log: logging.Logger) -> None:
        self.log = log
        self._apply_cfg(cfg)
        self._auto_reason: str | None = None
        self._cfg_mtime: float = self._get_cfg_mtime()

        # Cache static hardware info once at startup (no repeated hardware scanning!).
        self._cpu_model = self._detect_cpu()
        self._bench_hps = self._load_or_run_benchmark()
        self._os_name = f"{platform.system()} {platform.release()}".strip()
        self._cores: int | None = None
        self._logical: int | None = os.cpu_count() or 1
        self._ram_total: int | None = None
        self._self = None
        self._last_net: tuple[float, int, int] | None = None
        self._last_disk: tuple[float, int | None, int | None, float | None] = (0.0, None, None, None)
        self._has_gpu = shutil.which("nvidia-smi") is not None
        self._last_gpu: tuple[float, str | None, float | None] = (0.0, None, None)

        if psutil:
            try:
                self._cores = psutil.cpu_count(logical=False)
                self._logical = psutil.cpu_count(logical=True) or 1
                self._ram_total = int(psutil.virtual_memory().total)
                psutil.cpu_percent(interval=None)
                self._self = psutil.Process()
                self._self.cpu_percent(interval=None)
                net = psutil.net_io_counters()
                if net:
                    self._last_net = (time.monotonic(), int(net.bytes_sent), int(net.bytes_recv))
            except Exception:
                pass

    @staticmethod
    def _get_cfg_mtime() -> float:
        try:
            return CONFIG_PATH.stat().st_mtime
        except OSError:
            return 0.0

    def _apply_cfg(self, cfg: dict[str, Any]) -> None:
        cpus = os.cpu_count() or 1
        self.local_max_cpu = max(5, min(100, int(cfg.get("max_cpu_percent", 80))))
        self.req_cpu = min(getattr(self, "req_cpu", self.local_max_cpu), self.local_max_cpu)
        self.max_threads = max(1, min(cpus, int(cfg.get("max_threads", max(1, cpus - 1)))))
        self.low_priority = bool(cfg.get("low_priority", True))
        self.max_temp_c = float(cfg.get("max_temp_c", 85))
        self.pause_sys_cpu = float(cfg.get("pause_on_system_cpu_percent", 90))
        self.resume_sys_cpu = float(cfg.get("resume_on_system_cpu_percent", 75))
        self.max_ram_pct = float(cfg.get("max_ram_percent", 92))

    def maybe_reload_local_config(self) -> bool:
        mt = self._get_cfg_mtime()
        if mt and mt != self._cfg_mtime:
            self._cfg_mtime = mt
            try:
                cfg = load_config()
                self._apply_cfg(cfg.get("resources") or {})
                self.log.info("Reloaded local resource limits (max_cpu=%s%%, threads=%s).", self.local_max_cpu, self.max_threads)
                return True
            except SystemExit:
                pass
        return False

    @staticmethod
    def _detect_cpu() -> str:
        # On Windows, read the friendly ProcessorNameString (e.g. "Intel Core i5-12400F") instead of Family/Model IDs.
        if sys.platform == "win32":
            try:
                import winreg  # type: ignore

                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                    val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                    name = str(val).strip()
                    if name:
                        return " ".join(name.split())[:160]
            except OSError:
                pass
        if sys.platform.startswith("linux"):
            try:
                with open("/proc/cpuinfo", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        if line.startswith("model name"):
                            return line.split(":", 1)[1].strip()[:160]
            except OSError:
                pass
        p = platform.processor().strip()
        if p:
            return p[:160]
        return platform.machine() or "Unknown"

    @staticmethod
    def _load_or_run_benchmark() -> float | None:
        """Load cached setup hash speed from data/bench.json, or run one quick ~0.15s check once."""
        bench_path = Path(__file__).resolve().parent / "data" / "bench.json"
        if bench_path.is_file():
            try:
                loaded = json.loads(bench_path.read_text(encoding="utf-8"))
                val = float(loaded.get("bench_hashrate_hps", 0.0))
                if val > 0:
                    return round(val, 2)
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                pass
        try:
            import hashlib
            import struct

            prefix = bytes(76)
            mid = hashlib.sha256(prefix)
            sha256 = hashlib.sha256
            pack = struct.Struct("<I").pack
            count = 100_000
            t0 = time.perf_counter()
            for n in range(count):
                h = mid.copy()
                h.update(pack(n))
                sha256(h.digest()).digest()
            elapsed = time.perf_counter() - t0
            if elapsed <= 0:
                return None
            rate = round(count / elapsed, 2)
            bench_path.parent.mkdir(parents=True, exist_ok=True)
            bench_path.write_text(
                json.dumps({"bench_hashrate_hps": rate, "hashes": count, "seconds": round(elapsed, 4), "ts": time.time()}, indent=2) + "\n",
                encoding="utf-8",
            )
            return rate
        except Exception:
            return None

    @property
    def cpu_limit(self) -> int:
        return max(5, min(self.local_max_cpu, self.req_cpu))

    def set_remote_limit(self, val: Any) -> tuple[int, bool]:
        try:
            req = int(val)
        except (TypeError, ValueError):
            return self.cpu_limit, False
        clamped = req > self.local_max_cpu
        self.req_cpu = max(5, min(self.local_max_cpu, req))
        if clamped:
            self.log.info("Clamped remote CPU limit %s%% to local ceiling %s%%.", req, self.local_max_cpu)
        return self.cpu_limit, clamped

    def apply_low_priority(self, pid: int | None = None) -> None:
        if not self.low_priority or not psutil:
            return
        try:
            p = psutil.Process(pid) if pid else psutil.Process()
            p.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS if sys.platform == "win32" else 10)
        except Exception:
            pass

    def _disk(self) -> tuple[int | None, int | None, float | None]:
        now = time.monotonic()
        if now - self._last_disk[0] < 60.0 and self._last_disk[0] > 0:
            return self._last_disk[1], self._last_disk[2], self._last_disk[3]
        if psutil:
            try:
                du = psutil.disk_usage(os.path.abspath(os.sep))
                self._last_disk = (now, int(du.used), int(du.total), round(float(du.percent), 1))
                return self._last_disk[1], self._last_disk[2], self._last_disk[3]
            except Exception:
                pass
        return None, None, None

    def _gpu(self, mining: bool) -> tuple[str | None, float | None]:
        # Skip GPU polling completely when absent or idle.
        if not self._has_gpu or not mining:
            return self._last_gpu[1], self._last_gpu[2]
        now = time.monotonic()
        if now - self._last_gpu[0] < 60.0:
            return self._last_gpu[1], self._last_gpu[2]
        try:
            out = subprocess.check_output(
                ["nvidia-smi", "--query-gpu=name,utilization.gpu", "--format=csv,noheader,nounits"],
                stderr=subprocess.DEVNULL, timeout=2, text=True, creationflags=WIN_NO_WINDOW,
            ).strip()
            if out:
                parts = out.splitlines()[0].split(",")
                self._last_gpu = (now, parts[0].strip()[:160], float(parts[1].strip()) if len(parts) > 1 else None)
                return self._last_gpu[1], self._last_gpu[2]
        except Exception:
            pass
        self._last_gpu = (now, None, None)
        return None, None

    def snapshot(self, *, mining: bool = False) -> dict[str, Any]:
        cpu_pct = ram_pct = net_up = net_dn = temp_c = w_cpu = None
        ram_u = ram_a = uptime = w_ram = None
        if psutil:
            try:
                cpu_pct = round(float(psutil.cpu_percent(interval=None)), 1)
            except Exception:
                pass
            try:
                vm = psutil.virtual_memory()
                ram_pct, ram_u, ram_a = round(float(vm.percent), 1), int(vm.used), int(vm.available)
            except Exception:
                pass
            try:
                net = psutil.net_io_counters()
                now_m = time.monotonic()
                if net:
                    s, r = int(net.bytes_sent), int(net.bytes_recv)
                    if self._last_net and (now_m - self._last_net[0]) > 0.5:
                        dt = now_m - self._last_net[0]
                        net_up = round(max(0.0, (s - self._last_net[1]) / dt), 1)
                        net_dn = round(max(0.0, (r - self._last_net[2]) / dt), 1)
                    self._last_net = (now_m, s, r)
            except Exception:
                pass
            try:
                uptime = int(max(0, time.time() - psutil.boot_time()))
            except Exception:
                pass
            if hasattr(psutil, "sensors_temperatures"):
                try:
                    temps = [e.current for grp in (psutil.sensors_temperatures() or {}).values() for e in grp if e.current and e.current > 0]
                    temp_c = round(max(temps), 1) if temps else None
                except Exception:
                    pass
            if self._self:
                try:
                    c = float(self._self.cpu_percent(interval=None))
                    rss = int(self._self.memory_info().rss)
                    if mining:
                        for ch in self._self.children(recursive=True):
                            try:
                                c += float(ch.cpu_percent(interval=None))
                                rss += int(ch.memory_info().rss)
                            except Exception:
                                pass
                    w_cpu, w_ram = round(c / max(1, self._logical or 1), 1), rss
                except Exception:
                    pass
        disk_u, disk_t, disk_pct = self._disk()
        gpu_name, gpu_pct = self._gpu(mining)
        return {
            "cpu_model": self._cpu_model, "cpu_cores": self._cores, "cpu_logical": self._logical,
            "cpu_pct": cpu_pct, "worker_cpu_pct": w_cpu,
            "ram_pct": ram_pct, "ram_total_bytes": self._ram_total, "ram_used_bytes": ram_u, "ram_available_bytes": ram_a,
            "worker_ram_bytes": w_ram, "temp_c": temp_c, "gpu_name": gpu_name, "gpu_usage_pct": gpu_pct,
            "disk_used_bytes": disk_u, "disk_total_bytes": disk_t, "disk_pct": disk_pct,
            "net_up_bps": net_up, "net_down_bps": net_dn, "uptime_seconds": uptime,
            "os_name": self._os_name, "cpu_limit": self.cpu_limit,
            "bench_hashrate_hps": self._bench_hps,
        }

    def should_pause(self, mining: bool) -> tuple[bool, str | None]:
        s = self.snapshot(mining=mining)
        if s["temp_c"] is not None and s["temp_c"] >= self.max_temp_c:
            self._auto_reason = f"High CPU temp ({s['temp_c']}C)"
            return True, self._auto_reason
        if s["ram_pct"] is not None and s["ram_pct"] >= self.max_ram_pct:
            self._auto_reason = f"High RAM ({s['ram_pct']}%)"
            return True, self._auto_reason
        if mining and s["cpu_pct"] is not None and s["cpu_pct"] >= self.pause_sys_cpu:
            self._auto_reason = f"High system CPU ({s['cpu_pct']}%)"
            return True, self._auto_reason
        if self._auto_reason:
            ok_t = s["temp_c"] is None or s["temp_c"] <= self.max_temp_c - 5
            ok_r = s["ram_pct"] is None or s["ram_pct"] <= self.max_ram_pct - 5
            ok_c = s["cpu_pct"] is None or s["cpu_pct"] <= self.resume_sys_cpu
            if ok_t and ok_r and ok_c:
                self._auto_reason = None
                return False, None
            return True, self._auto_reason
        return False, None


# ---------------------------------------------------------------------------
# Job validation & process helper
# ---------------------------------------------------------------------------
def validate_job(job: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(job, dict):
        return False, "job must be object"
    for k in ("job_id", "job_token", "start", "end"):
        if k not in job:
            return False, f"missing {k}"
    if type(job["job_id"]) is not int or not isinstance(job["job_token"], str) or not job["job_token"]:
        return False, "invalid job_id/job_token"
    if type(job["start"]) is not int or type(job["end"]) is not int or job["start"] < 0 or job["end"] <= job["start"]:
        return False, "invalid nonce range"
    algo = str(job.get("algorithm", "SHA-256"))
    if algo == "SHA-256d":
        if job["end"] - 1 > MAX_UINT32:
            return False, "range exceeds uint32"
        for f, n in (("previous_block_hash", 64), ("merkle_root", 64), ("bits", 8), ("target", 64)):
            v = job.get(f)
            if not isinstance(v, str) or len(v) != n:
                return False, f"invalid {f}"
            try:
                bytes.fromhex(v)
            except ValueError:
                return False, f"non-hex {f}"
        if int(job["target"], 16) != expected_target_from_bits(int(job["bits"], 16)):
            return False, "target does not match bits"
    elif algo == "SHA-256":
        if not isinstance(job.get("challenge"), str) or type(job.get("difficulty")) is not int:
            return False, "invalid simple SHA-256 job"
    else:
        return False, f"unsupported algorithm {algo}"
    return True, ""


def kill_tree(pid: int) -> None:
    if not psutil:
        return
    try:
        parent = psutil.Process(pid)
        procs = parent.children(recursive=True) + [parent]
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        psutil.wait_procs(procs, timeout=1.5)
        for p in procs:
            if p.is_running():
                try:
                    p.kill()
                except Exception:
                    pass
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 3 & 4. TaskExecutor + ConnectionManager inside WorkerApp
# ---------------------------------------------------------------------------
class WorkerApp:
    def __init__(self, server_url: str, worker_name: str, worker_token: str, cfg: dict[str, Any], log: logging.Logger) -> None:
        self.server_url = server_url.rstrip("/")
        self.worker_name = worker_name
        self.worker_token = worker_token
        self.cfg = cfg
        self.log = log

        db_path = Path(os.environ.get("WORKER_CHECKPOINT_DB") or (DATA_DIR / "worker.db"))
        self.db = LocalStateStore(db_path)
        self.worker_id = self.db.get_worker_id((os.environ.get("WORKER_ID") or str(cfg.get("worker_id") or "")).strip())
        self.res = ResourceMonitor(cfg.get("resources") or {}, log)
        self.res.apply_low_priority()

        self.timeout_s = float(os.environ.get("REQUEST_TIMEOUT") or cfg.get("request_timeout_seconds", 20))
        self.hb_interval = max(5.0, float(os.environ.get("HEARTBEAT_INTERVAL") or cfg.get("heartbeat_interval_seconds", 10)))
        self.poll_s = max(3.0, float(os.environ.get("POLL_SECONDS") or cfg.get("idle_poll_fallback_seconds", 15)))
        self.progress_every = max(1000, int(os.environ.get("PROGRESS_EVERY") or cfg.get("progress_every_attempts", 100000)))
        self.backoff_base = float(cfg.get("reconnect_base_seconds", 2))
        self.backoff_max = float(cfg.get("reconnect_max_seconds", 60))

        self.session: aiohttp.ClientSession | None = None
        self.connected = False
        self.sse_ok = bool(cfg.get("use_event_stream", True))
        self.state = "CONNECTING"
        self.paused_admin = False
        self.paused_res = False
        self.paused_owner = False
        # Bug #1 fix: hold prevents immediate auto-reclaim after STOP_JOB or local stop.
        self.stopped_hold = False
        self._last_ctrl_ts = self.db.get_meta("control_updated_at", "")
        self._sync_owner_control()

        self.last_error: str | None = None
        self.last_result: dict[str, Any] | None = None
        self.hashrate = 0.0
        self.total_hashes = 0
        self.lease_exp: float | None = None

        self._lock = asyncio.Lock()
        self._sub_lock = asyncio.Lock()
        self._proc: asyncio.subprocess.Process | None = None
        self._reader: asyncio.Task[None] | None = None
        self._task: dict[str, Any] | None = None
        self._last_ckpt = 0.0
        self.stop_ev = asyncio.Event()
        self.wake_ev = asyncio.Event()

    def _sync_owner_control(self) -> str:
        mode = self.db.get_owner_control()
        if mode == "stopped":
            self.paused_owner = False
            self.stopped_hold = True
        elif mode == "paused":
            self.paused_owner = True
        else:
            self.paused_owner = False
        return mode

    def _backoff(self, attempt: int) -> float:
        return min(self.backoff_max, self.backoff_base * (2 ** min(attempt, 6))) * random.uniform(0.75, 1.25)

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    def status(self) -> dict[str, Any]:
        running = self.is_running
        s = self.res.snapshot(mining=running)
        t = self._task
        prog = 0.0
        if t and running:
            span = max(1, int(t["end"]) - int(t["start"]))
            prog = round(100.0 * max(0, min(span, int(t["next_nonce"]) - int(t["start"]))) / span, 2)
        return {
            **s,
            "worker_id": self.worker_id,
            "worker": self.worker_name,
            "online": self.state != "OFFLINE",
            "state": self.state if self.connected or self.state == "OFFLINE" else "RECONNECTING",
            "engine": "python" if running else "stopped",
            "current_job_id": int(t["job_id"]) if (t and running) else None,
            "current_task_id": str(t["task_id"]) if (t and running) else None,
            "next_nonce": int(t["next_nonce"]) if (t and running) else None,
            "hashes_checked": int(t["hashes_checked"]) if (t and running) else 0,
            "total_hashes": int(self.total_hashes),
            # Bug #6 fix: zero out hash rate immediately when not actively WORKING.
            "hashrate_hps": round(self.hashrate, 2) if (running and self.state == "WORKING") else 0.0,
            "progress_pct": prog,
            "pending_submissions": self.db.count_pending_submissions(),
            "last_error": self.last_error,
            "last_result": self.last_result,
        }

    # --- Connection Manager helpers ---
    async def _post(self, path: str, payload: dict[str, Any], *, retry: bool = True, allow_404: bool = False) -> tuple[int, dict[str, Any]]:
        assert self.session is not None
        url, attempt = f"{self.server_url}{path}", 0
        while True:
            try:
                async with self.session.post(url, json=payload) as r:
                    if r.status in (429, 500, 502, 503, 504):
                        self.connected = False
                        if not retry:
                            return r.status, {}
                        d = self._backoff(attempt); attempt += 1
                        self.log.warning("HTTP %s on %s; retry in %.1fs.", r.status, path, d)
                        await asyncio.sleep(d)
                        continue
                    if r.status == 404 and allow_404:
                        self.connected = True
                        return 404, {}
                    if r.status in (401, 403):
                        raise PermissionError(f"Auth failed (HTTP {r.status}) for {self.worker_name}")
                    self.connected = True
                    txt = await r.text()
                    data = json.loads(txt) if txt else {}
                    return r.status, data if isinstance(data, dict) else {}
            except PermissionError:
                raise
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
                self.connected = False
                if not retry:
                    return 0, {}
                d = self._backoff(attempt); attempt += 1
                self.log.warning("Network error (%s) on %s; retry in %.1fs.", exc.__class__.__name__, path, d)
                await asyncio.sleep(d)

    async def _send_cmd_to(self, proc: asyncio.subprocess.Process | None, payload: dict[str, Any]) -> None:
        if proc and proc.returncode is None and proc.stdin:
            try:
                proc.stdin.write((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
                await proc.stdin.drain()
            except Exception:
                pass

    async def _flush_pending_submissions(self) -> None:
        """Retry any saved valid submissions that previously failed to reach the coordinator."""
        if self._sub_lock.locked():
            return
        async with self._sub_lock:
            rows = self.db.list_pending_submissions()
            for row in rows:
                payload = {
                    "worker": self.worker_name,
                    "worker_id": self.worker_id,
                    "job_id": int(row["job_id"]),
                    "task_id": str(row["task_id"]),
                    "job_token": str(row["job_token"]),
                    "nonce": int(row["nonce"]),
                    "hash": str(row["hash"]),
                    "target": str(row["target"]),
                    "attempts": int(row["attempts"]),
                    "time_seconds": float(row["time_seconds"]),
                    "hashrate": float(row["hashrate"]),
                    "is_block": bool(row["is_block"]),
                }
                try:
                    st, resp = await self._post("/api/submit", payload, retry=False, allow_404=True)
                except PermissionError:
                    raise
                if st == 200:
                    self.log.info("Submission #%s accepted (job %s, nonce %s): %s", row["id"], row["job_id"], row["nonce"], resp.get("verification_status", "ok"))
                    self.db.delete_submission(int(row["id"]))
                elif st in (400, 404):
                    err = str(resp.get("error") or f"HTTP {st}")
                    self.log.warning("Submission #%s rejected by server (HTTP %s): %s", row["id"], st, err)
                    await self._post(
                        "/api/submission-failed",
                        {
                            "worker": self.worker_name,
                            "job_id": int(row["job_id"]),
                            "task_id": str(row["task_id"]),
                            "nonce": int(row["nonce"]),
                            "hash": str(row["hash"]),
                            "target": str(row["target"]),
                            "attempts": int(row["attempts"]),
                            "time_seconds": float(row["time_seconds"]),
                            "hashrate": float(row["hashrate"]),
                            "error_detail": err,
                        },
                        retry=False,
                        allow_404=True,
                    )
                    self.db.delete_submission(int(row["id"]))
                else:
                    self.db.mark_submission_failed(int(row["id"]), f"HTTP {st or 'network_error'}")

    async def _flush_pending_acks(self) -> None:
        for row in self.db.list_pending_acks():
            st, _ = await self._post(
                "/api/ack",
                {"worker": self.worker_name, "command_id": int(row["command_id"]), "status": str(row["status"]), "detail": str(row["detail"])},
                retry=False,
                allow_404=True,
            )
            if st in (200, 404):
                self.db.delete_ack(int(row["command_id"]))

    # --- TaskExecutor ---
    async def start_job(self, job: dict[str, Any], resume_from: int | None = None, hashes: int = 0) -> tuple[bool, str]:
        if self.db.get_owner_control() in ("stopped", "paused"):
            return False, "rejected: local owner control active"
        ok, reason = validate_job(job)
        if not ok:
            self.last_error = reason
            return False, reason
        async with self._lock:
            if self._task and self.is_running:
                if int(self._task["job_id"]) == int(job["job_id"]):
                    return True, "already_running"
                await self._stop_locked(clear_db=True, hold=False)

            start, end = int(job["start"]), int(job["end"])
            nxt = max(start, min(end, int(resume_from))) if resume_from is not None else start
            if nxt >= end:
                return False, "range_done"

            # Respect server hint strictly clamped by local ceiling.
            effective_cpu = self.res.cpu_limit
            if isinstance(job.get("cpu_limit_hint"), int):
                effective_cpu = max(5, min(self.res.local_max_cpu, int(job["cpu_limit_hint"])))

            task = dict(job)
            task["task_id"] = str(job.get("task_id") or f"task-{job['job_id']}-{uuid.uuid4().hex[:8]}")
            task.update({
                "start": start, "end": end, "next_nonce": nxt, "hashes_checked": int(hashes),
                "cpu_limit_pct": effective_cpu, "max_workers": self.res.max_threads,
                "low_priority": self.res.low_priority, "progress_every": self.progress_every,
            })
            self.lease_exp = float(job["lease_expires_at"]) if isinstance(job.get("lease_expires_at"), (int, float)) else None
            self.last_error, self.paused_admin, self.paused_res, self.stopped_hold = None, False, False, False
            self.db.save_checkpoint(self.worker_id, task, nxt, int(hashes), "WORKING")

            proc = await asyncio.create_subprocess_exec(
                sys.executable, str(APP_DIR / "miner.py"),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                cwd=str(APP_DIR), creationflags=WIN_NO_WINDOW,
            )
            self.res.apply_low_priority(proc.pid)
            init = dict(task); init["start"] = nxt
            assert proc.stdin is not None
            proc.stdin.write((json.dumps(init, separators=(",", ":")) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            self._proc, self._task, self.state, self.hashrate = proc, task, "WORKING", 0.0
            self.log.info("Started job %s (%s): nonce %s..%s (cpu=%s%%, threads=%s)", task["job_id"], task.get("algorithm", "SHA-256"), nxt, end - 1, effective_cpu, self.res.max_threads)
            self._reader = asyncio.create_task(self._read_miner(proc, task))
            self.wake_ev.set()
            return True, "started"

    async def _stop_locked(self, clear_db: bool, hold: bool = False) -> None:
        # Bug #2 fix: send graceful stop command to local `proc` BEFORE clearing `self._proc`!
        proc, reader = self._proc, self._reader
        if proc and proc.returncode is None:
            await self._send_cmd_to(proc, {"cmd": "stop"})
            try:
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                kill_tree(proc.pid)
                await proc.wait()
        self._proc = self._reader = None
        if reader and not reader.done():
            reader.cancel()
            try:
                await reader
            except (asyncio.CancelledError, Exception):
                pass
        if clear_db:
            self.db.clear_checkpoint()
        self._task, self.hashrate, self.lease_exp = None, 0.0, None
        self.paused_admin = self.paused_res = False
        if hold:
            self.stopped_hold = True
        self.state = "IDLE"
        self.wake_ev.set()

    async def stop_job(self, clear_db: bool = True, hold: bool = False) -> None:
        async with self._lock:
            if hold:
                self.stopped_hold = True
            if not self._proc and not self._task:
                if clear_db:
                    self.db.clear_checkpoint()
                self.hashrate = 0.0
                self.state = "IDLE"
                return
            await self._stop_locked(clear_db, hold=hold)

    async def pause_job(self, *, by_res: bool = False, by_owner: bool = False) -> None:
        if by_res:
            self.paused_res = True
        elif by_owner:
            self.paused_owner = True
        else:
            self.paused_admin = True
        if self.is_running:
            await self._send_cmd_to(self._proc, {"cmd": "pause"})
            self.state, self.hashrate = "PAUSED", 0.0
            if self._task:
                self.db.update_checkpoint(int(self._task["next_nonce"]), int(self._task["hashes_checked"]), "PAUSED")
        elif not by_res:
            self.state = "PAUSED"
            self.hashrate = 0.0
        self.wake_ev.set()

    async def resume_job(self, *, by_res: bool = False, by_owner: bool = False) -> tuple[bool, str]:
        if by_res:
            self.paused_res = False
        elif by_owner:
            self.paused_owner = False
            self.stopped_hold = False
        else:
            if self.db.get_owner_control() in ("stopped", "paused"):
                return False, "rejected: local owner control active"
            self.paused_admin = False
            self.stopped_hold = False
        if not self.paused_admin and not self.paused_res and not self.paused_owner:
            if self.is_running:
                await self._send_cmd_to(self._proc, {"cmd": "resume"})
                self.state = "WORKING"
                if self._task:
                    self.db.update_checkpoint(int(self._task["next_nonce"]), int(self._task["hashes_checked"]), "WORKING")
            else:
                self.state = "IDLE"
        self.wake_ev.set()
        return True, "resumed"

    async def _read_miner(self, proc: asyncio.subprocess.Process, task: dict[str, Any]) -> None:
        base = int(task.get("hashes_checked", 0))
        assert proc.stdout is not None
        try:
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                ev = msg.get("event")
                if ev in ("progress", "checkpoint"):
                    att = int(msg.get("attempts", 0))
                    delta = att - int(task.get("_sess_att", 0))
                    if delta > 0:
                        self.total_hashes += delta
                    task["_sess_att"], task["next_nonce"], task["hashes_checked"] = att, int(msg.get("next_nonce", task["next_nonce"])), base + att
                    self.hashrate = float(msg.get("hashrate", 0.0))
                    now = time.monotonic()
                    if ev == "progress" or now - self._last_ckpt >= 5.0:
                        self.db.update_checkpoint(task["next_nonce"], task["hashes_checked"])
                        self._last_ckpt = now
                elif ev == "found":
                    att = int(msg.get("attempts", 1))
                    delta = att - int(task.get("_sess_att", 0))
                    if delta > 0:
                        self.total_hashes += delta
                    task["hashes_checked"], task["next_nonce"] = base + att, int(msg["nonce"])
                    res = {
                        "status": "VALID",
                        "nonce": int(msg["nonce"]),
                        "hash": str(msg["hash"]),
                        "target": str(msg["target"]),
                        "attempts": int(task["hashes_checked"]),
                        "time_seconds": float(msg.get("time_seconds", 0.0)),
                        "hashrate": float(msg.get("hashrate", 0.0)),
                    }
                    self.last_result = res
                    # Bug #4 fix: persist submission locally BEFORE network call; serialize with _sub_lock to prevent duplicate submits!
                    sub_payload = {
                        "worker": self.worker_name, "worker_id": self.worker_id,
                        "job_id": int(task["job_id"]), "task_id": str(task["task_id"]),
                        "job_token": str(task["job_token"]),
                        **res, "is_block": bool(msg.get("is_block", True)),
                    }
                    async with self._sub_lock:
                        sub_id = self.db.save_submission(sub_payload)
                        st, resp = await self._post("/api/submit", sub_payload, retry=False, allow_404=True)
                        if st == 200:
                            self.log.info("Valid hash verified by coordinator (job %s, nonce %s).", task["job_id"], res["nonce"])
                            self.db.delete_submission(sub_id)
                        elif st in (400, 404):
                            err = str(resp.get("error") or f"HTTP {st}")
                            self.log.warning("Submission rejected (HTTP %s): %s", st, err)
                            self.db.delete_submission(sub_id)
                        else:
                            self.log.warning("Submission queued for retry (HTTP %s).", st or "network_error")
                            self.db.mark_submission_failed(sub_id, f"HTTP {st or 'network_error'}")
                    self.db.clear_checkpoint()
                    self.wake_ev.set()
                    break
                elif ev == "complete":
                    att = int(msg.get("attempts", 0))
                    delta = att - int(task.get("_sess_att", 0))
                    if delta > 0:
                        self.total_hashes += delta
                    self.log.info(
                        "No valid hash found in range %s..%s (job %s, %s attempts).",
                        task["start"], int(task["end"]) - 1, task["job_id"], base + att,
                    )
                    await self._post(
                        "/api/complete",
                        {"worker": self.worker_name, "worker_id": self.worker_id, "job_id": int(task["job_id"]), "job_token": str(task["job_token"])},
                        retry=False, allow_404=True,
                    )
                    self.db.clear_checkpoint()
                    self.wake_ev.set()
                    break
                elif ev == "stopped":
                    self.db.update_checkpoint(int(msg.get("next_nonce", task["next_nonce"])), base + int(msg.get("attempts", 0)), "STOPPED")
                    break
                elif ev == "error":
                    self.last_error, self.state = str(msg.get("message", "engine error")), "ERROR"
                    self.log.error("Engine error: %s", self.last_error)
                    self.db.clear_checkpoint()
                    break
        except asyncio.CancelledError:
            raise
        finally:
            await proc.wait()
            if self._proc is proc:
                self._proc = self._task = None
                self.hashrate, self.lease_exp = 0.0, None
                if self.state != "ERROR":
                    self.state = "PAUSED" if (self.paused_admin or self.paused_owner) else "IDLE"
                self.wake_ev.set()

    async def handle_commands(self, cmds: list[dict[str, Any]]) -> None:
        for item in cmds:
            if not isinstance(item, dict):
                continue
            cmd_id, cmd = item.get("id"), str(item.get("command", "")).upper()
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            status_txt, detail = "ok", ""
            try:
                if cmd not in ALLOWED_COMMANDS:
                    status_txt, detail = "rejected", f"unsupported {cmd}"
                elif cmd in ("START_JOB", "UPDATE_JOB"):
                    ok, detail = await self.start_job(payload)
                    status_txt = "ok" if ok else "rejected" if detail.startswith("rejected:") else "error"
                elif cmd == "STOP_JOB":
                    # Bug #1 fix: hold prevents immediate auto-reclaim after admin STOP_JOB.
                    await self.stop_job(clear_db=True, hold=True)
                    status_txt, detail = "ok", "stopped (held until resume or new task)"
                elif cmd == "PAUSE_JOB":
                    await self.pause_job(by_res=False)
                    status_txt, detail = "ok", "paused"
                elif cmd == "RESUME_JOB":
                    ok, detail = await self.resume_job(by_res=False)
                    status_txt = "ok" if ok else "rejected"
                elif cmd == "SET_CPU_LIMIT":
                    lim, clamped = self.res.set_remote_limit(payload.get("cpu_limit", payload.get("value")))
                    if self.is_running:
                        await self._send_cmd_to(self._proc, {"cmd": "set_cpu_limit", "value": lim})
                    status_txt = "ok"
                    detail = f"cpu_limit={lim}%" + (" (clamped to local ceiling)" if clamped else "")
                else:
                    self.wake_ev.set()
                    status_txt, detail = "ok", json.dumps({"state": self.state, "job_id": self._task["job_id"] if self._task else None}, separators=(",", ":"))
            except Exception as exc:
                status_txt, detail = "error", str(exc)[:400]
                self.log.exception("Command %s failed.", cmd)

            self.log.info("Command %s -> %s (%s)", cmd, status_txt, detail)
            if type(cmd_id) is int:
                st, _ = await self._post(
                    "/api/ack",
                    {"worker": self.worker_name, "command_id": cmd_id, "status": status_txt, "detail": detail[:500]},
                    retry=False, allow_404=True,
                )
                if st not in (200, 404):
                    self.db.save_ack(cmd_id, status_txt, detail[:500])

    async def _check_local_controls(self) -> None:
        if self.res.maybe_reload_local_config() and self.is_running:
            await self._send_cmd_to(self._proc, {"cmd": "set_cpu_limit", "value": self.res.cpu_limit})
        mode = self.db.get_owner_control()
        if mode == "stopped":
            if self.is_running or not self.stopped_hold:
                self.log.info("Local owner STOP active; stopping miner.")
                await self.stop_job(clear_db=False, hold=True)
            self.paused_owner = False
        elif mode == "paused":
            if not self.paused_owner:
                self.log.info("Local owner PAUSE active; pausing miner.")
                await self.pause_job(by_owner=True)
        else:
            if self.paused_owner:
                self.log.info("Local owner RESUME active.")
                await self.resume_job(by_owner=True)
            elif self.stopped_hold and self.db.get_meta("control_updated_at", "") != getattr(self, "_last_ctrl_ts", ""):
                self.stopped_hold = False
        self._last_ctrl_ts = self.db.get_meta("control_updated_at", "")

    async def _hb_loop(self) -> None:
        while not self.stop_ev.is_set():
            try:
                await self._check_local_controls()
                if self.is_running:
                    if self.lease_exp and time.time() > self.lease_exp:
                        self.log.warning("Lease expired; stopping miner.")
                        await self.stop_job(clear_db=False)
                    else:
                        pause, reason = self.res.should_pause(self.state == "WORKING")
                        if pause and not self.paused_res:
                            self.log.warning("Auto-pausing: %s", reason)
                            await self.pause_job(by_res=True)
                        elif not pause and self.paused_res:
                            self.log.info("Resources recovered; resuming.")
                            await self.resume_job(by_res=True)

                await self._flush_pending_acks()
                await self._flush_pending_submissions()

                st, reply = await self._post("/api/heartbeat", self.status(), retry=False, allow_404=True)
                if st == 200:
                    if self.is_running and reply.get("lease_valid") is False:
                        await self.stop_job(clear_db=True)
                    elif isinstance(reply.get("lease_expires_at"), (int, float)):
                        self.lease_exp = float(reply["lease_expires_at"])
                    if isinstance(reply.get("commands"), list) and reply["commands"]:
                        await self.handle_commands(reply["commands"])
                    if reply.get("task_available") and not self.is_running and not self.paused_admin and not self.paused_owner and not self.stopped_hold:
                        self.wake_ev.set()
            except asyncio.CancelledError:
                return
            except PermissionError:
                self.stop_ev.set()
                raise
            except Exception:
                pass
            try:
                await asyncio.wait_for(self.stop_ev.wait(), timeout=self.hb_interval)
            except asyncio.TimeoutError:
                pass

    async def _sse_loop(self) -> None:
        attempt = 0
        sse_to = aiohttp.ClientTimeout(total=None, sock_connect=self.timeout_s, sock_read=45)
        while not self.stop_ev.is_set() and self.sse_ok:
            assert self.session is not None
            try:
                async with self.session.get(f"{self.server_url}/api/events", timeout=sse_to) as r:
                    if r.status == 404:
                        self.sse_ok = False
                        return
                    if r.status in (401, 403):
                        raise PermissionError(f"SSE auth failed (HTTP {r.status})")
                    if r.status != 200:
                        raise aiohttp.ClientError(f"SSE HTTP {r.status}")
                    self.connected, attempt = True, 0
                    ev_name, lines = "message", []
                    async for raw in r.content:
                        if self.stop_ev.is_set():
                            return
                        s = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                        if not s:
                            if lines:
                                try:
                                    data = json.loads("\n".join(lines))
                                except json.JSONDecodeError:
                                    data = {}
                                if ev_name == "command" and data.get("worker") in (None, self.worker_name):
                                    await self.handle_commands(data.get("commands") if isinstance(data.get("commands"), list) else [data])
                                elif ev_name in ("round_changed", "solution_found"):
                                    if self.is_running:
                                        await self.stop_job(clear_db=True)
                                    self.stopped_hold = False
                                    self.wake_ev.set()
                                elif ev_name in ("task_available", "task_assigned"):
                                    if data.get("worker") in (None, self.worker_name):
                                        if self.db.get_owner_control() == "running":
                                            self.stopped_hold = False
                                        self.wake_ev.set()
                            ev_name, lines = "message", []
                        elif s.startswith("event:"):
                            ev_name = s[6:].strip()
                        elif s.startswith("data:"):
                            lines.append(s[5:].strip())
            except PermissionError:
                self.stop_ev.set()
                raise
            except asyncio.CancelledError:
                return
            except Exception:
                self.connected = False
                try:
                    await asyncio.wait_for(self.stop_ev.wait(), timeout=self._backoff(attempt))
                except asyncio.TimeoutError:
                    pass
                attempt += 1

    async def run(self) -> int:
        lock = InstanceLock(DATA_DIR / "worker.lock")
        if not lock.acquire():
            self.log.error("Another worker instance is already running here.")
            return 1
        self.session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout_s),
            headers={"X-Worker-Token": self.worker_token, "X-Worker-Name": self.worker_name, "X-Worker-Id": self.worker_id},
        )
        loop = asyncio.get_running_loop()

        def _req_stop() -> None:
            self.stop_ev.set()
            self.wake_ev.set()

        for sig_n in ("SIGINT", "SIGTERM", "SIGBREAK"):
            sig = getattr(signal, sig_n, None)
            if sig:
                try:
                    loop.add_signal_handler(sig, _req_stop)
                except (NotImplementedError, RuntimeError):
                    signal.signal(sig, lambda _s, _f: loop.call_soon_threadsafe(_req_stop))

        self.log.info("Starting worker (id=%s, server=%s)", self.worker_id, self.server_url)
        hb_t: asyncio.Task[None] | None = None
        sse_t: asyncio.Task[None] | None = None
        try:
            await self._post("/api/heartbeat", self.status(), retry=False, allow_404=True)
            await self._flush_pending_submissions()
            await self._flush_pending_acks()
            hb_t = asyncio.create_task(self._hb_loop())
            sse_t = asyncio.create_task(self._sse_loop())

            saved = self.db.load_checkpoint()
            if saved and self.db.get_owner_control() == "running":
                st, vr = await self._post("/api/validate", {"worker": self.worker_name, "job_id": saved["job_id"], "job_token": saved["job_token"]}, allow_404=True)
                if st == 200 and vr.get("valid"):
                    ref = dict(saved["job_ref"])
                    if isinstance(vr.get("lease_expires_at"), (int, float)):
                        ref["lease_expires_at"] = vr["lease_expires_at"]
                    await self.start_job(ref, resume_from=saved["next_nonce"], hashes=saved["hashes_checked"])
                else:
                    self.db.clear_checkpoint()

            if not self.is_running:
                self.state = "PAUSED" if self.paused_owner else "IDLE"
            wait_reason: str | None = None
            while not self.stop_ev.is_set():
                await self._check_local_controls()
                can_claim = (
                    not self.is_running
                    and not self.paused_admin
                    and not self.paused_owner
                    and not self.stopped_hold
                )
                if can_claim:
                    _, job = await self._post("/api/claim", {"worker": self.worker_name, "worker_id": self.worker_id})
                    if self.stop_ev.is_set():
                        break
                    if job.get("done"):
                        self.state = "IDLE"
                        r = "global round solved; waiting for new task" if job.get("solution") else ("range exhausted" if job.get("exhausted") else "waiting")
                        if wait_reason != r:
                            self.log.info("Idle (%s). Miner stopped.", r)
                            wait_reason = r
                    else:
                        wait_reason = None
                        ok, detail = await self.start_job(job)
                        if not ok:
                            self.state = "ERROR"
                            self.log.warning("Job rejected: %s", detail)
                self.wake_ev.clear()
                if self.stop_ev.is_set():
                    break
                try:
                    # Event-driven wait; wakes immediately on SSE/command/owner stop
                    await asyncio.wait_for(self.wake_ev.wait(), timeout=2.0 if self.is_running else self.poll_s)
                except asyncio.TimeoutError:
                    pass
            return 0
        except PermissionError as exc:
            self.state, self.last_error = "ERROR", str(exc)
            self.log.error("%s", exc)
            return 1
        finally:
            self.stop_ev.set()
            await self.stop_job(clear_db=False, hold=False)
            self.state = "OFFLINE"
            try:
                await self._post("/api/heartbeat", self.status(), retry=False, allow_404=True)
            except Exception:
                pass
            for t in (hb_t, sse_t):
                if t is None:
                    continue
                t.cancel()
                try:
                    await t
                except (asyncio.CancelledError, Exception):
                    pass
            if self.session and not self.session.closed:
                await self.session.close()
            self.db.close()
            lock.release()
            self.log.info("Worker stopped cleanly.")


# ---------------------------------------------------------------------------
# Local Owner CLI Controls
# ---------------------------------------------------------------------------
def _handle_owner_cli(argv: list[str]) -> int | None:
    db_path = Path(os.environ.get("WORKER_CHECKPOINT_DB") or (DATA_DIR / "worker.db"))
    if "--install-startup" in argv:
        return install_windows_startup()
    if "--remove-startup" in argv or "--disable-startup" in argv:
        return remove_windows_startup()
    if "--status" in argv:
        cfg = load_config()
        res = cfg.get("resources") or {}
        db = LocalStateStore(db_path)
        ctrl = db.get_owner_control()
        ckpt = db.load_checkpoint()
        pend = db.count_pending_submissions()
        wid = db.get_meta("worker_id", "(not generated yet)")
        db.close()
        print(json.dumps({
            "worker_id": wid,
            "owner_control": ctrl,
            "auto_startup_enabled": _is_startup_enabled(),
            "local_limits": {
                "max_cpu_percent": res.get("max_cpu_percent", 80),
                "max_threads": res.get("max_threads", 2),
                "max_ram_percent": res.get("max_ram_percent", 92),
                "max_temp_c": res.get("max_temp_c", 85),
            },
            "active_checkpoint": (
                {"job_id": ckpt["job_id"], "task_id": ckpt["task_id"], "next_nonce": ckpt["next_nonce"], "status": ckpt["status"]}
                if ckpt else None
            ),
            "pending_submissions": pend,
        }, indent=2))
        return 0
    if "--pause" in argv:
        db = LocalStateStore(db_path); db.set_owner_control("paused"); db.close()
        print("Local owner control set to PAUSED. Running worker will pause within ~2s (coordinator cannot override).")
        return 0
    if "--resume" in argv:
        db = LocalStateStore(db_path); db.set_owner_control("running"); db.close()
        print("Local owner control set to RUNNING. Worker may accept authorized tasks again.")
        return 0
    if "--stop" in argv:
        db = LocalStateStore(db_path); db.set_owner_control("stopped"); db.close()
        print("Local owner control set to STOPPED. Mining engine will stop and remain stopped until --resume.")
        return 0
    if "--set-limits" in argv:
        cfg = load_config()
        res = dict(cfg.get("resources") or {})
        def _flag(name: str) -> str | None:
            if name in argv:
                idx = argv.index(name)
                if idx + 1 < len(argv):
                    return argv[idx + 1]
            return None
        try:
            if _flag("--max-cpu") is not None:
                res["max_cpu_percent"] = max(5, min(100, int(_flag("--max-cpu") or 80)))
            if _flag("--max-threads") is not None:
                res["max_threads"] = max(1, min(os.cpu_count() or 1, int(_flag("--max-threads") or 1)))
            if _flag("--max-ram") is not None:
                res["max_ram_percent"] = max(50, min(99, int(_flag("--max-ram") or 92)))
            if _flag("--max-temp") is not None:
                res["max_temp_c"] = max(45, min(105, int(_flag("--max-temp") or 85)))
        except ValueError:
            print("ERROR: Limits must be valid numbers.")
            return 1
        cfg["resources"] = res
        save_config(cfg)
        print("Updated local limits in config.json:", json.dumps(res))
        return 0
    return None


def main() -> None:
    multiprocessing.freeze_support()
    cli_rc = _handle_owner_cli(sys.argv[1:])
    if cli_rc is not None:
        raise SystemExit(cli_rc)

    load_env_file(CRED_PATH)
    cfg = load_config()
    url = (os.environ.get("COORDINATOR_URL") or str(cfg.get("coordinator_url") or "")).strip().rstrip("/")
    name = (os.environ.get("WORKER_NAME") or str(cfg.get("worker_name") or "")).strip()[:60]
    token = (os.environ.get("WORKER_TOKEN") or "").strip()
    if not url.startswith(("https://", "http://")):
        raise SystemExit("ERROR: Set COORDINATOR_URL (https://... or http://127.0.0.1:...).")
    if not name:
        raise SystemExit("ERROR: Set WORKER_NAME.")
    if not token:
        raise SystemExit("ERROR: Set WORKER_TOKEN.")

    log = setup_logger(name, str(cfg.get("log_level", "INFO")))
    try:
        raise SystemExit(asyncio.run(WorkerApp(url, name, token, cfg, log).run()))
    except KeyboardInterrupt:
        raise SystemExit(0)
    except Exception:
        log.exception("Worker crashed unexpectedly.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
