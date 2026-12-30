"""Pure Python SHA-256d / SHA-256 multiprocessing mining engine (no C++ required).

Uses the benchmark-winning midstate_fast_tail strategy:
  - Precomputes hashlib.sha256(header76) once per job (hash.copy() per nonce)
  - Fast 4-byte MSB precheck before full 32-byte target comparison
  - Spawn-based multiprocessing (safe on Windows, Linux, and background tasks)

Communicates with worker.py over stdin/stdout JSON lines.
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import os
import queue as queue_mod
import struct
import sys
import threading
import time
from typing import Any

MAX_UINT32 = 0xFFFFFFFF
_PACK_U32 = struct.Struct("<I").pack
_ZERO4 = b"\x00\x00\x00\x00"


def expected_target_from_bits(bits: int) -> int:
    exponent = bits >> 24
    coefficient = bits & 0x007FFFFF
    if exponent >= 3:
        return coefficient << (8 * (exponent - 3))
    return coefficient >> (8 * (3 - exponent))


def build_header76(task: dict[str, Any]) -> bytes:
    """Build 76-byte little-endian Bitcoin block header prefix (without nonce)."""
    bits = int(task["bits"], 16)
    target = int(task["target"], 16)
    if target != expected_target_from_bits(bits):
        raise ValueError("Target does not match bits")
    header = (
        struct.pack("<i", int(task["version"]))
        + bytes.fromhex(str(task["previous_block_hash"]))[::-1]
        + bytes.fromhex(str(task["merkle_root"]))[::-1]
        + struct.pack("<I", int(task["timestamp"]))
        + struct.pack("<I", bits)
    )
    if len(header) != 76:
        raise ValueError("Invalid block header length")
    return header


def double_sha256_hex(block_header80: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(block_header80).digest()).digest()[::-1].hex()


def verify_sha256d_nonce(task: dict[str, Any], nonce: int) -> tuple[str, bool]:
    header76 = build_header76(task)
    digest_hex = double_sha256_hex(header76 + _PACK_U32(nonce))
    return digest_hex, int(digest_hex, 16) <= int(task["target"], 16)


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _set_low_priority() -> None:
    try:
        import psutil  # type: ignore
        proc = psutil.Process()
        proc.nice(psutil.BELOW_NORMAL_PRIORITY_CLASS if sys.platform == "win32" else 10)
    except Exception:
        pass


def _scan_sha256d_batch(
    midstate: Any,
    target_be: bytes,
    target_top_le: int,
    share_be: bytes | None,
    share_top_le: int,
    start: int,
    end: int,
    stop_flag: Any,
) -> tuple[int, int | None, str | None, bool, str | None]:
    mid_copy = midstate.copy
    sha = hashlib.sha256
    pack = _PACK_U32
    from_bytes = int.from_bytes
    zero_top = target_top_le == 0
    zero_share = share_top_le == 0
    zero4 = _ZERO4
    has_share = share_be is not None

    attempts = 0
    last_d = b""
    for nonce in range(start, end):
        if (attempts & 0x3FF) == 0 and stop_flag.is_set():
            return attempts, None, None, False, (last_d[::-1].hex() if last_d else None)
        h = mid_copy()
        h.update(pack(nonce))
        d = sha(h.digest()).digest()
        last_d = d
        attempts += 1

        if (d[28:] == zero4 if zero_top else from_bytes(d[28:], "little") <= target_top_le):
            if d[::-1] <= target_be:
                return attempts, nonce, d[::-1].hex(), True, None

        if has_share and (d[28:] == zero4 if zero_share else from_bytes(d[28:], "little") <= share_top_le):
            if d[::-1] <= share_be:  # type: ignore[operator]
                return attempts, nonce, d[::-1].hex(), False, None

    return attempts, None, None, False, (last_d[::-1].hex() if last_d else None)


def _scan_simple_batch(
    challenge: str,
    prefix: str,
    start: int,
    end: int,
    stop_flag: Any,
) -> tuple[int, int | None, str | None, str | None]:
    sha = hashlib.sha256
    attempts = 0
    last_hex = None
    for nonce in range(start, end):
        if (attempts & 0x3FF) == 0 and stop_flag.is_set():
            return attempts, None, None, last_hex
        digest = sha(f"{challenge}:{nonce}".encode("utf-8")).hexdigest()
        last_hex = digest
        attempts += 1
        if digest.startswith(prefix):
            return attempts, nonce, digest, None
    return attempts, None, None, last_hex


def _mp_worker(
    task: dict[str, Any],
    next_batch: Any,
    batch_lock: Any,
    batch_size: int,
    range_end: int,
    stop_ev: Any,
    pause_ev: Any,
    found_ev: Any,
    cpu_val: Any,
    out_q: Any,
    low_priority: bool,
) -> None:
    if low_priority:
        _set_low_priority()

    algo = str(task.get("algorithm", "SHA-256"))
    if algo == "SHA-256d":
        midstate = hashlib.sha256(build_header76(task))
        target_hex = str(task["target"]).lower()
        target_be = bytes.fromhex(target_hex)
        target_top_le = int.from_bytes(target_be[:4], "big")
        share_hex = str(task.get("share_target") or "").lower()
        share_be = bytes.fromhex(share_hex) if share_hex else None
        share_top_le = int.from_bytes(share_be[:4], "big") if share_be else 0
    else:
        challenge = str(task["challenge"])
        prefix = "0" * int(task["difficulty"])

    while not stop_ev.is_set() and not found_ev.is_set():
        while pause_ev.is_set() and not stop_ev.is_set() and not found_ev.is_set():
            time.sleep(0.1)
        if stop_ev.is_set() or found_ev.is_set():
            break

        with batch_lock:
            start = int(next_batch.value)
            if start >= range_end:
                break
            end = min(start + batch_size, range_end)
            next_batch.value = end

        t0 = time.perf_counter()
        if algo == "SHA-256d":
            attempts, nonce, h_hex, is_block, last_hex = _scan_sha256d_batch(
                midstate, target_be, target_top_le, share_be, share_top_le, start, end, stop_ev
            )
            win_target = target_hex if is_block else share_hex
        else:
            attempts, nonce, h_hex, last_hex = _scan_simple_batch(challenge, prefix, start, end, stop_ev)
            is_block = True
            win_target = prefix.ljust(64, "f")

        if nonce is not None and h_hex is not None:
            found_ev.set()
            out_q.put({"kind": "found", "attempts": attempts, "nonce": nonce, "hash": h_hex, "is_block": is_block, "target": win_target})
            return

        if attempts > 0:
            out_q.put({"kind": "batch", "start": start, "end": start + attempts, "completed": (start + attempts == end), "attempts": attempts, "last_hash": last_hex})

        limit = max(5, min(100, int(cpu_val.value)))
        if limit < 100 and not stop_ev.is_set() and not found_ev.is_set():
            sleep_s = (time.perf_counter() - t0) * (100.0 - limit) / limit
            if sleep_s > 0.002:
                time.sleep(min(sleep_s, 0.5))


def _advance_cursor(cursor: int, intervals: list[tuple[int, int]]) -> int:
    intervals.sort()
    rem: list[tuple[int, int]] = []
    for s, e in intervals:
        if e <= cursor:
            continue
        if s <= cursor:
            cursor = max(cursor, e)
        elif rem and s <= rem[-1][1]:
            rem[-1] = (rem[-1][0], max(rem[-1][1], e))
        else:
            rem.append((s, e))
    intervals[:] = rem
    return cursor


def _stdin_loop(
    stop_ev: threading.Event,
    pause_ev: threading.Event,
    cpu_ref: list[int],
    cpu_lock: threading.Lock,
    mp_stop: Any = None,
    mp_pause: Any = None,
    mp_cpu: Any = None,
    exit_ev: threading.Event | None = None,
) -> None:
    """Non-blocking stdin command reader (avoids Windows pipe/spawn deadlocks)."""
    def _handle_line(line: str) -> bool:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return False
        cmd = msg.get("cmd") if isinstance(msg, dict) else None
        if cmd == "stop":
            stop_ev.set(); pause_ev.clear()
            if mp_stop: mp_stop.set()
            if mp_pause: mp_pause.clear()
            return True
        if cmd == "pause":
            pause_ev.set()
            if mp_pause: mp_pause.set()
        elif cmd == "resume":
            pause_ev.clear()
            if mp_pause: mp_pause.clear()
        elif cmd == "set_cpu_limit":
            try:
                val = max(5, min(100, int(msg.get("value", 100))))
            except (TypeError, ValueError):
                return False
            with cpu_lock:
                cpu_ref[0] = val
            if mp_cpu:
                mp_cpu.value = val
        return False

    buf = b""
    try:
        fd = sys.stdin.fileno()
    except Exception:
        return

    use_win_pipe = sys.platform == "win32"
    if use_win_pipe:
        import _winapi  # type: ignore
        import msvcrt  # type: ignore
        try:
            handle = msvcrt.get_osfhandle(fd)
        except OSError:
            return
    else:
        import select

    while not stop_ev.is_set() and (exit_ev is None or not exit_ev.is_set()):
        try:
            if use_win_pipe:
                pipe_info = _winapi.PeekNamedPipe(handle, 0)
                avail = pipe_info[0] if isinstance(pipe_info[0], int) else len(pipe_info[0])
                if avail == 0:
                    time.sleep(0.05)
                    continue
                chunk = os.read(fd, min(4096, avail))
            else:
                ready, _, _ = select.select([fd], [], [], 0.05)
                if not ready:
                    continue
                chunk = os.read(fd, 4096)
        except (BrokenPipeError, OSError):
            break
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            raw_line, buf = buf.split(b"\n", 1)
            text_line = raw_line.decode("utf-8", errors="replace").strip()
            if text_line and _handle_line(text_line):
                return

    if exit_ev is None or not exit_ev.is_set():
        stop_ev.set()
        if mp_stop:
            mp_stop.set()


def _run_single(task: dict[str, Any]) -> None:
    stop_ev, pause_ev, exit_ev = threading.Event(), threading.Event(), threading.Event()
    cpu_lock = threading.Lock()
    cpu_ref = [max(5, min(100, int(task.get("cpu_limit_pct", 100))))]
    stdin_t = threading.Thread(target=_stdin_loop, args=(stop_ev, pause_ev, cpu_ref, cpu_lock, None, None, None, exit_ev), daemon=True)
    stdin_t.start()

    algo = str(task.get("algorithm", "SHA-256"))
    start, end = int(task["start"]), int(task["end"])
    progress_every = max(1000, int(task.get("progress_every", 100000)))
    batch_size = min(20000, max(1, end - start))

    if algo == "SHA-256d":
        midstate = hashlib.sha256(build_header76(task))
        target_hex = str(task["target"]).lower()
        target_be = bytes.fromhex(target_hex)
        target_top_le = int.from_bytes(target_be[:4], "big")
        share_hex = str(task.get("share_target") or "").lower()
        share_be = bytes.fromhex(share_hex) if share_hex else None
        share_top_le = int.from_bytes(share_be[:4], "big") if share_be else 0
    else:
        challenge, prefix = str(task["challenge"]), "0" * int(task["difficulty"])

    nonce, total, last_prog = start, 0, 0
    t0 = time.perf_counter()
    while nonce < end and not stop_ev.is_set():
        while pause_ev.is_set() and not stop_ev.is_set():
            time.sleep(0.1)
        if stop_ev.is_set():
            break

        b_end = min(nonce + batch_size, end)
        bt0 = time.perf_counter()
        if algo == "SHA-256d":
            attempts, found_n, found_h, is_block, last_hex = _scan_sha256d_batch(
                midstate, target_be, target_top_le, share_be, share_top_le, nonce, b_end, stop_ev
            )
            win_target = target_hex if is_block else share_hex
        else:
            attempts, found_n, found_h, last_hex = _scan_simple_batch(challenge, prefix, nonce, b_end, stop_ev)
            is_block, win_target = True, prefix.ljust(64, "f")

        total += attempts
        nonce += attempts
        elapsed = max(1e-6, time.perf_counter() - t0)

        if found_n is not None and found_h is not None:
            exit_ev.set()
            _emit({"event": "found", "status": "VALID", "is_block": is_block, "nonce": found_n, "hash": found_h, "target": win_target, "attempts": total, "time_seconds": elapsed, "hashrate": total / elapsed})
            return

        if not stop_ev.is_set() and not pause_ev.is_set():
            if total - last_prog >= progress_every:
                last_prog = total
                _emit({"event": "progress", "next_nonce": nonce, "attempts": total, "hashrate": total / elapsed, "last_hash": last_hex or ""})
            else:
                _emit({"event": "checkpoint", "next_nonce": nonce, "attempts": total, "hashrate": total / elapsed})

        with cpu_lock:
            limit = cpu_ref[0]
        if limit < 100 and not stop_ev.is_set():
            sleep_s = (time.perf_counter() - bt0) * (100.0 - limit) / limit
            if sleep_s > 0.002:
                time.sleep(min(sleep_s, 0.5))

    exit_ev.set()
    elapsed = max(1e-6, time.perf_counter() - t0)
    if stop_ev.is_set():
        _emit({"event": "stopped", "next_nonce": nonce, "attempts": total})
    else:
        _emit({"event": "complete", "attempts": total, "time_seconds": elapsed, "hashrate": total / elapsed})


def _run_mp(task: dict[str, Any], num_workers: int) -> None:
    ctx = mp.get_context("spawn")
    start, end = int(task["start"]), int(task["end"])
    progress_every = max(1000, int(task.get("progress_every", 100000)))
    batch_size = min(50000, max(5000, (end - start) // (num_workers * 8) or 5000))

    next_batch = ctx.Value("Q", start)
    batch_lock = ctx.Lock()
    mp_stop, mp_pause, mp_found = ctx.Event(), ctx.Event(), ctx.Event()
    mp_cpu = ctx.Value("i", max(5, min(100, int(task.get("cpu_limit_pct", 100)))))
    out_q = ctx.Queue()

    stop_ev, pause_ev, exit_ev = threading.Event(), threading.Event(), threading.Event()
    cpu_lock = threading.Lock()
    cpu_ref = [int(mp_cpu.value)]

    procs = [
        ctx.Process(
            target=_mp_worker,
            args=(task, next_batch, batch_lock, batch_size, end, mp_stop, mp_pause, mp_found, mp_cpu, out_q, bool(task.get("low_priority", True))),
            daemon=True,
        )
        for _ in range(num_workers)
    ]
    for p in procs:
        p.start()
    # Start non-blocking stdin listener AFTER spawning child processes.
    threading.Thread(target=_stdin_loop, args=(stop_ev, pause_ev, cpu_ref, cpu_lock, mp_stop, mp_pause, mp_cpu, exit_ev), daemon=True).start()

    t0 = time.perf_counter()
    total, last_prog, cursor = 0, 0, start
    intervals: list[tuple[int, int]] = []
    found_msg: dict[str, Any] | None = None
    fallback_single = False

    try:
        while True:
            alive = any(p.is_alive() for p in procs)
            try:
                msg = out_q.get(timeout=0.1)
            except queue_mod.Empty:
                if not alive:
                    # If child processes died prematurely before finishing (e.g. restricted OS handle duplication),
                    # fall back cleanly to single-process hashing from cursor instead of falsely completing.
                    if not stop_ev.is_set() and not found_msg and cursor < end:
                        if any(p.exitcode not in (0, None) for p in procs):
                            fallback_single = True
                    break
                continue
            if msg["kind"] == "found":
                total += int(msg["attempts"])
                found_msg = msg
                mp_found.set(); mp_stop.set()
                while True:
                    try:
                        extra = out_q.get_nowait()
                        if extra.get("kind") == "batch":
                            total += int(extra["attempts"])
                    except queue_mod.Empty:
                        break
                break
            total += int(msg["attempts"])
            if msg.get("completed"):
                intervals.append((int(msg["start"]), int(msg["end"])))
                cursor = _advance_cursor(cursor, intervals)
            elapsed = max(1e-6, time.perf_counter() - t0)
            if total - last_prog >= progress_every:
                last_prog = total
                _emit({"event": "progress", "next_nonce": cursor, "attempts": total, "hashrate": total / elapsed, "last_hash": msg.get("last_hash") or ""})
            else:
                _emit({"event": "checkpoint", "next_nonce": cursor, "attempts": total, "hashrate": total / elapsed})
    finally:
        exit_ev.set()
        mp_stop.set()
        for p in procs:
            p.join(timeout=2.0)
        for p in procs:
            if p.is_alive():
                p.terminate()
                p.join(timeout=1.0)

    if fallback_single and not stop_ev.is_set() and not found_msg and cursor < end:
        rem_task = dict(task)
        rem_task["start"] = cursor
        rem_task["max_workers"] = 1
        _run_single(rem_task)
        return

    elapsed = max(1e-6, time.perf_counter() - t0)
    if found_msg:
        _emit({"event": "found", "status": "VALID", "is_block": bool(found_msg["is_block"]), "nonce": int(found_msg["nonce"]), "hash": str(found_msg["hash"]), "target": str(found_msg["target"]), "attempts": total, "time_seconds": elapsed, "hashrate": total / elapsed})
    elif stop_ev.is_set() or (mp_stop.is_set() and cursor < end):
        _emit({"event": "stopped", "next_nonce": cursor, "attempts": total})
    else:
        _emit({"event": "complete", "attempts": total, "time_seconds": elapsed, "hashrate": total / elapsed})


def main() -> int:
    mp.freeze_support()
    line = sys.stdin.readline()
    if not line:
        _emit({"event": "error", "message": "Missing task payload"})
        return 2
    try:
        task = json.loads(line)
        span = max(0, int(task["end"]) - int(task["start"]))
        workers = max(1, min(os.cpu_count() or 1, int(task.get("max_workers", 1))))
        if workers > 1 and span > 20_000:
            _run_mp(task, workers)
        else:
            _run_single(task)
        return 0
    except Exception as exc:
        _emit({"event": "error", "message": str(exc)})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
