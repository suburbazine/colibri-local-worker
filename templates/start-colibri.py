#!/usr/bin/env python3
"""Optional job-independent launcher for the local Colibri server.

Useful on Windows with Task Scheduler (`ColibriLocalServer`) or on Linux/macOS
via systemd/launchd. Reads `<COLI_SETUP_HOME>/setup.json`, applies an optional
`active-profile.json` + `profiles.json` override, clears any stale pidfile, and
runs the configured Colibri server headless while appending output to serve.log.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path


def _default_setup_home() -> Path:
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "colibri"
    elif sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "colibri"
    return Path.home() / ".local" / "share" / "colibri"


SETUP_HOME = Path(os.environ.get("COLI_SETUP_HOME") or _default_setup_home())
SETUP_JSON = SETUP_HOME / "setup.json"
PROFILES_JSON = SETUP_HOME / "profiles.json"
ACTIVE_PROFILE_JSON = SETUP_HOME / "active-profile.json"
LOG_FILE = SETUP_HOME / "logs" / "serve.log"
PYTHON_EXE = os.environ.get("COLI_PYTHON") or sys.executable


DEFAULT_IDLE_TIMEOUT_S = 300  # 5 minutes of inactivity before auto-parking


def _fetch_health(host: str, port: int) -> dict | None:
    shown = "127.0.0.1" if host in ("0.0.0.0", "") else host
    try:
        req = urllib.request.Request(
            f"http://{shown}:{port}/health",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def _health_ok(host: str, port: int) -> bool:
    data = _fetch_health(host, port)
    return bool(data and data.get("status") == "ok")


def _parse_idle_timeout(env: dict[str, str]) -> int:
    raw = (env.get("COLIBRI_IDLE_TIMEOUT") or "").strip()
    if not raw:
        return DEFAULT_IDLE_TIMEOUT_S
    try:
        return max(0, int(float(raw)))
    except ValueError:
        return DEFAULT_IDLE_TIMEOUT_S


def _graceful_park(proc: subprocess.Popen, launcher: str, env: dict[str, str]) -> None:
    """Gracefully stop Colibri so .coli_usage flushes and VRAM/RAM is released."""
    try:
        if ACTIVE_PROFILE_JSON.exists():
            ACTIVE_PROFILE_JSON.unlink()
    except OSError:
        pass
    stop_env = dict(env)
    stop_env["COLI_COLOR"] = "0"
    try:
        subprocess.run(
            [PYTHON_EXE, launcher, "stop"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=stop_env,
            timeout=30,
            check=False,
        )
    except Exception:
        pass
    for _ in range(20):
        if proc.poll() is not None:
            return
        time.sleep(0.5)
    if proc.poll() is None:
        if sys.platform == "win32":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        else:
            try:
                proc.kill()
            except OSError:
                pass


def _idle_park_watchdog(
    proc: subprocess.Popen,
    host: str,
    port: int,
    launcher: str,
    env: dict[str, str],
    idle_timeout_s: int,
    stop_event: threading.Event,
    log_fh,
    poll_interval_s: float = 15.0,
) -> None:
    """Park Colibri after `idle_timeout_s` seconds with zero active/queued/new requests."""
    ready_seen = False
    last_active = time.monotonic()
    last_counters: tuple[int, int, int, int] | None = None

    def _busy_and_counters(health: dict) -> tuple[bool, tuple[int, int, int, int]]:
        sched = health.get("scheduler") or {}
        active = int(sched.get("active") or 0)
        queued = int(sched.get("queued") or 0)
        live = health.get("live") or []
        counters = (
            int(sched.get("admitted") or 0),
            int(sched.get("completed") or 0),
            int(sched.get("failed") or 0),
            int(sched.get("cancelled") or 0),
        )
        return (active > 0 or queued > 0 or len(live) > 0), counters

    while not stop_event.wait(poll_interval_s):
        if proc.poll() is not None:
            return
        health = _fetch_health(host, port)
        if not health or health.get("status") != "ok":
            continue
        busy, counters = _busy_and_counters(health)
        now = time.monotonic()
        if not ready_seen:
            ready_seen = True
            last_active = now
            last_counters = counters
            continue
        if busy or counters != last_counters:
            last_active = now
            last_counters = counters
            continue
        idle_s = now - last_active
        if idle_s >= idle_timeout_s:
            recheck = _fetch_health(host, port)
            if recheck and recheck.get("status") == "ok":
                busy2, counters2 = _busy_and_counters(recheck)
                if busy2 or counters2 != last_counters:
                    last_active = time.monotonic()
                    last_counters = counters2
                    continue
            try:
                log_fh.write(
                    f"\n--- auto-park {time.strftime('%Y-%m-%d %H:%M:%S')}: "
                    f"idle {idle_s:.0f}s >= {idle_timeout_s}s "
                    f"(admitted={counters[0]}, completed={counters[1]}); "
                    f"stopping Colibri gracefully to free VRAM ---\n"
                )
                log_fh.flush()
            except Exception:
                pass
            _graceful_park(proc, launcher, env)
            return


def _clear_stale_pidfile(port: int) -> None:
    pidfile = Path(tempfile.gettempdir()) / f"coli-serve-{port}.pid"
    if not pidfile.exists():
        return
    try:
        pidfile.unlink()
    except OSError:
        pass


def _apply_profile_args(args: list[str]) -> tuple[list[str], str]:
    """Apply active-profile.json override (if present) using profiles.json."""
    profile_name = "standard"
    if ACTIVE_PROFILE_JSON.is_file():
        try:
            active = json.loads(ACTIVE_PROFILE_JSON.read_text(encoding="utf-8"))
            if isinstance(active, dict) and active.get("profile"):
                profile_name = str(active["profile"])
        except Exception:
            pass

    prof: dict | None = None
    if PROFILES_JSON.is_file():
        try:
            reg = json.loads(PROFILES_JSON.read_text(encoding="utf-8"))
            prof = (reg.get("profiles") or {}).get(profile_name)
        except Exception:
            prof = None

    if not prof or not os.path.isdir(prof.get("model_dir") or ""):
        return list(args), "standard"

    out: list[str] = []
    i = 0
    replaced_model = False
    replaced_model_id = False
    while i < len(args):
        tok = args[i]
        if tok == "--model" and i + 1 < len(args):
            out.extend(["--model", str(prof["model_dir"])])
            replaced_model = True
            i += 2
            continue
        if tok == "--model-id" and i + 1 < len(args):
            out.extend(["--model-id", str(prof["model_id"])])
            replaced_model_id = True
            i += 2
            continue
        out.append(tok)
        i += 1
    if not replaced_model:
        out.extend(["--model", str(prof["model_dir"])])
    if prof.get("model_id") and not replaced_model_id:
        out.extend(["--model-id", str(prof["model_id"])])
    return out, profile_name


def main() -> int:
    if not SETUP_JSON.is_file():
        return 2
    cfg = json.loads(SETUP_JSON.read_text(encoding="utf-8"))
    host = cfg.get("host") or "127.0.0.1"
    port = int(cfg.get("port") or 8000)

    if _health_ok(host, port):
        return 0

    _clear_stale_pidfile(port)

    launcher = cfg["launcher"]
    args, profile_name = _apply_profile_args(list(cfg.get("args") or []))
    if "--auto-tier" not in args:
        args.append("--auto-tier")
    if "--no-browser" not in args:
        args.append("--no-browser")

    env = dict(os.environ)
    env["COLI_SETUP_HOME"] = str(SETUP_HOME)
    env["PYTHONUNBUFFERED"] = "1"
    for k, v in (cfg.get("env") or {}).items():
        env[str(k)] = str(v)

    cmd = [PYTHON_EXE, launcher, *args]
    idle_timeout_s = _parse_idle_timeout(env)
    poll_s = max(1.0, float(env.get("COLIBRI_IDLE_POLL") or 15.0))

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8", errors="replace") as log_fh:
        log_fh.write(
            f"\n--- start {time.strftime('%Y-%m-%d %H:%M:%S')} "
            f"(start-colibri.py profile={profile_name} idle_park={idle_timeout_s}s): {' '.join(cmd)}\n"
        )
        log_fh.flush()
        creationflags = 0x08000000 | 0x00000200 if sys.platform == "win32" else 0
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=str(SETUP_HOME),
            creationflags=creationflags,
        )
        stop_event = threading.Event()
        watchdog: threading.Thread | None = None
        if idle_timeout_s > 0:
            watchdog = threading.Thread(
                target=_idle_park_watchdog,
                args=(proc, host, port, launcher, env, idle_timeout_s, stop_event, log_fh, poll_s),
                name="colibri-idle-park",
                daemon=True,
            )
            watchdog.start()
        try:
            return proc.wait()
        finally:
            stop_event.set()
            if watchdog is not None:
                watchdog.join(timeout=2.0)


if __name__ == "__main__":
    sys.exit(main())
