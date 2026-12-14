#!/usr/bin/env python3
"""Colibri Local Worker MCP Server (stdio, JSON-RPC 2.0, stdlib only).

Bridges Antigravity (Gemini) to the local Colibri inference server and optional
Docker development sandbox so raw hex dumps, binary slices, and large local
disassembly/coding jobs stay strictly local while Gemini remains in the loop
for contextual pre-flight evaluation and post-offload review.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
import uuid
from pathlib import Path

SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_NAME = "colibri-local-worker"
SERVER_VERSION = "1.4.1"

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

def _default_setup_home() -> str:
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return str(Path(local_app) / "colibri")
    elif sys.platform == "darwin":
        return str(Path.home() / "Library" / "Application Support" / "colibri")
    return str(Path.home() / ".local" / "share" / "colibri")


PLUGIN_ROOT = Path(os.environ.get("PLUGIN_ROOT") or Path(__file__).resolve().parent.parent)
COLIBRI_URL = os.environ.get("COLIBRI_URL", "http://127.0.0.1:8000").rstrip("/")
COLI_SETUP_HOME = os.environ.get("COLI_SETUP_HOME") or _default_setup_home()
COLI_PYTHON = os.environ.get("COLI_PYTHON") or sys.executable
COLI_SCRIPT = os.environ.get("COLI_SCRIPT") or ""
COLIBRI_TASK_NAME = os.environ.get("COLIBRI_TASK_NAME", "ColibriLocalServer")
SANDBOX_DIR = os.environ.get("COLIBRI_SANDBOX_DIR") or str(PLUGIN_ROOT / "sandbox")
AUDIT_LOG = os.environ.get("COLIBRI_AUDIT_LOG") or str(
    Path(COLI_SETUP_HOME) / "logs" / "offload-audit.jsonl"
)

_START_LOCK = threading.Lock()
_MANAGED_PROCS: list[subprocess.Popen] = []
_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, dict] = {}
JOBS_DIR = Path(COLI_SETUP_HOME) / "logs" / "jobs"
PROFILES_JSON = Path(COLI_SETUP_HOME) / "profiles.json"
ACTIVE_PROFILE_JSON = Path(COLI_SETUP_HOME) / "active-profile.json"
MAX_SYNC_WAIT_SECONDS = 150  # Safely below Antigravity's ~180s MCP tool timeout

INSTRUCTIONS = (
    "Local Colibri coding/RE worker with a mandatory Gemini-in-the-loop contextual gate. "
    "Always evaluate the user's high-level intent and file metadata (via colibri_inspect_metadata) "
    "directly in Gemini BEFORE calling colibri_analyze or colibri_agent. Only offload legitimate "
    "coding, binary-format, or authorized reverse-engineering work. Pass file paths and ranges "
    "(never raw hex dumps) and review the returned summary before integrating results."
)

# Matches dense raw hex dump lines (e.g. `00000010: 4d5a 9000 ...` or long hex runs >= 32 hex chars)
_HEX_DUMP_LINE_RE = re.compile(
    r"^\s*(?:0x)?[0-9a-fA-F]{4,16}\s*:\s*(?:[0-9a-fA-F]{2,8}[\s,]+){4,}.*$"
)
_LONG_HEX_TOKEN_RE = re.compile(r"(?:\b(?:0x)?[0-9a-fA-F]{2}\b[\s,]+){16,}")
_CONTIGUOUS_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64,}\b")


class ToolError(Exception):
    """Tool-level operational error returned with isError=True."""


def _log(*parts: object) -> None:
    print(f"[{SERVER_NAME}]", *parts, file=sys.stderr, flush=True)


def _schema(properties: dict | None = None, required: tuple[str, ...] = ()) -> dict:
    return {
        "type": "object",
        "properties": properties or {},
        "required": list(required),
        "additionalProperties": False,
    }


TOOLS = [
    {
        "name": "colibri_status",
        "title": "Colibri & Sandbox Status",
        "description": (
            "Check whether the local Colibri server (http://127.0.0.1:8000) is ready, "
            "which model and context window it is serving, and whether Docker Desktop "
            "is available for sandboxed agent runs. Optionally auto-starts Colibri."
        ),
        "inputSchema": _schema(
            {
                "auto_start": {
                    "type": "boolean",
                    "default": False,
                    "description": "Start Colibri if stopped (or recover it if wedged) and wait until ready.",
                },
                "wait_seconds": {
                    "type": "integer",
                    "minimum": 15,
                    "maximum": 300,
                    "default": 120,
                    "description": "Max seconds to wait for warmstart when auto_start is true.",
                },
                "profile": {
                    "type": "string",
                    "description": (
                        "Optional model profile to start or switch to when auto_start=true "
                        "('standard' default; 'ablib' or other profiles configured in profiles.json)."
                    ),
                },
            }
        ),
    },
    {
        "name": "colibri_start",
        "title": "Start or Recover Local Colibri Server",
        "description": (
            "Start the local Colibri inference server (or switch between configured model profiles "
            "such as 'standard' and 'ablib') using the configured Windows scheduled task when present "
            "or direct subprocess launch, and wait until /health is ready."
        ),
        "inputSchema": _schema(
            {
                "profile": {
                    "type": "string",
                    "default": "standard",
                    "description": (
                        "Model profile to load: 'standard' (default from setup.json) or an optional "
                        "profile defined in profiles.json (e.g., 'ablib' for exceptional false-refusal fallbacks)."
                    ),
                },
                "wait_seconds": {
                    "type": "integer",
                    "minimum": 15,
                    "maximum": 300,
                    "default": 120,
                    "description": "Max seconds to wait for cold post-reboot VRAM warmstart or profile swap.",
                },
                "force_restart": {
                    "type": "boolean",
                    "default": False,
                    "description": "Force-stop and cleanly restart Colibri even if /health still answers.",
                },
            }
        ),
    },
    {
        "name": "colibri_stop",
        "title": "Stop Local Colibri Server",
        "description": (
            "Gracefully shut down the local Colibri server so it flushes expert usage "
            "history (.coli_usage) and releases GPU VRAM/RAM. Pass force=true to kill a wedged engine."
        ),
        "inputSchema": _schema(
            {
                "force": {
                    "type": "boolean",
                    "default": False,
                    "description": "Force-terminate Colibri if graceful shutdown hangs on a wedged request.",
                }
            }
        ),
    },
    {
        "name": "colibri_inspect_metadata",
        "title": "Pre-Flight File Metadata Inspector",
        "description": (
            "Safe pre-flight inspection returning ONLY structural metadata (size, file type "
            "from magic bytes, line count, SHA-256 prefix) with ZERO raw hex or binary payload. "
            "Use this first so Gemini can evaluate scope and intent before offloading."
        ),
        "inputSchema": _schema(
            {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "Absolute or workspace-relative file paths to inspect.",
                }
            },
            required=("paths",),
        ),
    },
    {
        "name": "colibri_analyze",
        "title": "Offload File/Hex Analysis to Local Colibri",
        "description": (
            "Reads local files or binary byte ranges directly from disk, formats binary slices "
            "into hex locally if needed, sends them to your local Colibri server, writes "
            "the full output to output_path if given, and returns a hex-sanitized summary for "
            "Gemini post-review. Requires a Gemini contextual_review attestation."
        ),
        "inputSchema": _schema(
            {
                "task": {
                    "type": "string",
                    "description": "Specific coding or RE task for local Colibri.",
                },
                "contextual_review": {
                    "type": "string",
                    "description": (
                        "Mandatory Gemini pre-flight summary of the legitimate coding/RE context "
                        "and authorized scope evaluated before offloading."
                    ),
                },
                "files": {
                    "type": "array",
                    "maxItems": 12,
                    "description": "Local files/slices read directly from disk by the local worker.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "mode": {
                                "type": "string",
                                "enum": ["auto", "text", "hex"],
                                "default": "auto",
                            },
                            "offset": {
                                "type": "integer",
                                "minimum": 0,
                                "default": 0,
                                "description": "Byte offset for hex mode.",
                            },
                            "length": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 65536,
                                "default": 4096,
                                "description": "Max bytes for hex mode (capped at 64 KiB).",
                            },
                            "start_line": {
                                "type": "integer",
                                "minimum": 1,
                                "default": 1,
                                "description": "1-based start line for text mode.",
                            },
                            "end_line": {
                                "type": "integer",
                                "minimum": 1,
                                "default": 600,
                                "description": "1-based inclusive end line for text mode.",
                            },
                        },
                        "required": ["path"],
                        "additionalProperties": False,
                    },
                },
                "output_path": {
                    "type": "string",
                    "description": "Optional file path where full local output is written directly.",
                },
                "system_prompt": {
                    "type": "string",
                    "description": "Optional custom system prompt override for local Colibri.",
                },
                "sanitize_hex_in_response": {
                    "type": "boolean",
                    "default": True,
                    "description": (
                        "Redact dense raw hex blocks from the summary returned to Gemini while "
                        "preserving the full untouched output in output_path."
                    ),
                },
                "temperature": {
                    "type": "number",
                    "minimum": 0.0,
                    "maximum": 2.0,
                    "default": 0.2,
                },
                "max_tokens": {
                    "type": "integer",
                    "minimum": 64,
                    "maximum": 32768,
                    "default": 4096,
                },
                "thinking": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable model reasoning trace for complex analysis.",
                },
                "background": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Return a job_id immediately while Colibri runs in the background. "
                        "Use for large >10K-token prompts or poll with colibri_job_status."
                    ),
                },
                "wait_seconds": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 150,
                    "default": 120,
                    "description": (
                        "Max seconds to wait before handing off cleanly as a background job "
                        "(capped at 150s to stay below Antigravity's 180s MCP timeout)."
                    ),
                },
                "auto_start": {
                    "type": "boolean",
                    "default": True,
                },
                "profile": {
                    "type": "string",
                    "default": "standard",
                    "description": (
                        "Model profile: 'standard' (default) for all normal coding/RE work; "
                        "optional 'ablib' (configured in profiles.json) only in exceptional cases "
                        "where Gemini pre-flight confirmed legitimate authorized scope and the "
                        "standard local model false-refused (triggers an automatic VRAM swap)."
                    ),
                },
            },
            required=("task", "contextual_review"),
        ),
    },
    {
        "name": "colibri_agent",
        "title": "Run Multi-Turn Sandboxed Local Agent (Colibri)",
        "description": (
            "Delegates a multi-step coding/RE job to Claude Code CLI backed by local Colibri, "
            "running inside the isolated Docker sandbox container (when Docker is active and built) "
            "or scoped host workspace mode. Auto-hands off as a background job before the 180s MCP "
            "timeout if still running. Requires a Gemini contextual_review attestation."
        ),
        "inputSchema": _schema(
            {
                "task": {
                    "type": "string",
                    "description": "Multi-step coding/RE objective for the local agent.",
                },
                "contextual_review": {
                    "type": "string",
                    "description": (
                        "Mandatory Gemini pre-flight summary of the legitimate coding/RE context "
                        "and authorized scope evaluated before offloading."
                    ),
                },
                "workspace_path": {
                    "type": "string",
                    "description": "Local workspace directory mounted/scoped for the agent (defaults to <SANDBOX_DIR>/workspace).",
                },
                "sandbox_mode": {
                    "type": "string",
                    "enum": ["auto", "docker", "host"],
                    "default": "auto",
                    "description": (
                        "'docker' requires Docker & runs isolated in colibri-dev-sandbox; "
                        "'host' runs local Claude Code CLI with restricted workspace tools; "
                        "'auto' prefers Docker when available and built, else host."
                    ),
                },
                "allow_edits": {
                    "type": "boolean",
                    "default": False,
                    "description": "In host mode, allow Edit/Write tools in addition to Read/Grep/Glob.",
                },
                "max_turns": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 25,
                    "default": 8,
                },
                "output_path": {
                    "type": "string",
                    "description": "Optional file path where the full agent output is written.",
                },
                "sanitize_hex_in_response": {
                    "type": "boolean",
                    "default": True,
                },
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 30,
                    "maximum": 900,
                    "default": 300,
                },
                "background": {
                    "type": "boolean",
                    "default": False,
                    "description": "Return a job_id immediately while the local agent runs in the background.",
                },
                "wait_seconds": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 150,
                    "default": 120,
                    "description": (
                        "Max seconds to wait before returning a running job_id for colibri_job_status "
                        "(capped at 150s to avoid the 180s MCP timeout)."
                    ),
                },
                "auto_start": {
                    "type": "boolean",
                    "default": True,
                },
                "profile": {
                    "type": "string",
                    "default": "standard",
                    "description": (
                        "Model profile: 'standard' (default) for normal work; optional 'ablib' "
                        "(configured in profiles.json) only in exceptional Gemini-approved cases "
                        "where the standard local model false-refused."
                    ),
                },
            },
            required=("task", "contextual_review"),
        ),
    },
    {
        "name": "colibri_job_status",
        "title": "Check or Wait for Background Colibri Job",
        "description": (
            "Check progress or wait for a running background colibri_analyze / colibri_agent job "
            "without hitting Antigravity's 3-minute MCP timeout. Omit job_id to list recent jobs."
        ),
        "inputSchema": _schema(
            {
                "job_id": {
                    "type": "string",
                    "description": "Job ID returned by colibri_analyze or colibri_agent. Omit to list recent jobs.",
                },
                "wait_seconds": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 150,
                    "default": 60,
                    "description": "Seconds to wait for completion before returning current progress (0 = immediate poll).",
                },
            }
        ),
    },
]


def _http_json(url: str, payload: dict | None = None, timeout: float = 10.0) -> tuple[int, dict]:
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise ToolError(f"Colibri HTTP {exc.code}: {body[:500]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", None) or str(exc)
        raise ToolError(f"Colibri unreachable at {url}: {reason}") from exc


def _colibri_ready() -> tuple[bool, dict]:
    try:
        code, data = _http_json(f"{COLIBRI_URL}/health", timeout=2.5)
        return (code == 200 and data.get("status") == "ok"), data
    except ToolError:
        return False, {}


def _colibri_model_info() -> tuple[str, int]:
    try:
        _, models = _http_json(f"{COLIBRI_URL}/v1/models", timeout=5.0)
        entry = (models.get("data") or [{}])[0]
        return (
            entry.get("id") or "qwen4-35b-a3b-colibri",
            int(entry.get("context_length") or 65536),
        )
    except ToolError:
        return "qwen4-35b-a3b-colibri", 65536


def _docker_status() -> tuple[bool, bool]:
    """Return (daemon_running, sandbox_image_built)."""
    try:
        res = subprocess.run(
            ["docker", "info"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        if res.returncode != 0:
            return False, False
        img = subprocess.run(
            ["docker", "images", "-q", "colibri-dev-sandbox:latest"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return True, bool(img.stdout.strip())
    except Exception:
        return False, False


def _scheduled_task_exists() -> bool:
    if sys.platform != "win32" or not COLIBRI_TASK_NAME:
        return False
    try:
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", COLIBRI_TASK_NAME],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def _serve_log_tail(offset: int = 0, max_lines: int = 20) -> str:
    log_file = Path(COLI_SETUP_HOME) / "logs" / "serve.log"
    if not log_file.is_file():
        return ""
    try:
        with log_file.open("rb") as fh:
            size = log_file.stat().st_size
            seek_pos = offset if 0 <= offset <= size else max(0, size - 16384)
            fh.seek(seek_pos)
            text = fh.read().decode("utf-8", errors="replace")
        lines = text.splitlines()
        return "\n".join(lines[-max_lines:])
    except Exception:
        return ""


def _clear_stale_pidfile(port: int) -> None:
    pidfile = Path(tempfile.gettempdir()) / f"coli-serve-{port}.pid"
    if not pidfile.exists():
        return
    try:
        pidfile.unlink()
    except OSError:
        pass


def _load_profiles() -> tuple[str, dict[str, dict]]:
    default_name = "standard"
    profiles: dict[str, dict] = {}
    cfg = _load_setup_cfg()
    setup_model_dir = cfg.get("model_dir") or ""
    if setup_model_dir:
        model_meta = cfg.get("model") or {}
        profiles["standard"] = {
            "model_dir": str(setup_model_dir),
            "model_id": None,
            "display_name": str(model_meta.get("name") or model_meta.get("id") or "Colibri default (setup.json)"),
            "description": "Default model configured in Colibri setup.json.",
        }
    if PROFILES_JSON.is_file():
        try:
            data = json.loads(PROFILES_JSON.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                default_name = str(data.get("default_profile") or default_name)
                raw = data.get("profiles") or {}
                if isinstance(raw, dict):
                    for name, entry in raw.items():
                        if isinstance(entry, dict):
                            profiles[str(name)] = dict(entry)
        except Exception:
            pass
    return default_name, profiles


def _resolve_profile(profile: str | None, *, require_local_dir: bool = False) -> tuple[str, dict]:
    default_name, profiles = _load_profiles()
    name = (profile or default_name).strip()
    if name not in profiles:
        if name == default_name and not require_local_dir:
            return name, {}
        avail = ", ".join(sorted(profiles)) if profiles else "none (configure Colibri with `coli setup`)"
        raise ToolError(
            f"Unknown Colibri profile '{name}'. Available profiles: {avail}. "
            f"To add extra profiles such as 'ablib', create {PROFILES_JSON}."
        )
    entry = profiles[name]
    model_dir = entry.get("model_dir") or ""
    if model_dir and not os.path.isdir(model_dir):
        if require_local_dir or name != default_name:
            raise ToolError(
                f"Colibri profile '{name}' model directory not found: {model_dir}."
            )
    return name, entry


def _profile_from_model_id(model_id: str | None) -> str | None:
    if not model_id:
        return None
    _, profiles = _load_profiles()
    for name, entry in profiles.items():
        if entry.get("model_id") == model_id:
            return name
    return "standard" if "ablib" not in model_id.lower() else "ablib"


def _write_active_profile(profile_name: str | None) -> None:
    try:
        if not profile_name or profile_name == "standard":
            if ACTIVE_PROFILE_JSON.exists():
                ACTIVE_PROFILE_JSON.unlink()
        else:
            ACTIVE_PROFILE_JSON.parent.mkdir(parents=True, exist_ok=True)
            ACTIVE_PROFILE_JSON.write_text(
                json.dumps({"profile": profile_name, "updated": time.strftime("%Y-%m-%dT%H:%M:%S")}, indent=2),
                encoding="utf-8",
            )
    except OSError:
        pass


def _apply_profile_to_args(args: list[str], prof: dict) -> list[str]:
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
    return out


def _configured_idle_timeout() -> int:
    raw = os.environ.get("COLIBRI_IDLE_TIMEOUT")
    if not raw:
        raw = str((_load_setup_cfg().get("env") or {}).get("COLIBRI_IDLE_TIMEOUT") or "").strip()
    if not raw:
        return 300
    try:
        return max(0, int(float(raw)))
    except ValueError:
        return 300


def _idle_park_watchdog_for_proc(proc: subprocess.Popen, idle_timeout_s: int) -> None:
    if idle_timeout_s <= 0:
        return
    ready_seen = False
    last_active = time.monotonic()
    last_counters: tuple[int, int, int, int] | None = None
    poll_s = max(1.0, float(os.environ.get("COLIBRI_IDLE_POLL") or 15.0))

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

    while proc.poll() is None:
        time.sleep(poll_s)
        if proc.poll() is not None:
            return
        ready, health = _colibri_ready()
        if not ready:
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
        if now - last_active >= idle_timeout_s:
            ready2, health2 = _colibri_ready()
            if ready2:
                busy2, counters2 = _busy_and_counters(health2)
                if busy2 or counters2 != last_counters:
                    last_active = time.monotonic()
                    last_counters = counters2
                    continue
            _log(f"auto-parking Colibri after {int(now - last_active)}s idle (threshold={idle_timeout_s}s)")
            _write_active_profile(None)
            stop_res = _stop_colibri_processes(force=False)
            if not stop_res.get("stopped"):
                _stop_colibri_processes(force=True)
            return


def _spawn_direct_from_setup(profile_name: str | None = None) -> subprocess.Popen:
    setup_json = Path(COLI_SETUP_HOME) / "setup.json"
    if not setup_json.is_file():
        raise ToolError(f"Colibri setup.json not found at {setup_json}.")
    cfg = json.loads(setup_json.read_text(encoding="utf-8"))
    launcher = cfg.get("launcher") or COLI_SCRIPT
    if not os.path.isfile(COLI_PYTHON) or not os.path.isfile(launcher):
        raise ToolError(f"Cannot start Colibri: missing {COLI_PYTHON} or {launcher}.")
    port = int(cfg.get("port") or 8000)
    _clear_stale_pidfile(port)

    resolved_name, prof = _resolve_profile(profile_name, require_local_dir=True)
    args = _apply_profile_to_args(list(cfg.get("args") or []), prof) if prof.get("model_dir") else list(cfg.get("args") or [])
    if "--auto-tier" not in args:
        args.append("--auto-tier")
    if "--no-browser" not in args:
        args.append("--no-browser")

    env = dict(os.environ)
    env["COLI_SETUP_HOME"] = COLI_SETUP_HOME
    env["PYTHONUNBUFFERED"] = "1"
    for k, v in (cfg.get("env") or {}).items():
        env[str(k)] = str(v)

    cmd = [COLI_PYTHON, launcher, *args]
    log_file = Path(COLI_SETUP_HOME) / "logs" / "serve.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    log_fh = log_file.open("a", encoding="utf-8", errors="replace")
    log_fh.write(
        f"\n--- start {time.strftime('%Y-%m-%d %H:%M:%S')} (mcp direct profile={resolved_name}): {' '.join(cmd)}\n"
    )
    log_fh.flush()

    proc: subprocess.Popen | None = None
    try:
        if sys.platform == "win32":
            base_flags = 0x00000200 | 0x08000000  # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    env=env,
                    cwd=COLI_SETUP_HOME,
                    close_fds=True,
                    creationflags=base_flags | 0x01000000,  # CREATE_BREAKAWAY_FROM_JOB
                )
            except OSError:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    env=env,
                    cwd=COLI_SETUP_HOME,
                    close_fds=True,
                    creationflags=base_flags,
                )
        else:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                env=env,
                cwd=COLI_SETUP_HOME,
                close_fds=True,
                start_new_session=True,
            )
    finally:
        log_fh.close()

    _MANAGED_PROCS[:] = [p for p in _MANAGED_PROCS if p.poll() is None]
    _MANAGED_PROCS.append(proc)
    threading.Thread(target=proc.wait, name=f"reap-coli-{proc.pid}", daemon=True).start()
    idle_timeout_s = _configured_idle_timeout()
    if idle_timeout_s > 0:
        threading.Thread(
            target=_idle_park_watchdog_for_proc,
            args=(proc, idle_timeout_s),
            name=f"idle-park-coli-{proc.pid}",
            daemon=True,
        ).start()
    return proc


def _is_engine_wedged(health: dict | None) -> tuple[bool, str | None]:
    """Detect a Colibri engine stuck in a spin-loop (e.g., after client cancel during decode)."""
    if not isinstance(health, dict):
        return False, None
    sched = health.get("scheduler") or {}
    cancelled = int(sched.get("cancelled") or 0)
    for item in health.get("live") or []:
        if not isinstance(item, dict):
            continue
        state = item.get("state")
        elapsed_s = float(item.get("elapsed_s") or 0.0)
        read_s = float(item.get("read_s") or 0.0)
        tokens = int(item.get("tokens") or 0)
        tok_s_now = float(item.get("tok_s_now") or 0.0)
        write_s = max(0.0, elapsed_s - read_s)
        if state == "writing" and tokens > 0 and write_s >= 90.0 and tok_s_now < 0.15:
            return (
                True,
                f"Engine stalled in 'writing' state (tokens={tokens}, elapsed={elapsed_s:.1f}s, "
                f"tok_s_now={tok_s_now:.3f}, cancelled={cancelled})",
            )
    return False, None


def _load_setup_cfg() -> dict:
    try:
        return json.loads((Path(COLI_SETUP_HOME) / "setup.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _colibri_port() -> int:
    try:
        return int(_load_setup_cfg().get("port") or 8000)
    except Exception:
        return 8000


def _colibri_launcher() -> str:
    launcher = _load_setup_cfg().get("launcher")
    if launcher and os.path.isfile(launcher):
        return str(launcher)
    if COLI_SCRIPT and os.path.isfile(COLI_SCRIPT):
        return COLI_SCRIPT
    runtime_root = Path(COLI_SETUP_HOME) / "runtime"
    if runtime_root.is_dir():
        candidates = sorted(runtime_root.glob("colibri-*/coli"), reverse=True)
        for cand in candidates:
            if cand.is_file():
                return str(cand)
    return COLI_SCRIPT or "coli"


def _colibri_engine_exe() -> str:
    engine = _load_setup_cfg().get("engine")
    if engine:
        name = Path(str(engine)).name
        if name:
            return name
    return "qwen38.exe"


def _stop_colibri_processes(force: bool = False) -> dict:
    port = _colibri_port()
    launcher = _colibri_launcher()
    engine_exe = _colibri_engine_exe()
    env = dict(os.environ)
    env["COLI_SETUP_HOME"] = COLI_SETUP_HOME
    env["COLI_COLOR"] = "0"

    graceful_out = ""
    graceful_rc = None
    try:
        res = subprocess.run(
            [COLI_PYTHON, launcher, "stop"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=15 if force else 60,
            check=False,
        )
        graceful_rc = res.returncode
        graceful_out = (res.stdout + "\n" + res.stderr).strip()
    except subprocess.TimeoutExpired:
        graceful_out = "Graceful `coli stop` timed out."

    time.sleep(0.6)
    still_up, _ = _colibri_ready()
    forced_actions: list[str] = []

    if force and (still_up or graceful_rc != 0):
        pidfile = Path(tempfile.gettempdir()) / f"coli-serve-{port}.pid"
        pid = None
        if pidfile.is_file():
            try:
                pid = int(pidfile.read_text(encoding="utf-8").split()[0])
            except Exception:
                pid = None
        if sys.platform == "win32":
            if pid:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(pid)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
                forced_actions.append(f"taskkill /F /T /PID {pid}")
            # Also terminate any orphaned engine binary still pinning VRAM
            subprocess.run(
                ["taskkill", "/F", "/IM", engine_exe],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            forced_actions.append(f"taskkill /F /IM {engine_exe}")
            if _scheduled_task_exists():
                subprocess.run(
                    ["schtasks", "/End", "/TN", COLIBRI_TASK_NAME],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
                forced_actions.append(f"schtasks /End /TN {COLIBRI_TASK_NAME}")
        else:
            if pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                    forced_actions.append(f"kill -9 {pid}")
                except OSError:
                    pass
            subprocess.run(
                ["pkill", "-9", "-x", engine_exe],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            forced_actions.append(f"pkill -9 -x {engine_exe}")
        _clear_stale_pidfile(port)
        for _ in range(10):
            still_up, _ = _colibri_ready()
            if not still_up:
                break
            time.sleep(0.5)

    return {
        "stopped": not still_up,
        "exit_code": graceful_rc,
        "forced_actions": forced_actions,
        "output": graceful_out[:600],
    }


def _ensure_colibri(
    auto_start: bool, wait_seconds: int = 120, profile: str | None = "standard"
) -> tuple[str, int]:
    model_id, ctx_len, _ = _ensure_colibri_detailed(
        auto_start=auto_start, wait_seconds=wait_seconds, profile=profile
    )
    return model_id, ctx_len


def _ensure_colibri_detailed(
    auto_start: bool,
    wait_seconds: int = 120,
    force_restart: bool = False,
    profile: str | None = "standard",
) -> tuple[str, int, str]:
    target_name, target_prof = _resolve_profile(profile) if profile is not None else _resolve_profile(None)
    enforce_profile = profile is not None

    ready, health = _colibri_ready()
    wedged, wedged_reason = _is_engine_wedged(health) if ready else (False, None)
    if ready and not wedged and not force_restart:
        model_id, ctx_len = _colibri_model_info()
        current_profile = _profile_from_model_id(model_id)
        if not enforce_profile or current_profile == target_name:
            return model_id, ctx_len, "already_running"
        if not auto_start:
            raise ToolError(
                f"Colibri is running profile '{current_profile}' ({model_id}), but profile "
                f"'{target_name}' was requested with auto_start=false. Call "
                f"colibri_start(profile='{target_name}') or pass auto_start=true."
            )
    if not ready and not auto_start and not force_restart:
        raise ToolError(
            f"Colibri server is not running at {COLIBRI_URL}. "
            f"Start it via colibri_start(profile='{target_name}') or colibri_status(auto_start=true)."
        )
    if ready and wedged and not auto_start and not force_restart:
        raise ToolError(
            f"Colibri engine is wedged: {wedged_reason}. "
            "Call colibri_start(force_restart=true) to recover."
        )

    with _START_LOCK:
        ready, health = _colibri_ready()
        wedged, wedged_reason = _is_engine_wedged(health) if ready else (False, None)
        current_profile = None
        if ready:
            model_id, ctx_len = _colibri_model_info()
            current_profile = _profile_from_model_id(model_id)
            if not wedged and not force_restart and (not enforce_profile or current_profile == target_name):
                return model_id, ctx_len, "already_running"

        needs_switch = bool(ready and enforce_profile and current_profile != target_name)
        recovered_prefix = ""
        if ready and (wedged or force_restart or needs_switch):
            target_name, target_prof = _resolve_profile(target_name, require_local_dir=True)
            _log(
                f"restarting Colibri (force={force_restart}, wedged={wedged}, "
                f"switch={current_profile}->{target_name}: {wedged_reason})"
            )
            if needs_switch and not wedged and not force_restart:
                stop_res = _stop_colibri_processes(force=False)
                if not stop_res.get("stopped"):
                    _stop_colibri_processes(force=True)
                recovered_prefix = f"switched_{current_profile}_to_{target_name}_"
            else:
                _stop_colibri_processes(force=True)
                recovered_prefix = "recovered_wedged_" if wedged else "restarted_"
        elif not ready and _scheduled_task_exists():
            # Ensure a dead/stale task instance won't block MultipleInstances=IgnoreNew
            subprocess.run(
                ["schtasks", "/End", "/TN", COLIBRI_TASK_NAME],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )

        _write_active_profile(target_name)

        log_file = Path(COLI_SETUP_HOME) / "logs" / "serve.log"
        log_offset = log_file.stat().st_size if log_file.is_file() else 0

        launch_method = "direct_popen"
        managed_proc: subprocess.Popen | None = None

        if _scheduled_task_exists():
            res = subprocess.run(
                ["schtasks", "/Run", "/TN", COLIBRI_TASK_NAME],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if res.returncode == 0:
                launch_method = "scheduled_task"
            else:
                _log(f"schtasks /Run failed (rc={res.returncode}): {res.stderr.strip()}; falling back to direct Popen")

        if launch_method != "scheduled_task":
            managed_proc = _spawn_direct_from_setup(target_name)

        expected_model_id = target_prof.get("model_id")
        deadline = time.time() + max(15, int(wait_seconds))
        while time.time() < deadline:
            ready, _ = _colibri_ready()
            if ready:
                model_id, ctx_len = _colibri_model_info()
                if not expected_model_id or model_id == expected_model_id:
                    return model_id, ctx_len, f"{recovered_prefix}{launch_method}"
            if managed_proc is not None and managed_proc.poll() is not None:
                tail = _serve_log_tail(log_offset)
                raise ToolError(
                    f"Colibri exited immediately (code {managed_proc.returncode}). "
                    f"Log tail ({log_file}):\n{tail}"
                )
            time.sleep(1.0)

        tail = _serve_log_tail(log_offset)
        raise ToolError(
            f"Colibri did not become ready for profile '{target_name}' within {wait_seconds}s "
            f"via {recovered_prefix}{launch_method}. Log tail ({log_file}):\n{tail}"
        )


def _detect_magic(head: bytes) -> str:
    if head.startswith(b"MZ"):
        return "PE/COFF Windows binary (MZ)"
    if head.startswith(b"\x7fELF"):
        return "ELF binary"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O binary"
    if head.startswith(b"PK\x03\x04"):
        return "ZIP/JAR/APK archive"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image"
    if head.startswith(b"%PDF-"):
        return "PDF document"
    if head.startswith(b"SQLite format 3\x00"):
        return "SQLite database"
    if b"\x00" in head:
        return "binary data"
    try:
        head.decode("utf-8")
        return "UTF-8 text"
    except UnicodeDecodeError:
        return "binary or non-UTF8 data"


def _is_binary_bytes(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _format_hexdump(data: bytes, base_offset: int) -> str:
    lines = []
    for rel in range(0, len(data), 16):
        chunk = data[rel : rel + 16]
        hex_cols = " ".join(f"{b:02x}" for b in chunk)
        ascii_cols = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{base_offset + rel:08x}: {hex_cols:<47}  |{ascii_cols}|")
    return "\n".join(lines)


def _sanitize_hex(text: str) -> tuple[str, int]:
    """Redact dense raw hex lines/runs when returning summaries to cloud context."""
    redacted_lines = 0
    out_lines: list[str] = []
    for line in text.splitlines():
        if _HEX_DUMP_LINE_RE.match(line):
            redacted_lines += 1
            continue
        cleaned = _LONG_HEX_TOKEN_RE.sub("[<raw hex bytes redacted; see output_path>] ", line)
        cleaned = _CONTIGUOUS_HEX_RE.sub("[<long hex blob redacted; see output_path>]", cleaned)
        if cleaned != line:
            redacted_lines += 1
        out_lines.append(cleaned)
    result = "\n".join(out_lines)
    if redacted_lines:
        result += (
            f"\n\n[sanitized {redacted_lines} raw hex line(s)/blob(s) from cloud response; "
            "full untouched output is preserved locally]"
        )
    return result, redacted_lines


def _audit(event: dict) -> None:
    try:
        p = Path(AUDIT_LOG)
        p.parent.mkdir(parents=True, exist_ok=True)
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **event}
        with p.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def _require_context_review(args: dict) -> str:
    review = (args.get("contextual_review") or "").strip()
    if len(review) < 12:
        raise ToolError(
            "Missing or too-brief `contextual_review`. Gemini must evaluate and summarize "
            "the legitimate coding/RE context and authorized scope before offloading to Colibri."
        )
    return review


def handle_status(args: dict, _notify) -> dict:
    auto_start = bool(args.get("auto_start", False))
    wait_seconds = int(args.get("wait_seconds", 120))
    req_profile = args.get("profile")
    ready, health = _colibri_ready()
    wedged, wedged_reason = _is_engine_wedged(health) if ready else (False, None)
    launch_method = None
    if auto_start:
        cur_mid, _ = _colibri_model_info() if ready else (None, None)
        cur_prof = _profile_from_model_id(cur_mid) if ready else None
        if not ready or wedged or (req_profile and cur_prof != req_profile):
            _, _, launch_method = _ensure_colibri_detailed(
                auto_start=True, wait_seconds=wait_seconds, profile=req_profile
            )
            ready, health = _colibri_ready()
            wedged, wedged_reason = _is_engine_wedged(health) if ready else (False, None)
    model_id, ctx = _colibri_model_info() if ready else (None, None)
    active_profile = _profile_from_model_id(model_id) if ready else None
    _, profiles = _load_profiles()
    avail_profiles = {
        name: {
            "model_id": entry.get("model_id"),
            "installed": os.path.isdir(entry.get("model_dir") or ""),
            "display_name": entry.get("display_name"),
        }
        for name, entry in profiles.items()
    }
    docker_up, image_ready = _docker_status()
    return {
        "colibri_url": COLIBRI_URL,
        "colibri_ready": ready,
        "engine_wedged": wedged,
        "wedged_reason": wedged_reason,
        "launch_method": launch_method,
        "scheduled_task_installed": _scheduled_task_exists(),
        "idle_timeout_seconds": _configured_idle_timeout(),
        "active_profile": active_profile,
        "available_profiles": avail_profiles,
        "model_id": model_id,
        "context_length": ctx,
        "health": health if ready else None,
        "docker_daemon_running": docker_up,
        "sandbox_image_built": image_ready,
        "sandbox_dir": SANDBOX_DIR,
    }


def handle_start(args: dict, _notify) -> dict:
    wait_seconds = int(args.get("wait_seconds", 120))
    force_restart = bool(args.get("force_restart", False))
    profile = args.get("profile") or "standard"
    t0 = time.time()
    model_id, ctx, launch_method = _ensure_colibri_detailed(
        auto_start=True, wait_seconds=wait_seconds, force_restart=force_restart, profile=profile
    )
    ready, health = _colibri_ready()
    wedged, wedged_reason = _is_engine_wedged(health) if ready else (False, None)
    return {
        "colibri_url": COLIBRI_URL,
        "colibri_ready": ready,
        "active_profile": _profile_from_model_id(model_id),
        "engine_wedged": wedged,
        "wedged_reason": wedged_reason,
        "launch_method": launch_method,
        "elapsed_seconds": round(time.time() - t0, 2),
        "model_id": model_id,
        "context_length": ctx,
        "health": health if ready else None,
    }


def handle_stop(args: dict, _notify) -> dict:
    force = bool(args.get("force", False))
    _write_active_profile(None)  # Reset next cold boot back to 'standard'
    ready, _ = _colibri_ready()
    if not ready and not force:
        return {"stopped": True, "was_running": False, "note": "Colibri was already stopped."}
    res = _stop_colibri_processes(force=force)
    return {"was_running": ready, **res}


def handle_inspect_metadata(args: dict, _notify) -> dict:
    paths = args.get("paths") or []
    results = []
    for raw_path in paths:
        p = Path(raw_path).expanduser()
        if not p.exists():
            results.append({"path": str(p), "exists": False})
            continue
        if p.is_dir():
            entries = sorted(x.name for x in p.iterdir())[:50]
            results.append(
                {
                    "path": str(p.resolve()),
                    "exists": True,
                    "is_dir": True,
                    "sample_entries": entries,
                }
            )
            continue
        size = p.stat().st_size
        with p.open("rb") as fh:
            head = fh.read(4096)
        magic = _detect_magic(head)
        sha = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                sha.update(chunk)
        item: dict = {
            "path": str(p.resolve()),
            "exists": True,
            "is_dir": False,
            "size_bytes": size,
            "detected_type": magic,
            "sha256_prefix": sha.hexdigest()[:16],
        }
        if magic == "UTF-8 text" and size <= 50 * 1024 * 1024:
            with p.open("rb") as fh:
                item["line_count"] = sum(1 for _ in fh)
        results.append(item)
    return {"files": results}


def _persist_job(job: dict) -> None:
    try:
        JOBS_DIR.mkdir(parents=True, exist_ok=True)
        snap = {k: v for k, v in job.items() if not k.startswith("_")}
        (JOBS_DIR / f"{job['job_id']}.json").write_text(
            json.dumps(snap, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    except Exception:
        pass


def _job_progress_view(job: dict) -> dict:
    elapsed = round(
        (job["finished_at"] or time.time()) - job["started_at"], 2
    )
    view = {
        "status": job["status"],
        "job_id": job["job_id"],
        "tool": job["tool"],
        "phase": job.get("phase"),
        "elapsed_seconds": elapsed,
        "chunks_streamed": job.get("chunks_streamed", 0),
        "chars_streamed": job.get("chars_streamed", 0),
        "output_path": job.get("output_path"),
    }
    if job["status"] == "running":
        view["next_step"] = (
            f"Colibri is still working in the background. Call "
            f"colibri_job_status(job_id='{job['job_id']}', wait_seconds=90) "
            "to wait for completion without hitting Antigravity's 3-minute MCP timeout."
        )
    return view


def _run_managed_job(
    tool_name: str,
    worker_fn,
    output_path: str | None,
    background: bool,
    wait_seconds: int,
) -> dict:
    job_id = f"job_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    done_event = threading.Event()
    job: dict = {
        "job_id": job_id,
        "tool": tool_name,
        "status": "running",
        "phase": "starting",
        "started_at": time.time(),
        "finished_at": None,
        "chunks_streamed": 0,
        "chars_streamed": 0,
        "output_path": str(Path(output_path).expanduser().resolve()) if output_path else None,
        "result": None,
        "error": None,
        "_done": done_event,
    }
    with _JOBS_LOCK:
        _JOBS[job_id] = job
        # Keep in-memory registry bounded to the 40 most recent jobs
        if len(_JOBS) > 40:
            oldest = sorted(_JOBS.values(), key=lambda j: j["started_at"])[:-40]
            for old in oldest:
                if old["status"] != "running":
                    _JOBS.pop(old["job_id"], None)
    _persist_job(job)

    def _runner() -> None:
        try:
            res = worker_fn(job)
            job["result"] = res
            job["status"] = "completed"
            job["phase"] = "done"
            job["finished_at"] = time.time()
            if isinstance(res, dict) and res.get("output_path"):
                job["output_path"] = res["output_path"]
        except Exception as exc:
            job["error"] = f"{type(exc).__name__}: {exc}" if not isinstance(exc, ToolError) else str(exc)
            job["status"] = "failed"
            job["phase"] = "failed"
            job["finished_at"] = time.time()
            if not isinstance(exc, ToolError):
                _log(traceback.format_exc())
        finally:
            _persist_job(job)
            done_event.set()

    threading.Thread(target=_runner, name=f"coli-{job_id}", daemon=True).start()

    bounded_wait = 0 if background else max(0, min(MAX_SYNC_WAIT_SECONDS, int(wait_seconds)))
    if bounded_wait > 0:
        done_event.wait(timeout=bounded_wait)

    if job["status"] == "completed":
        return {"status": "completed", "job_id": job_id, **job["result"]}
    if job["status"] == "failed":
        raise ToolError(job["error"] or "Colibri job failed.")
    return _job_progress_view(job)


def _http_stream_chat(payload: dict, job: dict, timeout: float = 900.0) -> tuple[str, dict]:
    """Stream /v1/chat/completions via SSE so long prefills keep alive and progress updates live."""
    req_payload = dict(payload)
    req_payload["stream"] = True
    req_payload["stream_options"] = {"include_usage": True}

    req = urllib.request.Request(
        f"{COLIBRI_URL}/v1/chat/completions",
        data=json.dumps(req_payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "text/event-stream"},
        method="POST",
    )
    job["phase"] = "prefilling"
    _persist_job(job)

    content_parts: list[str] = []
    usage: dict = {}
    last_persist = time.time()

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line or line.startswith(":"):
                    # Keepalive comment during long prefill
                    continue
                if not line.startswith("data:"):
                    continue
                data_str = line[5:].strip()
                if data_str == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_str)
                except json.JSONDecodeError:
                    continue
                if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
                    usage = chunk["usage"]
                choices = chunk.get("choices") or []
                if choices:
                    delta = choices[0].get("delta") or {}
                    rc = delta.get("reasoning_content")
                    if rc:
                        job["phase"] = "thinking"
                        job["chunks_streamed"] += 1
                        job["chars_streamed"] += len(rc)
                    piece = delta.get("content")
                    if piece:
                        job["phase"] = "generating"
                        content_parts.append(piece)
                        job["chunks_streamed"] += 1
                        job["chars_streamed"] += len(piece)
                now = time.time()
                if now - last_persist >= 2.0:
                    _persist_job(job)
                    last_persist = now
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise ToolError(f"Colibri HTTP {exc.code}: {body[:500]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", None) or str(exc)
        raise ToolError(f"Colibri stream error: {reason}") from exc

    return "".join(content_parts), usage


def handle_job_status(args: dict, _notify) -> dict:
    job_id = (args.get("job_id") or "").strip()
    wait_seconds = max(0, min(MAX_SYNC_WAIT_SECONDS, int(args.get("wait_seconds", 60))))

    if not job_id:
        with _JOBS_LOCK:
            mem_jobs = [_job_progress_view(j) for j in sorted(_JOBS.values(), key=lambda x: x["started_at"], reverse=True)]
        return {"jobs": mem_jobs[:20]}

    with _JOBS_LOCK:
        job = _JOBS.get(job_id)

    if job is None:
        disk_file = JOBS_DIR / f"{job_id}.json"
        if disk_file.is_file():
            data = json.loads(disk_file.read_text(encoding="utf-8"))
            if data.get("status") == "completed" and isinstance(data.get("result"), dict):
                return {"status": "completed", "job_id": job_id, **data["result"]}
            return data
        raise ToolError(f"Unknown job_id: {job_id}")

    if job["status"] == "running" and wait_seconds > 0:
        job["_done"].wait(timeout=wait_seconds)

    if job["status"] == "completed":
        return {"status": "completed", "job_id": job_id, **job["result"]}
    if job["status"] == "failed":
        raise ToolError(job["error"] or f"Job {job_id} failed.")
    return _job_progress_view(job)


def handle_analyze(args: dict, _notify) -> dict:
    review = _require_context_review(args)
    task = (args.get("task") or "").strip()
    if not task:
        raise ToolError("`task` must be a non-empty string.")

    profile_name, _ = _resolve_profile(args.get("profile") or "standard")
    auto_start = bool(args.get("auto_start", True))

    file_specs = args.get("files") or []
    sections: list[str] = []
    loaded_files: list[dict] = []

    for spec in file_specs:
        p = Path(spec["path"]).expanduser()
        if not p.is_file():
            raise ToolError(f"File not found: {p}")
        size = p.stat().st_size
        with p.open("rb") as fh:
            probe = fh.read(2048)
        mode = spec.get("mode", "auto")
        if mode == "auto":
            mode = "hex" if _is_binary_bytes(probe) else "text"

        if mode == "hex":
            offset = int(spec.get("offset", 0))
            length = min(int(spec.get("length", 4096)), 65536)
            with p.open("rb") as fh:
                fh.seek(offset)
                raw = fh.read(length)
            body = _format_hexdump(raw, offset)
            header = (
                f"### File: {p.resolve()} (binary hex slice: offset=0x{offset:x}, "
                f"read={len(raw)} of {size} bytes, type={_detect_magic(probe)})"
            )
            sections.append(f"{header}\n```text\n{body}\n```")
            loaded_files.append(
                {"path": str(p.resolve()), "mode": "hex", "offset": offset, "bytes_read": len(raw)}
            )
        else:
            start_line = max(1, int(spec.get("start_line", 1)))
            end_line = max(start_line, int(spec.get("end_line", 600)))
            selected: list[str] = []
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for idx, line in enumerate(fh, 1):
                    if idx < start_line:
                        continue
                    if idx > end_line:
                        break
                    selected.append(f"{idx}: {line.rstrip()}")
            body = "\n".join(selected)
            header = (
                f"### File: {p.resolve()} (text lines {start_line}-{start_line + max(0, len(selected) - 1)})"
            )
            sections.append(f"{header}\n```text\n{body}\n```")
            loaded_files.append(
                {
                    "path": str(p.resolve()),
                    "mode": "text",
                    "start_line": start_line,
                    "lines_read": len(selected),
                }
            )

    default_sys = (
        "You are a local software engineering and reverse-engineering specialist running on Colibri. "
        "Provide accurate, concise, structured technical outputs (structs, parsers, annotated logic, "
        "or clear Markdown analysis). Cite exact file offsets, symbols, or line numbers."
    )
    user_prompt = f"## Task\n{task}\n"
    if sections:
        user_prompt += "\n## Local File Context\n\n" + "\n\n".join(sections)

    payload_template: dict = {
        "messages": [
            {"role": "system", "content": args.get("system_prompt") or default_sys},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": float(args.get("temperature", 0.2)),
        "max_tokens": int(args.get("max_tokens", 4096)),
        # Explicitly send enable_thinking (Qwen4 defaults to thinking=True when omitted)
        "enable_thinking": bool(args.get("thinking", False)),
    }

    output_path = args.get("output_path")
    sanitize = bool(args.get("sanitize_hex_in_response", True))
    background = bool(args.get("background", False))
    wait_seconds = int(args.get("wait_seconds", 120))

    def _work(job: dict) -> dict:
        t0 = time.time()
        job["phase"] = f"loading_profile:{profile_name}"
        _persist_job(job)
        model_id, ctx_len, launch_method = _ensure_colibri_detailed(
            auto_start=auto_start, wait_seconds=180, profile=profile_name
        )
        payload = {"model": model_id, **payload_template}
        content, usage = _http_stream_chat(payload, job, timeout=900.0)
        elapsed = round(time.time() - t0, 2)

        written_to = None
        if output_path:
            out_file = Path(output_path).expanduser()
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(content, encoding="utf-8")
            written_to = str(out_file.resolve())

        returned_text = content
        redacted_count = 0
        if sanitize:
            returned_text, redacted_count = _sanitize_hex(returned_text)

        truncated = False
        if written_to and len(returned_text) > 4000:
            returned_text = returned_text[:4000] + "\n\n...[truncated; full output saved to output_path]"
            truncated = True
        elif len(returned_text) > 12000:
            returned_text = returned_text[:12000] + "\n\n...[truncated; specify output_path to save full text]"
            truncated = True

        _audit(
            {
                "tool": "colibri_analyze",
                "job_id": job["job_id"],
                "contextual_review": review,
                "profile": profile_name,
                "model_id": model_id,
                "launch_method": launch_method,
                "files": loaded_files,
                "output_path": written_to,
                "usage": usage,
                "elapsed_s": elapsed,
            }
        )

        return {
            "profile": profile_name,
            "model_id": model_id,
            "launch_method": launch_method,
            "context_length": ctx_len,
            "elapsed_seconds": elapsed,
            "usage": usage,
            "files_loaded": loaded_files,
            "output_path": written_to,
            "hex_redacted_blocks": redacted_count,
            "summary_truncated": truncated,
            "response": returned_text,
        }

    return _run_managed_job("colibri_analyze", _work, output_path, background, wait_seconds)


def handle_agent(args: dict, _notify) -> dict:
    review = _require_context_review(args)
    task = (args.get("task") or "").strip()
    if not task:
        raise ToolError("`task` must be a non-empty string.")

    profile_name, _ = _resolve_profile(args.get("profile") or "standard")
    auto_start = bool(args.get("auto_start", True))
    ws = Path(args.get("workspace_path") or (Path(SANDBOX_DIR) / "workspace")).expanduser()
    ws.mkdir(parents=True, exist_ok=True)
    ws_resolved = str(ws.resolve())

    requested_mode = args.get("sandbox_mode", "auto")
    docker_up, image_ready = _docker_status()

    if requested_mode == "docker":
        if not docker_up:
            raise ToolError(
                "Docker daemon is not running. Start Docker first, or pass sandbox_mode='host'."
            )
        if not image_ready:
            raise ToolError(
                "Docker sandbox image 'colibri-dev-sandbox:latest' is not built yet. "
                f"Build it from {SANDBOX_DIR} (`docker compose build`) once Docker is running."
            )
        actual_mode = "docker"
    elif requested_mode == "auto":
        actual_mode = "docker" if (docker_up and image_ready) else "host"
    else:
        actual_mode = "host"

    max_turns = max(1, min(25, int(args.get("max_turns", 8))))
    timeout_s = max(30, min(900, int(args.get("timeout_seconds", 300))))
    allow_edits = bool(args.get("allow_edits", False))
    output_path = args.get("output_path")
    sanitize = bool(args.get("sanitize_hex_in_response", True))
    background = bool(args.get("background", False))
    wait_seconds = int(args.get("wait_seconds", 120))

    def _work(job: dict) -> dict:
        t0 = time.time()
        job["phase"] = f"loading_profile:{profile_name}"
        _persist_job(job)
        model_id, ctx_len, launch_method = _ensure_colibri_detailed(
            auto_start=auto_start, wait_seconds=180, profile=profile_name
        )
        job["phase"] = f"agent_{actual_mode}"
        _persist_job(job)
        if actual_mode == "docker":
            env = dict(os.environ)
            env["SANDBOX_WORKSPACE"] = ws_resolved
            env["COLI_MODEL_ID"] = model_id
            env["COLI_CTX"] = str(ctx_len)
            cmd = [
                "docker",
                "compose",
                "-f",
                str(Path(SANDBOX_DIR) / "docker-compose.yml"),
                "run",
                "--rm",
                "-T",
                "sandbox",
                "claude",
                "-p",
                task,
                "--output-format",
                "text",
                "--max-turns",
                str(max_turns),
                "--no-session-persistence",
                "--dangerously-skip-permissions",
            ]
            proc = subprocess.run(
                cmd,
                cwd=SANDBOX_DIR,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        else:
            allowed_tools = "Read,Grep,Glob,Edit,Write" if allow_edits else "Read,Grep,Glob"
            env = dict(os.environ)
            env.update(
                {
                    "ANTHROPIC_BASE_URL": COLIBRI_URL,
                    "ANTHROPIC_API_KEY": "colibri-local",
                    "ANTHROPIC_AUTH_TOKEN": "colibri-local",
                    "ANTHROPIC_MODEL": model_id,
                    "ANTHROPIC_DEFAULT_SONNET_MODEL": model_id,
                    "ANTHROPIC_DEFAULT_OPUS_MODEL": model_id,
                    "ANTHROPIC_DEFAULT_HAIKU_MODEL": model_id,
                    "CLAUDE_CODE_SUBAGENT_MODEL": model_id,
                    "CLAUDE_CODE_MAX_CONTEXT_TOKENS": str(ctx_len),
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                    "DISABLE_TELEMETRY": "1",
                    "DISABLE_ERROR_REPORTING": "1",
                }
            )
            cmd = [
                "claude",
                "-p",
                task,
                "--output-format",
                "text",
                "--max-turns",
                str(max_turns),
                "--no-session-persistence",
                "--allowedTools",
                allowed_tools,
            ]
            proc = subprocess.run(
                cmd,
                cwd=ws_resolved,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )

        elapsed = round(time.time() - t0, 2)
        raw_out = (proc.stdout or "").strip()
        raw_err = (proc.stderr or "").strip()

        written_to = None
        if output_path:
            out_file = Path(output_path).expanduser()
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(raw_out, encoding="utf-8")
            written_to = str(out_file.resolve())

        returned = raw_out
        redacted_count = 0
        if sanitize:
            returned, redacted_count = _sanitize_hex(returned)

        if len(returned) > 6000:
            returned = returned[:6000] + "\n\n...[truncated; set output_path to preserve full output]"

        _audit(
            {
                "tool": "colibri_agent",
                "job_id": job["job_id"],
                "contextual_review": review,
                "profile": profile_name,
                "model_id": model_id,
                "launch_method": launch_method,
                "sandbox_mode": actual_mode,
                "workspace_path": ws_resolved,
                "allow_edits": allow_edits,
                "exit_code": proc.returncode,
                "output_path": written_to,
                "elapsed_s": elapsed,
            }
        )

        if proc.returncode != 0 and not raw_out:
            raise ToolError(f"Local agent failed (exit {proc.returncode}): {raw_err[:600]}")

        return {
            "profile": profile_name,
            "model_id": model_id,
            "launch_method": launch_method,
            "sandbox_mode_used": actual_mode,
            "workspace_path": ws_resolved,
            "exit_code": proc.returncode,
            "elapsed_seconds": elapsed,
            "output_path": written_to,
            "hex_redacted_blocks": redacted_count,
            "response": returned,
            "stderr_note": raw_err[:300] if proc.returncode != 0 else None,
        }

    return _run_managed_job("colibri_agent", _work, output_path, background, wait_seconds)


HANDLERS = {
    "colibri_status": handle_status,
    "colibri_start": handle_start,
    "colibri_stop": handle_stop,
    "colibri_inspect_metadata": handle_inspect_metadata,
    "colibri_analyze": handle_analyze,
    "colibri_agent": handle_agent,
    "colibri_job_status": handle_job_status,
}


class Server:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []

    def send(self, payload: dict) -> None:
        encoded = json.dumps(payload, ensure_ascii=False) + "\n"
        with self._lock:
            sys.stdout.write(encoded)
            sys.stdout.flush()

    def result(self, msg_id, data: dict) -> None:
        self.send({"jsonrpc": "2.0", "id": msg_id, "result": data})

    def error(self, msg_id, code: int, message: str) -> None:
        self.send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}})

    def handle_line(self, line: str) -> None:
        line = line.strip()
        if not line:
            return
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            self.error(None, PARSE_ERROR, f"invalid JSON: {exc}")
            return
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            self.error(message.get("id") if isinstance(message, dict) else None, INVALID_REQUEST, "invalid request")
            return
        method = message.get("method")
        if method is None:
            return
        if "id" not in message:
            return
        msg_id = message["id"]
        params = message.get("params") or {}

        if method == "initialize":
            requested = params.get("protocolVersion") if isinstance(params, dict) else None
            version = requested if requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            self.result(
                msg_id,
                {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "title": "Colibri Local Worker",
                        "version": SERVER_VERSION,
                    },
                    "instructions": INSTRUCTIONS,
                },
            )
        elif method == "ping":
            self.result(msg_id, {})
        elif method == "tools/list":
            self.result(msg_id, {"tools": TOOLS})
        elif method == "tools/call":
            self._threads = [t for t in self._threads if t.is_alive()]
            t = threading.Thread(target=self._run_tool, args=(msg_id, params), daemon=True)
            self._threads.append(t)
            t.start()
        elif method in ("resources/list", "prompts/list"):
            self.result(msg_id, {method.split("/")[0]: []})
        else:
            self.error(msg_id, METHOD_NOT_FOUND, f"method not found: {method}")

    def _run_tool(self, msg_id, params: dict) -> None:
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            self.error(msg_id, INVALID_PARAMS, "tools/call requires a tool name")
            return
        name = params["name"]
        if name not in HANDLERS:
            self.error(msg_id, INVALID_PARAMS, f"unknown tool: {name}")
            return
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            self.error(msg_id, INVALID_PARAMS, "arguments must be an object")
            return
        try:
            data = HANDLERS[name](arguments, None)
            self.result(
                msg_id,
                {
                    "content": [{"type": "text", "text": json.dumps(data, indent=2, ensure_ascii=False)}],
                    "structuredContent": data,
                    "isError": False,
                },
            )
        except ToolError as exc:
            self.result(msg_id, {"content": [{"type": "text", "text": str(exc)}], "isError": True})
        except Exception as exc:
            _log(traceback.format_exc())
            self.result(
                msg_id,
                {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True},
            )

    def serve(self) -> None:
        for line in sys.stdin:
            self.handle_line(line)
        deadline = time.time() + 30
        for t in self._threads:
            t.join(timeout=max(0.0, deadline - time.time()))


def main() -> int:
    if hasattr(sys.stdin, "reconfigure"):
        try:
            sys.stdin.reconfigure(encoding="utf-8")
            sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        except (AttributeError, OSError, ValueError):
            pass
    _log(f"started v{SERVER_VERSION} -> {COLIBRI_URL}")
    Server().serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
