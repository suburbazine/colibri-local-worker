# Colibri Local Worker (Antigravity Plugin)

A self-contained **Google Antigravity plugin** (stdlib-only Python MCP server + skill + policy rule + optional Docker RE sandbox) that lets Antigravity offload **raw binary slices, hex dumps, disassembly listings, and isolated multi-turn coding/RE tasks** to your local **[Colibri](https://github.com/JustVugg/colibri)** inference server — while keeping **Gemini strictly in the loop** for contextual pre-flight review and post-offload verification.

## Why Use This Plugin?

1. **Keep raw hex local:** Large hex dumps and disassembly blobs cause token bloat and noisy false positives in cloud context. `colibri_analyze` reads byte/line ranges directly from disk, runs them against your local GPU/CPU via Colibri, writes full artifacts to `output_path`, and returns a hex-sanitized summary to Gemini.
2. **Mandatory Gemini-in-the-loop gate:** Every offload requires a `contextual_review` attestation. Gemini inspects safe file metadata first (`colibri_inspect_metadata` — magic bytes, size, line count, SHA-256 prefix, zero raw hex) and refuses unsafe/unauthorized work before anything touches Colibri.
3. **Timeout-proof background handoff:** Long local prefills or multi-turn agent loops automatically transition to background jobs before Antigravity's 180s MCP tool timeout and can be polled cleanly with `colibri_job_status`.
4. **On-demand model profile switching (optional):** Supports multiple pre-staged Colibri models (e.g., `standard` default + an optional fallback profile in `profiles.json`) with authoritative `/v1/models` detection and automatic VRAM swapping on port `8000`.
5. **Automatic idle parking (VRAM-friendly):** Automatically parks Colibri after 5 minutes (`COLIBRI_IDLE_TIMEOUT=300`) of zero active/queued requests — flushing `.coli_usage`, resetting next boot to `standard`, and releasing GPU VRAM/RAM until the next offload wakes it up automatically.
6. **Isolated Docker RE sandbox (optional):** Bundled `sandbox/` Dockerfile and `docker-compose.yml` for running `colibri_agent` (Claude Code CLI + `gcc`/`clang`/`gdb`/`objdump`/`readelf`/`strace`) confined strictly to `/workspace`.

---

## Included Components

| Component | Path | Purpose |
|---|---|---|
| **Plugin Manifest** | `plugin.json` | Antigravity plugin metadata, logo, and starter prompts |
| **MCP Server** | `server/colibri_worker_mcp.py` | Zero-dependency Python 3.10+ stdio MCP server (`JSON-RPC 2.0`) |
| **MCP Config** | `mcp_config.json` | Launches `server/colibri_worker_mcp.py` via `${PLUGIN_ROOT}` |
| **Agent Skill** | `skills/colibri-offload/SKILL.md` | Step-by-step offload runbook & Qwen4 RE notes |
| **Policy Rule** | `rules/AGENTS.md` | Mandatory Gemini contextual pre-flight & post-review discipline |
| **Docker Sandbox** | `sandbox/` | Hardened container (`Dockerfile`, `docker-compose.yml`, `entrypoint.sh`) |
| **Templates** | `templates/` | Optional `start-colibri.py` launcher & `profiles.example.json` |

### MCP Tools Exposed
- `colibri_status` — Checks Colibri `/health`, active & available model profiles, context length, wedged-engine detection, and Docker sandbox availability.
- `colibri_start` / `colibri_stop` — Starts/recovers Colibri, switches model profiles on demand, or stops gracefully (flushing `.coli_usage` and resetting next boot to `standard`).
- `colibri_inspect_metadata` — Safe pre-flight file metadata inspector (magic bytes, size, line count, SHA-256 prefix — **zero raw hex**).
- `colibri_analyze` — Single-shot `disk -> Colibri -> disk` analysis with SSE streaming, explicit `enable_thinking` control (safe for Qwen4's thinking-by-default template), hex redaction, and automatic background handoff.
- `colibri_agent` — Multi-turn coding/RE agent (Claude Code CLI against Colibri's Anthropic Messages API) in Docker sandbox or scoped host mode.
- `colibri_job_status` — Polls or waits on background `colibri_analyze` / `colibri_agent` jobs.

---

## Prerequisites

- **Python 3.10+** (standard library only — no `pip install` needed)
- **[Colibri](https://github.com/JustVugg/colibri) v2.4.0+** installed and configured via `coli setup` (or running at `http://127.0.0.1:8000`)
- *(Optional, for `colibri_agent`)* Docker + `docker compose` (for `sandbox_mode="docker"`) or `claude` CLI on `PATH` (for `sandbox_mode="host"`)

---

## Installation

### Option 1: Antigravity CLI
```bash
git clone https://github.com/suburbazine/colibri-local-worker.git
agy plugin install ./colibri-local-worker
```

### Option 2: Global Plugin Folder (Antigravity App / IDE)
Clone or extract the [latest Release ZIP](https://github.com/suburbazine/colibri-local-worker/releases/latest) directly into your global Antigravity plugins folder:

- **Windows:** `%USERPROFILE%\.gemini\config\plugins\colibri-local-worker\`
- **macOS / Linux:** `~/.gemini/config/plugins/colibri-local-worker/`

### Option 3: Per-Workspace Plugin (Team Repos)
Place the folder under `<your-repo>/.agents/plugins/colibri-local-worker/`.

> **Windows note:** `mcp_config.json` defaults to `"command": "python3"`. If `python3` opens the Microsoft Store stub on your Windows machine, change `"command"` in your installed `mcp_config.json` to `"python"` (or the full path to your `python.exe`).

---

## Configuration (Environment Variables)

By default, the MCP server auto-detects Colibri's standard setup home (`%LOCALAPPDATA%\colibri` on Windows, `~/Library/Application Support/colibri` on macOS, `~/.local/share/colibri` on Linux) and reads `setup.json` dynamically. Override any setting in `mcp_config.json` under `env`:

| Variable | Default | Purpose |
|---|---|---|
| `COLIBRI_URL` | `http://127.0.0.1:8000` | Base URL of your Colibri server |
| `COLI_SETUP_HOME` | OS default Colibri home | Directory containing Colibri's `setup.json`, `logs/`, and optional `profiles.json` |
| `COLI_PYTHON` | `sys.executable` | Python executable used to invoke `coli` |
| `COLI_SCRIPT` | Read from `setup.json` | Explicit fallback path to Colibri's `coli` launcher |
| `COLIBRI_TASK_NAME` | `ColibriLocalServer` | Optional Windows Task Scheduler task name for job-independent server restarts (uses `templates/start-colibri.py`) |
| `COLIBRI_SANDBOX_DIR` | `${PLUGIN_ROOT}/sandbox` | Directory containing `docker-compose.yml` for `colibri_agent` |
| `COLIBRI_IDLE_TIMEOUT` | `300` (5 min) | Seconds of inactivity before gracefully auto-parking Colibri to free VRAM (`0` disables auto-park; can also be placed in `setup.json`'s `env`) |
| `COLIBRI_AUDIT_LOG` | `<COLI_SETUP_HOME>/logs/offload-audit.jsonl` | JSONL audit log (records metadata, `profile`, and `contextual_review` only — never raw file contents) |

### Optional: Multi-Profile Switching (`standard` + Fallback)
If you want to pre-stage a second Colibri model on disk (e.g., for on-demand VRAM swapping between `standard` and an alternate `ablib` model on a single GPU):

1. Import your secondary GGUF with `coli import <part1.gguf> --out <model-dir> --mode link`.
2. Copy `templates/profiles.example.json` to `<COLI_SETUP_HOME>/profiles.json` and fill in your local `model_dir` paths.
3. *(Optional on Windows)* Copy `templates/start-colibri.py` to `<COLI_SETUP_HOME>/start-colibri.py` and point your `ColibriLocalServer` scheduled task at it.

Calls default to `profile: "standard"`. Passing `profile: "ablib"` gracefully stops the active engine, loads the alternate model with its own `--model-id`, and swaps back automatically on the next default call or `colibri_stop`.

### Optional: Building the Docker Sandbox
```bash
cd sandbox
docker compose build
```
Add `"--allowed-host", "host.docker.internal"` to `args` in `<COLI_SETUP_HOME>/setup.json` so the container can reach Colibri on port `8000` while Colibri stays bound to `127.0.0.1`.

---

## Measured Qwen4-35B-A3B (`UD-Q4_K_XL`) Notes

From automated A/B RE & coding tests on Colibri `v2.4.0` (CUDA, 65K context):
- **Standard vs. abliterated:** Keep `profile: "standard"` as your default — standard Qwen4 was strictly more faithful on decompiled C logic and byte-table offsets, whereas abliterated weights can occasionally drift on recovered constants or manual hex tables.
- **Thinking budget:** Always pass `max_tokens >= 4096` when `thinking: true` is enabled on Qwen4 (even low-effort reasoning commonly uses ~900+ tokens before the final answer).

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
