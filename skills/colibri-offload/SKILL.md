---
name: colibri-offload
description: >-
  Use this skill when offloading local coding, binary-format analysis, hex-dump
  inspection, or disassembly/RE subtasks to a local Colibri LLM server through
  the colibri-local-worker MCP server while keeping Gemini in the loop for
  contextual pre-flight and post-offload review.
---

# Colibri Local Offload Runbook

Use this workflow whenever a legitimate coding or reverse-engineering task involves raw binary files, hex dumps, large disassembly outputs, or isolated sandbox execution that should run on your local Colibri server (`http://127.0.0.1:8000` by default) instead of streaming raw hex into cloud context.

## Step 1: Gemini Contextual Pre-Flight (Mandatory)
1. Confirm the user's high-level coding/RE objective and authorized scope directly in Gemini.
2. If the task references local files or binaries, call `colibri_inspect_metadata` with those paths. This returns only structural metadata (magic-byte file type, size, line count, SHA-256 prefix) with zero raw hex.
3. If the high-level goal itself is unsafe or unauthorized, stop and refuse in Gemini. Never offload an unreviewed or unsafe request.

## Step 2: Check Local Engine & Choose Offload Mode
Call `colibri_status` (or `colibri_start` to recover Colibri or explicitly switch profiles; `colibri_stop` gracefully flushes expert usage history (`.coli_usage`), frees GPU VRAM/RAM, and resets the boot default to `standard`). `colibri_analyze` and `colibri_agent` also auto-start Colibri by default (`auto_start: true`).

- **Model Profiles (`profile`: `"standard"` default | optional `"ablib"` fallback via `profiles.json`):**
  - Always default to `profile: "standard"` (configured from Colibri's `setup.json`).
  - Only pass an alternate profile such as `profile: "ablib"` (if configured in `profiles.json`) in **exceptional edge cases** where Gemini pre-flight has already verified legitimate/authorized scope and the standard local model still false-refuses. Swapping profiles automatically stops the active engine and loads the target model on port `8000` (~20–30 s on NVMe + CUDA, returning to `standard` on the next default call or `colibri_stop`).
  - **Measured Qwen4-35B-A3B (`UD-Q4_K_XL`) A/B RE & Coding Notes:**
    - **Accuracy & faithfulness:** The standard checkpoint is strictly more faithful on reverse engineering—preserving exact decompiled logic and byte-table values, whereas abliterated variants can introduce subtle drift (e.g., altering recovered hash constants or transposing nibbles in manual hex tables). After any `ablib` run, always verify recovered constants and tables with executable Python/C tests in post-offload review.
    - **Thinking token budget:** When setting `thinking: true` on Qwen4, pass `max_tokens >= 4096` (even low-effort reasoning routinely uses ~900+ tokens and will truncate final output at `max_tokens <= 1024`).
    - **Large hex arithmetic:** Have the model emit executable parsers rather than relying on prose hex→decimal conversions.

- **Use `colibri_analyze`** for focused, single-shot tasks (e.g., decoding binary headers/structs, generating a Python/C parser from a hex slice, annotating a decompiled C function or assembly block):
  - Pass `files` as `[{ "path": "...", "mode": "hex", "offset": 0, "length": 4096 }]` (for binaries) or `[{ "path": "...", "mode": "text", "start_line": 1, "end_line": 600 }]` (for disassembly/decompiled C).
  - Always include a clear `contextual_review` string recording Gemini's pre-flight evaluation.
  - Keep `profile: "standard"` (default) unless retrying an exceptional legitimate false-refusal with an alternate profile.
  - Set `output_path` so full generated code/structs/reports are saved cleanly on disk, and keep `sanitize_hex_in_response: true`.

- **Use `colibri_agent`** for multi-turn coding/RE tasks requiring iterative file reads, compilation, tests, or `gdb`/`objdump`/`readelf`:
  - Prefer `sandbox_mode: "docker"` (or `"auto"`) when Docker is running so the local agent executes completely isolated inside the sandbox container.
  - In `host` fallback mode, keep `allow_edits: false` unless the user explicitly wants local file edits in the target workspace.
  - Always pass `contextual_review`, `workspace_path`, and `sanitize_hex_in_response: true`.

- **Long jobs & avoiding the 3-minute MCP timeout:**
  - `colibri_analyze` and `colibri_agent` wait up to `wait_seconds` (default `120s`, max `150s`) and automatically return `{status: "running", job_id: "..."}` before Antigravity's 180s MCP timeout while Colibri continues in the background.
  - For large prompts (>10K tokens) or long multi-turn `colibri_agent` runs, either pass focused file slices or set `background: true`, then wait cleanly with `colibri_job_status(job_id="...", wait_seconds=90)` until `status: "completed"`.

## Step 3: Post-Offload Review in Gemini
1. Inspect the returned hex-sanitized summary and metadata (`output_path`, `elapsed_seconds`, `usage`).
2. Verify any generated non-hex source code, C structs, constants, or Markdown analysis before integrating it into the user's project or answering the user (especially after any `profile: "ablib"` run).
3. Every offload is automatically recorded (metadata, `profile`, and `contextual_review` only—no raw hex) in `<COLI_SETUP_HOME>/logs/offload-audit.jsonl`.
