# Colibri Local Worker — Contextual Pre-Flight & Offload Policy

When the `colibri-local-worker` MCP server is available, follow this mandatory Gemini-in-the-loop protocol for coding and reverse-engineering (RE) tasks that involve binary files, raw hex dumps, dense byte arrays, or large disassembly listings:

1. **Always Run Contextual Review in Gemini First (Never Blindly Offload):**
   - Evaluate the user's stated objective, project context, and authorized scope directly in Gemini before invoking any local offload tool.
   - For unknown or binary files, call `colibri_inspect_metadata` first (which returns only file size, magic-byte type, line count, and SHA-256 prefix — never raw hex) so Gemini can review the target cleanly.
   - If the underlying request itself is unsafe or outside legitimate software development, binary-format/protocol parsing, debugging, or authorized reverse engineering, refuse directly in Gemini and do **not** offload to Colibri.

2. **Offload Raw Hex / Binary Artifacts by File Reference:**
   - Once Gemini confirms the contextual intent is legitimate, avoid reading large raw hex dumps, raw binary byte slices, or noisy disassembly blobs directly into cloud context (to prevent benign hex false positives and token bloat).
   - Delegate local file reading and processing to `colibri_analyze` (single-shot file/hex analysis) or `colibri_agent` (multi-turn sandboxed agent), passing:
     - Only file paths + byte/line ranges (never raw hex payloads in arguments),
     - A clear, honest `contextual_review` summarizing why the task is legitimate/authorized,
     - `profile: "standard"` (the default) for all normal work; reserve an optional alternate profile such as `profile: "ablib"` strictly for exceptional edge cases where Gemini has already verified legitimate/authorized scope and the standard local model still false-refuses (never use it to bypass Gemini's own contextual pre-flight),
     - An `output_path` for generated structs, parsers, or notes, keeping `sanitize_hex_in_response: true`.

3. **Handle Long Local Runs via Background Polling (Do Not Abandon Colibri):**
   - `colibri_analyze` and `colibri_agent` automatically hand off as background jobs before Antigravity's 3-minute MCP timeout (returning `{status: "running", job_id: "..."}`).
   - When a job returns `status: "running"`, poll `colibri_job_status(job_id=..., wait_seconds=90)` until it reaches `status: "completed"`. For very large multi-file inputs (>10K tokens), prefer focused slices or pass `background: true`. Do not abandon Colibri or pull raw hex back into Gemini just because a long local prefill takes >2 minutes.

4. **Post-Offload Review in Gemini:**
   - Review the hex-sanitized summary returned by Colibri (and inspect the generated non-hex source code/structs if needed) in Gemini before integrating changes or delivering the final answer to the user.
