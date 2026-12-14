# Colibri Docker Sandbox (`sandbox/`)

An isolated Linux development and reverse-engineering container (`colibri-dev-sandbox:latest`) pre-loaded with:
- `claude` (Claude Code CLI) configured to talk to your host Colibri server over `http://host.docker.internal:8000`
- Build & RE tools: `gcc`, `clang`, `lld`, `cmake`, `ninja`, `python3`, `gdb`, `binutils` (`objdump`, `readelf`), `elfutils`, `file`, `xxd`, `patchelf`, `strace`, `ltrace`, `ripgrep`, `fd`
- Non-root user `dev` (`1000:1000`), `no-new-privileges:true`, all capabilities dropped except `SYS_PTRACE`, memory/CPU/PID caps, and only your chosen workspace mounted at `/workspace`.

## Setup

1. Ensure Colibri's `setup.json` includes `--allowed-host host.docker.internal` in `args` so container requests to `host.docker.internal:8000` are accepted while Colibri stays bound to `127.0.0.1`.
2. Build the sandbox image once:

```bash
cd sandbox
docker compose build
```

3. Use it automatically via `colibri_agent(sandbox_mode="docker")` (or `"auto"`), or launch an interactive shell directly:

```bash
SANDBOX_WORKSPACE=/path/to/your/project docker compose run --rm sandbox bash
```
