#!/usr/bin/env bash
set -euo pipefail

# Pre-seed minimal Claude Code config so it launches cleanly against local Colibri
# without prompting for cloud OAuth onboarding.
CLAUDE_JSON="${HOME}/.claude.json"
if [ ! -f "${CLAUDE_JSON}" ]; then
  cat > "${CLAUDE_JSON}" <<'EOF'
{
  "hasCompletedOnboarding": true,
  "theme": "dark"
}
EOF
fi

exec "$@"
