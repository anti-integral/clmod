#!/usr/bin/env bash
# clmod installer. Lays down ~/.claude/chmod, the launchers, the default policy,
# and compiles. Re-runnable. Pass-through flags: --no-seed --no-clone --no-shell.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
  echo "clmod: python3 is required (3.10+)." >&2
  exit 1
fi

PYTHONPATH=src python3 -m claude_chmod.cli init "$@"

echo
echo "Done. Run 'hash -r' (or open a new terminal), then 'clauded' in a project."
