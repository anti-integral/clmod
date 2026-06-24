"""The PostToolUse hook: applies an APPROVED clmod/clmodt grant.

PostToolUse only fires if the Bash tool actually ran — i.e. the user approved
the PreToolUse native Allow/Deny prompt. This hook runs as a Claude Code
subprocess (NOT inside the Bash OS sandbox), so it can write the ACL that the
sandbox otherwise forbids. That is the whole security trick: the grant is
applied here, gated by the user's one-key approval, never by Claude directly.
"""

from __future__ import annotations

import json
import os
import sys

from . import grant


def _context(message: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": message,
        }
    }


def handle(event: dict) -> dict | None:
    if event.get("tool_name") != "Bash":
        return None
    command = (event.get("tool_input") or {}).get("command", "")
    parsed = grant.parse_grant_command(command)
    if not parsed:
        return None
    op, bits, paths, temp = parsed
    try:
        acl, _ = grant.apply_grant(op, bits, paths, temp)
    except Exception as e:  # never crash the tool pipeline over a grant
        return _context(f"clmod: grant failed to apply: {e}")
    kind = "temporarily (this session)" if temp else "permanently"
    shown = ", ".join(f"{acl.lookup(os.path.realpath(os.path.expanduser(p)))} {p}" for p in paths)
    return _context(
        f"clmod: applied {op}{bits} {kind} -> {shown}. You may now retry the blocked action."
    )


def main(argv: list[str] | None = None) -> int:
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    out = handle(event)
    if out is not None:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
