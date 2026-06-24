"""The L3 PreToolUse hook: intercepts Read/Write/Edit/Bash and decides access.

Decision protocol (Claude Code PreToolUse): we always exit 0 and print a JSON
object on stdout with ``hookSpecificOutput.permissionDecision`` set to one of:

- ``allow``  the ACL grants the needed bit -> skip the normal prompt
- ``deny``   blocked; the reason carries the exact ``clmod`` grant command
- ``defer``  we cannot statically resolve the target -> fall through to deny
             rules + the OS sandbox, which are authoritative for subprocesses

We deliberately NEVER return ``ask``. The whole point is to run under
``--dangerously-skip-permissions`` with zero interactive approval prompts: a
``deny`` blocks silently and feeds its reason back to Claude (which relays the
grant command to the user), while the OS sandbox keeps Bash subprocesses
contained. A ``deny`` from a hook holds even in bypassPermissions mode.
"""

from __future__ import annotations

import json
import os
import shlex
import sys

from . import acl as acl_mod
from . import config, modes, policy
from .paths import bash_root, normalize, resolve_file_tool_path

# Tools that read; need the `r` bit. (Grep/Glob included so secret dirs are
# protected even though Read rules usually cover them.)
READ_TOOLS = {"Read", "Grep", "Glob"}
# Tools that write/modify; need the `w` bit.
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}

# The matcher string we register in settings.json for this hook.
MATCHER = "Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Glob"


def grant_command(bits: str, path: str) -> str:
    return f"clmod +{bits} {shlex.quote(path)}"


def grant_options(bits: str, path: str) -> str:
    """Instruct Claude how to obtain access via the native one-key approval flow.

    Claude RUNS one of these commands; that triggers Claude Code's Allow/Deny
    prompt. On approval the grant is applied automatically (by the PostToolUse
    hook) and Claude retries. Both temporary and permanent are offered because
    neither is always right.
    """
    q = shlex.quote(path)
    return (
        "  To get access, run ONE of these (a one-key Allow/Deny prompt will "
        "appear; on approval it applies automatically — then retry):\n"
        f"    • TEMPORARY (this clauded session only; auto-revoked on exit):\n"
        f"          clmodt +{bits} {q}\n"
        f"    • PERMANENT (persists across future sessions until revoked):\n"
        f"          clmod +{bits} {q}\n"
        "  Choose based on the user's preference — ask briefly if unsure. Do not "
        "edit the ACL file directly; only these commands work."
    )


def _out(decision: str, reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def decide(event: dict, acl: acl_mod.Acl) -> dict:
    """Pure decision function: map a hook event + ACL to a decision dict."""
    tool = event.get("tool_name", "")
    inp = event.get("tool_input") or {}
    cwd = normalize(event.get("cwd") or os.getcwd())

    if tool in READ_TOOLS or tool in WRITE_TOOLS:
        return _decide_file(tool, inp, cwd, acl)
    if tool == "Bash":
        return _decide_bash(inp, cwd, acl)
    # Anything else is not ours to police.
    return _out("defer", f"{tool or 'tool'} is not managed by clmod")


def _decide_file(tool: str, inp: dict, cwd: str, acl: acl_mod.Acl) -> dict:
    need = "w" if tool in WRITE_TOOLS else "r"
    path = resolve_file_tool_path(inp, cwd)
    if path is None:
        if need == "r":
            # Read/Grep/Glob with no explicit path operate on cwd.
            path = cwd
        else:
            return _out(
                "deny",
                f"clmod: {tool} has no resolvable file path. "
                "Provide an absolute path and retry.",
            )

    # Secrets are blocked outright, even inside an otherwise-granted directory.
    if policy.is_secret_path(path):
        return _out(
            "deny",
            f"clmod: {tool} blocked on {path} — credential/secret material "
            "is never accessible to Claude. (No grant command is offered for secrets.)",
        )

    mode = acl.lookup(path)
    if modes.has(mode, need):
        return _out("allow", f"clmod: {tool} permitted on {path} (mode {mode})")

    grant_dir = path if os.path.isdir(path) else os.path.dirname(path)
    label = "write/edit" if need == "w" else "read"
    return _out(
        "deny",
        f"clmod: {tool} denied on {path} — needs +{need} ({label}); "
        f"current mode is {mode}.\n"
        f"{grant_options(need, grant_dir)}",
    )


def _decide_bash(inp: dict, cwd: str, acl: acl_mod.Acl) -> dict:
    from . import grant  # lazy: avoids hook <- grant <- compiler <- hook cycle

    command = inp.get("command", "")

    # A clmod/clmodt grant command is a permission change: force the native
    # Allow/Deny prompt. On approval the PostToolUse hook applies the grant.
    g = grant.parse_grant_command(command)
    if g is not None:
        op, bits, paths, temp = g
        kind = "temporarily (this session)" if temp else "permanently"
        targets = ", ".join(paths)
        return _out(
            "ask",
            f"clmod: approve permission change? This will set {op}{bits} {kind} "
            f"on {targets}.",
        )

    root = bash_root(command, cwd)
    if root is None:
        # Could not parse the command; let deny rules + OS sandbox decide.
        return _out(
            "defer",
            "clmod: could not resolve Bash root; deferring to deny rules "
            "and the OS sandbox (which bound subprocess file access).",
        )
    mode = acl.lookup(root)
    if modes.has(mode, "x"):
        return _out(
            "allow",
            f"clmod: Bash permitted rooted at {root} (mode {mode}); "
            "file access remains sandboxed.",
        )
    return _out(
        "deny",
        f"clmod: Bash denied rooted at {root} — needs +x (execute); "
        f"current mode is {mode}.\n"
        f"{grant_options('x', root)}",
    )


def _load_acl() -> acl_mod.Acl:
    try:
        return acl_mod.load(config.acl_path())
    except (OSError, ValueError):
        # If state is missing/corrupt, fail safe: deny-by-default read-only ACL.
        return acl_mod.Acl(default="r--")


def main(argv: list[str] | None = None) -> int:
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        # No parseable event -> do not interfere.
        print(json.dumps(_out("defer", "clmod: unparseable hook input")))
        return 0
    decision = decide(event, _load_acl())
    print(json.dumps(decision))
    return 0


if __name__ == "__main__":
    sys.exit(main())
