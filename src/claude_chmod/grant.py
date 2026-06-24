"""Applying a grant to the ACL — shared by the CLI and the PostToolUse hook.

Inside a sandboxed ``clauded`` session, Claude cannot write the ACL file (the OS
sandbox denies it), so it cannot grant itself access by editing the file. Instead
Claude *runs* a ``clmod``/``clmodt`` grant command, which triggers Claude Code's
native Allow/Deny prompt (via the PreToolUse hook). Only on approval does the
PostToolUse hook — which runs OUTSIDE the sandbox — actually apply the grant
through :func:`apply_grant`. That keeps the permission boundary enforced.
"""

from __future__ import annotations

import os
import re
import shlex

from . import acl as acl_mod
from . import compiler, config, modes
from .paths import normalize

_OP_RE = re.compile(r"^([+\-=])([A-Za-z-]+)$")
TEMP_FLAGS = {"--temp", "-t", "--session"}
PERM_FLAGS = {"--perm", "--permanent"}
GRANT_PROGS = {"clmod", "clmodt"}


def apply_grant(op: str, bits: str, paths: list[str], temp: bool):
    """Mutate the ACL (temp or permanent) for each path, save, and recompile."""
    acl = acl_mod.load(config.acl_path())
    for raw in paths:
        norm = normalize(raw)
        acl = acl.with_session_grant(norm, op, bits) if temp else acl.with_op(norm, op, bits)
    acl_mod.save(acl, config.acl_path())
    report = compiler.compile(acl)
    return acl, report


def parse_grant_command(command: str) -> tuple[str, str, list[str], bool] | None:
    """Parse a ``clmod``/``clmodt`` grant invocation from a Bash command string.

    Returns ``(op, bits, paths, temp)`` or None if the command is not a grant
    (e.g. a subcommand like ``clmod status``, or an unrelated command). ``clmodt``
    defaults to a temporary grant; ``--temp``/``--perm`` flags override.
    """
    try:
        toks = shlex.split(command)
    except ValueError:
        return None
    if len(toks) < 2:
        return None
    prog = os.path.basename(toks[0])
    if prog not in GRANT_PROGS:
        return None
    m = _OP_RE.match(toks[1])
    if not m:
        return None  # a subcommand, not a +/-/= grant
    op, bits = m.group(1), m.group(2)
    temp = prog == "clmodt"
    paths: list[str] = []
    for a in toks[2:]:
        if a in TEMP_FLAGS:
            temp = True
        elif a in PERM_FLAGS:
            temp = False
        else:
            paths.append(a)
    if not paths:
        return None
    try:
        modes.parse_bits(bits)  # validate; reject e.g. +z
    except modes.ModeError:
        return None
    return op, bits, paths, temp
