"""Path normalization, Bash-root resolution and glob anchoring.

Everything the ACL stores and compares is an absolute, symlink-resolved path.
This module is the single place that turns user / tool-supplied paths into that
canonical form, so symlink and relative-path tricks cannot smuggle access past
the longest-prefix lookup.
"""

from __future__ import annotations

import os
import shlex

# Bash builtins / no-ops we skip when hunting for a leading `cd`.
_LEADING_NOOPS = frozenset({"clear", "true", ":"})


def normalize(path: str, base: str | None = None) -> str:
    """Return the absolute, expanduser'd, realpath-resolved form of ``path``.

    Relative paths are resolved against ``base`` (typically the tool's ``cwd``)
    when given, otherwise against the process cwd. ``realpath`` resolves symlinks
    and ``..`` segments; it works even when the path does not exist (it resolves
    the existing prefix).
    """
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        p = os.path.join(base or os.getcwd(), p)
    return os.path.realpath(p)


def is_within(child: str, parent: str) -> bool:
    """True if ``child`` is ``parent`` itself or lives under it.

    Both arguments must already be normalized. Uses a path-segment comparison
    so ``/a/bc`` is not considered within ``/a/b``.
    """
    if child == parent:
        return True
    return child.startswith(parent.rstrip("/") + "/")


def anchor_glob(path: str) -> str:
    """Anchored subtree glob for a directory, matching the dir and its contents.

    ``/Users/me/proj`` -> ``/Users/me/proj/**``. Always absolute so the rule is
    unaffected by Claude's shifting ``cwd``.
    """
    return path.rstrip("/") + "/**"


def resolve_file_tool_path(tool_input: dict, base: str) -> str | None:
    """Extract and normalize the target path of a Read/Write/Edit tool call."""
    raw = tool_input.get("file_path") or tool_input.get("path")
    if not raw:
        return None
    return normalize(raw, base)


def bash_root(command: str, cwd: str) -> str | None:
    """Best-effort directory a Bash command effectively operates from.

    Strategy (conservative):
    1. Peel leading no-op segments joined by ``&&``/``;``.
    2. If the first meaningful segment is ``cd DIR``, resolve DIR against cwd.
    3. Otherwise the root is cwd.

    Returns None only when the command cannot be tokenized at all (caller should
    then ``defer`` to the OS sandbox rather than guess).
    """
    if not command or not command.strip():
        return cwd
    # Split on && and ; at the top level (cheap, not a full shell parser).
    segments = _split_top_level(command)
    for seg in segments:
        try:
            tokens = shlex.split(seg)
        except ValueError:
            return None
        if not tokens:
            continue
        if tokens[0] in _LEADING_NOOPS:
            continue
        if tokens[0] == "cd" and len(tokens) >= 2:
            return normalize(tokens[1], cwd)
        break
    return cwd


def _split_top_level(command: str) -> list[str]:
    """Split a command string on top-level ``&&``, ``||`` and ``;`` separators.

    Quote-aware enough to avoid splitting inside simple quoted strings. This is
    deliberately lightweight; anything it gets wrong falls through to a ``defer``
    decision where the OS sandbox is authoritative.
    """
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        two = command[i : i + 2]
        if two in ("&&", "||"):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch == ";":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]
