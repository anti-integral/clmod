"""rwx permission-mode arithmetic.

A *mode* describes what Claude may do in a directory. It is rendered as a
canonical 3-character string in fixed ``r w x`` order, with ``-`` for an absent
bit (e.g. ``"rwx"``, ``"r-x"``, ``"r--"``, ``"---"``).

Semantics (see the design doc):
- ``r`` Claude may read (built-in Read/Grep/Glob; sandbox allowRead for subprocs)
- ``w`` Claude may write/edit (built-in Write/Edit; sandbox allowWrite)
- ``x`` Claude may run Bash rooted in the directory

Invariant: ``w`` implies ``r``. There is no sane Edit/Write workflow without
read, so ``normalize`` always adds ``r`` when ``w`` is present. This is why the
CLI silently turns ``-w-`` into ``rw-`` and ``-wx`` into ``rwx``.
"""

from __future__ import annotations

# Canonical bit order used for rendering.
_ORDER = ("r", "w", "x")
_VALID = frozenset(_ORDER)


class ModeError(ValueError):
    """Raised when a mode or bit string contains characters outside r/w/x/-."""


def parse_bits(text: str) -> frozenset[str]:
    """Parse a bit fragment such as ``"rwx"``, ``"w"`` or ``"r-x"`` into a set.

    ``-`` characters are ignored (they are placeholders, not bits). Order and
    duplicates do not matter. Unknown characters raise :class:`ModeError`.
    """
    bits = set()
    for ch in text:
        if ch == "-":
            continue
        if ch not in _VALID:
            raise ModeError(f"invalid permission bit {ch!r} in {text!r}")
        bits.add(ch)
    return frozenset(bits)


def normalize(bits: frozenset[str]) -> frozenset[str]:
    """Apply the ``w implies r`` invariant and return a new set (immutable)."""
    if "w" in bits and "r" not in bits:
        return frozenset(bits | {"r"})
    return bits


def render(bits: frozenset[str]) -> str:
    """Render a bit set as a canonical 3-char ``rwx`` string."""
    return "".join(ch if ch in bits else "-" for ch in _ORDER)


def parse_mode(text: str) -> str:
    """Parse and canonicalize a full mode string (e.g. ``"rw-"`` -> ``"rw-"``).

    Applies normalization (``w`` implies ``r``) and re-renders in canonical
    order, so callers always store a clean 3-char value.
    """
    return render(normalize(parse_bits(text)))


def has(mode: str, bit: str) -> bool:
    """Return True if ``mode`` (a canonical string) grants ``bit``."""
    return bit in parse_bits(mode)


def apply_op(current: str, op: str, bits_text: str) -> str:
    """Apply a chmod-style operation to ``current`` and return the new mode.

    ``op`` is one of ``"+"``, ``"-"`` or ``"="``.
    Result is normalized and canonical.
    """
    cur = parse_bits(current)
    delta = parse_bits(bits_text)
    if op == "+":
        result = cur | delta
    elif op == "-":
        result = cur - delta
    elif op == "=":
        result = delta
    else:
        raise ModeError(f"unknown operation {op!r} (expected + - or =)")
    return render(normalize(frozenset(result)))


# The empty / no-access mode.
NONE = "---"
ALL = "rwx"
