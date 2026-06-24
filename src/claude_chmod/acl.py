"""The ACL: the single source of truth mapping directories to rwx modes.

State lives in ``~/.claude/chmod/acl.json``. This module loads it, performs
longest-prefix ("nearest ancestor") lookups, mutates entries with chmod-style
operations and writes atomically. A *session overlay* lets the ``clauded``
launcher grant the current directory ``rwx`` for the lifetime of one session
without disturbing the persistent rules.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from typing import Iterable

from . import modes
from .paths import is_within, normalize

ACL_VERSION = 1


@dataclass(frozen=True)
class Entry:
    """One persistent rule: an absolute, normalized path and its mode."""

    path: str
    mode: str


@dataclass(frozen=True)
class Session:
    """Ephemeral overlay created by ``clauded`` for the current session."""

    root: str
    mode: str = modes.ALL
    default: str | None = None


@dataclass(frozen=True)
class Acl:
    """Immutable ACL snapshot. All mutators return a new :class:`Acl`."""

    default: str = "r--"
    entries: tuple[Entry, ...] = ()
    session: Session | None = None
    session_grants: tuple[Entry, ...] = ()   # ad-hoc temp grants, cleared on session end
    version: int = ACL_VERSION

    # ----- effective view (session overlay merged in) ------------------------

    def _effective_default(self) -> str:
        if self.session and self.session.default is not None:
            return self.session.default
        return self.default

    def _effective_entries(self) -> tuple[Entry, ...]:
        # Order = persistent rules, then the session cwd overlay, then ad-hoc
        # temp grants last so they win ties (most specific/recent intent).
        extra: list[Entry] = []
        if self.session:
            extra.append(Entry(self.session.root, modes.parse_mode(self.session.mode)))
        extra.extend(self.session_grants)
        return self.entries + tuple(extra)

    def lookup(self, path: str) -> str:
        """Return the effective mode for ``path`` via nearest-ancestor match.

        ``path`` must already be normalized by the caller. The most specific
        (longest) matching entry wins; ties resolve to the later entry, which
        is why the session overlay is appended last.
        """
        best_mode = self._effective_default()
        best_len = -1
        for e in self._effective_entries():
            if is_within(path, e.path) and len(e.path) >= best_len:
                best_mode = e.mode
                best_len = len(e.path)
        return best_mode

    def explain(self, path: str) -> tuple[str, str]:
        """Return ``(mode, reason)`` describing why ``path`` has its mode."""
        best: Entry | None = None
        for e in self._effective_entries():
            if is_within(path, e.path) and (best is None or len(e.path) >= len(best.path)):
                best = e
        if best is None:
            return self._effective_default(), "default policy (no matching rule)"
        if any(g.path == best.path and g.mode == best.mode for g in self.session_grants):
            return best.mode, f"temporary session grant on {best.path}"
        if self.session and best.path == self.session.root and (
            not any(x.path == best.path for x in self.entries)
        ):
            return best.mode, f"session grant on {best.path}"
        return best.mode, f"rule on {best.path}"

    # ----- mutation (pure; returns new Acl) ----------------------------------

    def with_op(self, path: str, op: str, bits: str) -> "Acl":
        """Apply ``op``/``bits`` to ``path``'s entry, creating it if needed."""
        norm = normalize(path)
        current = self._exact_mode(norm)
        new_mode = modes.apply_op(current if current is not None else self.default, op, bits)
        return self._upsert(norm, new_mode)

    def set_mode(self, path: str, mode: str) -> "Acl":
        """Set ``path`` to an exact mode."""
        return self._upsert(normalize(path), modes.parse_mode(mode))

    def remove(self, path: str) -> "Acl":
        """Drop the explicit entry for ``path`` (falls back to inherited mode)."""
        norm = normalize(path)
        kept = tuple(e for e in self.entries if e.path != norm)
        return replace(self, entries=kept)

    def with_session(self, session: Session | None) -> "Acl":
        return replace(self, session=session)

    def with_session_grant(self, path: str, op: str, bits: str) -> "Acl":
        """Apply a TEMPORARY grant, layered above persistent rules.

        Cleared by :meth:`end_session`. The new mode is derived from the path's
        current effective mode so ``+w`` adds to whatever is already there.
        """
        norm = normalize(path)
        new_mode = modes.apply_op(self.lookup(norm), op, bits)
        kept = tuple(g for g in self.session_grants if g.path != norm)
        grants = tuple(sorted(kept + (Entry(norm, new_mode),), key=lambda e: e.path))
        return replace(self, session_grants=grants)

    def end_session(self) -> "Acl":
        """Tear down the cwd overlay AND all ad-hoc temp grants."""
        return replace(self, session=None, session_grants=())

    def with_default(self, default: str) -> "Acl":
        return replace(self, default=modes.parse_mode(default))

    def _exact_mode(self, norm_path: str) -> str | None:
        for e in self.entries:
            if e.path == norm_path:
                return e.mode
        return None

    def _upsert(self, norm_path: str, mode: str) -> "Acl":
        others = tuple(e for e in self.entries if e.path != norm_path)
        merged = others + (Entry(norm_path, mode),)
        ordered = tuple(sorted(merged, key=lambda e: e.path))
        return replace(self, entries=ordered)

    # ----- (de)serialization -------------------------------------------------

    def to_dict(self) -> dict:
        data = {
            "version": self.version,
            "default": self.default,
            "entries": [{"path": e.path, "mode": e.mode} for e in self.entries],
        }
        if self.session:
            data["session"] = {
                "root": self.session.root,
                "mode": self.session.mode,
                **({"default": self.session.default} if self.session.default is not None else {}),
            }
        if self.session_grants:
            data["session_grants"] = [{"path": g.path, "mode": g.mode} for g in self.session_grants]
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Acl":
        entries = tuple(
            Entry(normalize(e["path"]), modes.parse_mode(e["mode"]))
            for e in data.get("entries", [])
        )
        session = None
        s = data.get("session")
        if s and s.get("root"):
            session = Session(
                root=normalize(s["root"]),
                mode=modes.parse_mode(s.get("mode", modes.ALL)),
                default=modes.parse_mode(s["default"]) if s.get("default") else None,
            )
        grants = tuple(
            Entry(normalize(g["path"]), modes.parse_mode(g["mode"]))
            for g in data.get("session_grants", [])
        )
        return cls(
            default=modes.parse_mode(data.get("default", "r--")),
            entries=tuple(sorted(entries, key=lambda e: e.path)),
            session=session,
            session_grants=tuple(sorted(grants, key=lambda e: e.path)),
            version=int(data.get("version", ACL_VERSION)),
        )

    @classmethod
    def seed(cls, default: str, entries: Iterable[tuple[str, str]]) -> "Acl":
        """Build an ACL from ``(path, mode)`` pairs (used by init/reset)."""
        norm = tuple(Entry(normalize(p), modes.parse_mode(m)) for p, m in entries)
        return cls(default=modes.parse_mode(default), entries=tuple(sorted(norm, key=lambda e: e.path)))


# ----- file IO ---------------------------------------------------------------


def load(path: str) -> Acl:
    """Load an ACL from ``path``; return an empty default ACL if absent."""
    if not os.path.exists(path):
        return Acl()
    with open(path, "r", encoding="utf-8") as fh:
        return Acl.from_dict(json.load(fh))


def save(acl: Acl, path: str) -> None:
    """Atomically write ``acl`` to ``path`` (temp file + os.replace)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(acl.to_dict(), fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
