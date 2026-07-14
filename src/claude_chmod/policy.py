"""The default permission policy: which directory classes get which mode.

These opinionated defaults make Claude useful (it can read almost everywhere)
while keeping it safe out of the box (it can write almost nowhere and cannot
read secrets at all). ``init`` and ``reset`` seed the ACL from this table.

Bits recap: r=read, w=write/edit, x=run-Bash-rooted-here.
"""

from __future__ import annotations

import fnmatch
import os

# Global fall-through mode for any path not covered by an entry below.
# r-- = read everywhere, write nowhere, execute nowhere, until granted.
DEFAULT_MODE = "r--"

# Paths whose contents are never even readable (credentials & key material).
# Globs here are also emitted as hard scoped *deny* rules by the compiler.
SECRET_GLOBS = (
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.config/gh",
    "~/.kube",
    "~/.docker/config.json",
    "~/.netrc",
    "~/Library/Keychains",
)

# Secret *patterns* matched anywhere in the tree (compiler emits these as
# path-suffix deny globs; the hook also blocks them by basename).
SECRET_PATTERNS = (
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/id_rsa",
    "**/id_ed25519",
)


def default_entries(home: str | None = None) -> list[tuple[str, str]]:
    """Return ``(path, mode)`` seed entries for the standard directory classes.

    Paths that do not exist on this machine are skipped, except secret dirs,
    which are always emitted so the rule exists before the dir does.
    """
    home = home or os.path.expanduser("~")

    def h(*parts: str) -> str:
        return os.path.join(home, *parts)

    candidates: list[tuple[str, str]] = [
        # Scratch space: full access.
        ("/tmp", "rwx"),
        (os.environ.get("TMPDIR", "/private/tmp").rstrip("/"), "rwx"),
        # System binaries: read + execute (run ls/git/grep), never write.
        ("/usr/bin", "r-x"),
        ("/bin", "r-x"),
        ("/usr/sbin", "r-x"),
        ("/sbin", "r-x"),
        ("/opt/homebrew/bin", "r-x"),
        ("/usr/local/bin", "r-x"),
        # System config: read-only.
        ("/etc", "r--"),
        ("/System", "r--"),
        ("/Library", "r--"),
        ("/usr", "r--"),
        # Downloads: readable, but no execute (avoid running downloaded payloads).
        (h("Downloads"), "r--"),
        # Home: read-only by default (configs, docs, sibling projects).
        (home, "r--"),
    ]

    entries: list[tuple[str, str]] = []
    for path, mode in candidates:
        if path and (os.path.isdir(path) or path == home):
            entries.append((path, mode))

    # Secrets: always present, even if the directory does not yet exist.
    for sg in SECRET_GLOBS:
        entries.append((os.path.expanduser(sg), "---"))

    return entries


# Basename globs that are always secret, wherever they appear in the tree
# (e.g. a .env inside an otherwise-writable project). The hook forces these to
# no-access regardless of the surrounding directory's ACL mode.
_SECRET_BASENAMES = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "*.p12",
    "*.keystore",
)


def is_secret_path(path: str) -> bool:
    """True if ``path`` is credential/key material that must never be exposed.

    Matches either a known secret directory (by prefix) or a secret basename
    pattern anywhere in the tree.
    """
    norm = os.path.realpath(os.path.expanduser(path))
    for sg in SECRET_GLOBS:
        root = os.path.realpath(os.path.expanduser(sg))
        if norm == root or norm.startswith(root.rstrip("/") + "/"):
            return True
    base = os.path.basename(norm)
    return any(fnmatch.fnmatch(base, pat) for pat in _SECRET_BASENAMES)


# Directories that agents and Claude Code itself write to constantly. These are
# always added to the sandbox's allowWrite/allowRead so routine work (temp files,
# build/tool caches, Claude Code's own session state) is never blocked — a
# more-specific allow that wins over the broad "home is read-only" deny. This is
# what makes clmod livable without hand-granting every cache dir.
#
# IMPORTANT: ~/.claude/chmod is deliberately NOT here — clmod's own state stays
# unwritable in-sandbox so the agent cannot self-grant by editing the ACL file.
_INFRA_DIRS = (
    # Temp / scratch (covers the Claude Code session scratchpad & cwd markers).
    "/tmp",
    "/private/tmp",
    "/private/var/folders",
    "$TMPDIR",
    # Claude Code operational state (transcripts, todos, shell snapshots, ...).
    "~/.claude/projects",
    "~/.claude/todos",
    "~/.claude/shell-snapshots",
    "~/.claude/statsig",
    "~/.claude/file-history",
    "~/.claude/history",
    "~/.claude/logs",
    "~/.claude/ide",
    "~/.claude/tmp",
    "~/.claude/.checkpoints",
    # Common dev / build / package caches.
    "~/.cache",
    "~/Library/Caches",
    "~/.npm",
    "~/.yarn",
    "~/.pnpm-store",
    "~/Library/pnpm",
    "~/.bun",
    "~/.deno",
    "~/.cargo",
    "~/.rustup",
    "~/.gradle",
    "~/.m2",
    "~/go",
    "~/.cocoapods",
    "~/Library/Developer/Xcode/DerivedData",
)


def clmod_state_dir() -> str:
    """clmod's own state dir — kept unwritable in-sandbox (anti self-grant)."""
    from . import config

    return os.path.realpath(config.home_dir())


def infra_write_dirs() -> list[str]:
    """Absolute, realpath'd infrastructure dirs that are always writable.

    Excludes anything under clmod's own state dir, so pre-allowing caches can
    never accidentally open up the ACL file.
    """
    state = clmod_state_dir()
    out: list[str] = []
    for d in _INFRA_DIRS:
        expanded = os.path.expandvars(os.path.expanduser(d))
        if not expanded or "$" in expanded:      # unset $TMPDIR etc.
            continue
        real = os.path.realpath(expanded)
        if real == state or real.startswith(state + "/"):
            continue
        out.append(real)
    return out
