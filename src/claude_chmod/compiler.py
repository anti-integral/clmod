"""The compiler: project the ACL onto Claude Code's settings.json + sandbox.

This is the only component that writes settings.json. It is *idempotent* and
*surgical*: it tracks exactly which rules and hooks it owns in a sidecar
``manifest.json`` and only ever touches those, never the user's hand-written
rules. Re-running ``compile`` always converges to the same managed state.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

from . import config, modes, policy, sandbox, settings as settings_io
from .acl import Acl
from .hook import MATCHER as HOOK_MATCHER
from .paths import anchor_glob

MANIFEST_VERSION = 1

# Built-in file tools whose access we govern via scoped deny rules.
_WRITE_RULE_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
_READ_RULE_TOOLS = ("Read",)

# Broad allow rules that would let Claude read/write/run anywhere. We move these
# out of the way (into the manifest) so the default-deny posture actually holds.
# Specific allows like Bash(python3:*) or Bash(git:*) are intentionally kept.
_BROAD_ALLOW = frozenset(
    [t for tool in ("Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Bash")
     for t in (tool, f"{tool}(*)", f"{tool}(**)", f"{tool}(./**)", f"{tool}(/**)",
               f"{tool}(~/**)", f"{tool}(:*)")]
)

# Sentinels used to recognize OUR hook block even if the manifest is lost.
_HOOK_SENTINELS = ("claude-chmod", "claude_chmod", "pretooluse", "posthook")


def hook_command() -> str:
    """Absolute command Claude Code runs for the managed PreToolUse hook."""
    return os.path.join(config.bin_dir(), "pretooluse")


def posthook_command() -> str:
    """Absolute command for the managed PostToolUse hook (applies approved grants)."""
    return os.path.join(config.bin_dir(), "posthook")


# ----- manifest --------------------------------------------------------------


def load_manifest() -> dict:
    p = config.manifest_path()
    if not os.path.exists(p):
        return {"version": MANIFEST_VERSION, "managedDeny": [], "quarantinedAllow": []}
    with open(p, "r", encoding="utf-8") as fh:
        return json.load(fh)


def save_manifest(manifest: dict) -> None:
    os.makedirs(config.home_dir(), exist_ok=True)
    tmp = config.manifest_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, config.manifest_path())


# ----- deny-rule synthesis ---------------------------------------------------


def managed_denies(acl: Acl) -> list[str]:
    """Scoped deny rules for the restrictive named entries + all secrets.

    Uses session-aware ``lookup`` per path so a session ``rwx`` grant on the
    cwd is never shadowed by a deny derived from a stale read-only rule.
    """
    rules: list[str] = []

    paths = {e.path for e in acl.entries}
    if acl.session:
        paths.add(acl.session.root)
    paths.update(g.path for g in acl.session_grants)

    for p in sorted(paths):
        mode = acl.lookup(p)
        glob = anchor_glob(p)
        if not modes.has(mode, "w"):
            for tool in _WRITE_RULE_TOOLS:
                rules.append(f"{tool}({glob})")
        if not modes.has(mode, "r"):
            for tool in _READ_RULE_TOOLS:
                rules.append(f"{tool}({glob})")

    # Secret directories: hard deny read + write.
    for sg in policy.SECRET_GLOBS:
        p = os.path.realpath(os.path.expanduser(sg))
        glob = anchor_glob(p)
        for tool in _READ_RULE_TOOLS + _WRITE_RULE_TOOLS:
            rules.append(f"{tool}({glob})")
    # Secret basename patterns anywhere in the tree.
    for pat in policy.SECRET_PATTERNS:
        for tool in _READ_RULE_TOOLS + _WRITE_RULE_TOOLS:
            rules.append(f"{tool}({pat})")

    return _dedup(rules)


def _dedup(items: list[str]) -> list[str]:
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


# ----- settings transforms (pure-ish; operate on the dict in place) ----------


def _strip_managed(settings: dict, manifest: dict) -> None:
    perms = settings.setdefault("permissions", {})
    deny = perms.get("deny", [])
    managed = set(manifest.get("managedDeny", []))
    perms["deny"] = [r for r in deny if r not in managed]

    hooks = settings.get("hooks") or {}
    for event in ("PreToolUse", "PostToolUse"):
        blocks = hooks.get(event)
        if blocks is None:
            continue
        kept = [blk for blk in blocks if not _is_our_hook(blk)]
        if kept:
            hooks[event] = kept
        else:
            hooks.pop(event, None)
    if hooks or "hooks" in settings:
        settings["hooks"] = hooks


def _is_our_hook(block: dict) -> bool:
    for h in block.get("hooks", []):
        cmd = h.get("command", "")
        if any(s in cmd for s in _HOOK_SENTINELS):
            return True
    return False


def _quarantine_broad_allows(settings: dict, manifest: dict) -> list[str]:
    perms = settings.setdefault("permissions", {})
    allow = perms.get("allow", [])
    kept, moved = [], []
    for rule in allow:
        if rule.strip() in _BROAD_ALLOW:
            moved.append(rule)
        else:
            kept.append(rule)
    perms["allow"] = kept
    if moved:
        q = set(manifest.get("quarantinedAllow", []))
        q.update(moved)
        manifest["quarantinedAllow"] = sorted(q)
    return moved


def _apply_denies(settings: dict, denies: list[str]) -> None:
    perms = settings.setdefault("permissions", {})
    existing = perms.get("deny", [])
    # Append managed denies that are not already present.
    merged = list(existing)
    for r in denies:
        if r not in merged:
            merged.append(r)
    perms["deny"] = merged


def _register_hook(settings: dict) -> None:
    hooks = settings.setdefault("hooks", {})
    hooks.setdefault("PreToolUse", []).append({
        "matcher": HOOK_MATCHER,
        "hooks": [{"type": "command", "command": hook_command()}],
    })
    # PostToolUse applies clmod/clmodt grants after the user approves them.
    hooks.setdefault("PostToolUse", []).append({
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": posthook_command()}],
    })


def _set_sandbox(settings: dict, acl: Acl) -> None:
    sb = settings.setdefault("sandbox", {})
    sb["enabled"] = True
    # Auto-approve Bash precisely BECAUSE it runs inside the OS sandbox: this is
    # what lets clauded run with zero approval prompts while staying contained.
    sb["autoAllowBashIfSandboxed"] = True
    sb["filesystem"] = sandbox.build_filesystem(acl)


def _metadata() -> dict:
    return {
        "managed": True,
        "version": MANIFEST_VERSION,
        "compiledAt": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "tool": "claude-chmod",
    }


# ----- top-level compile -----------------------------------------------------


def compile(acl: Acl | None = None, *, write_profile: bool = True) -> dict:
    """Recompile settings.json + sandbox profile from the ACL.

    Returns a small report dict describing what changed.
    """
    if acl is None:
        from . import acl as acl_mod
        acl = acl_mod.load(config.acl_path())

    settings_file = config.settings_path()
    manifest = load_manifest()

    s = settings_io.load(settings_file)
    backup_path = settings_io.backup(settings_file, config.backups_dir())

    # 1. Remove our previous managed rules/hooks so we recompute cleanly.
    _strip_managed(s, manifest)
    # 2. Quarantine dangerous broad allows (cumulative in manifest).
    quarantined = _quarantine_broad_allows(s, manifest)
    # 3. Recompute and apply managed deny rules.
    denies = managed_denies(acl)
    _apply_denies(s, denies)
    # 4. Register the PreToolUse hook.
    _register_hook(s)
    # 5. Project the OS sandbox.
    _set_sandbox(s, acl)
    # 6. Stamp metadata.
    s["claude-chmod"] = _metadata()

    settings_io.save(s, settings_file)

    manifest["managedDeny"] = denies
    manifest["hookCommand"] = hook_command()
    manifest["compiledAt"] = _metadata()["compiledAt"]
    manifest["settingsHash"] = _hash_file(settings_file)
    save_manifest(manifest)

    if write_profile:
        sandbox.write_seatbelt_profile(acl, config.profile_path())

    return {
        "settings": settings_file,
        "backup": backup_path,
        "denyRules": len(denies),
        "quarantined": quarantined,
        "profile": config.profile_path() if write_profile else None,
    }


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()
