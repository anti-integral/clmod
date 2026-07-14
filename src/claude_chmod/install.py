"""Installation: lay down the runtime tree, launchers, shell glue and policy.

``init`` is safe to re-run. It copies the package into ``~/.claude/chmod/lib``,
writes the ``claude-chmod`` and ``pretooluse`` launchers, the ``clauded`` shell
function, clones sandbox-runtime, seeds the default policy and compiles.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time

from . import acl as acl_mod
from . import compiler, config, policy, settings as settings_io
from .acl import Acl

SANDBOX_RUNTIME_URL = "https://github.com/anthropic-experimental/sandbox-runtime"

_LAUNCHER = """#!/usr/bin/env python3
import os, sys
HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.realpath(os.path.join(HERE, "..", "lib")))
from claude_chmod.{module} import main
sys.exit(main())
"""

_ZSHRC_BEGIN = "# >>> claude-chmod >>>"
_ZSHRC_END = "# <<< claude-chmod <<<"

# Standing context injected into every clauded session via --append-system-prompt.
# Kept free of $, backticks and double-quotes so it embeds safely inside a
# double-quoted shell argument. Single quotes are fine.
CLMOD_CONTEXT = (
    "This Claude Code session runs under clmod, a per-directory permission sandbox. "
    "You have read+write+execute in the directory clauded was launched from, read-only "
    "access elsewhere, and no access to secrets (~/.ssh, ~/.aws, .env, *.pem). Temp dirs, "
    "build/tool caches, and Claude Code's own state are pre-allowed, so routine work is not "
    "blocked. Bash runs inside an OS sandbox. "
    "When a built-in Edit/Write is blocked you will see a 'clmod: ... denied' message. When "
    "a Bash command fails with 'Operation not permitted' / 'Read-only file system' / a "
    "sandbox denial, that is the SAME thing: a directory you lack write access to. In BOTH "
    "cases do this ONCE, proactively, instead of retrying or working around it: RUN a grant "
    "command yourself (do not just tell the user, and do not edit the ACL file — only the "
    "commands work): 'clmodt +w DIR' for a TEMPORARY grant (this session, auto-revoked on "
    "exit) or 'clmod +w DIR' for a PERMANENT one. Running it pops a one-key Allow/Deny "
    "prompt for the user; on approval the grant applies automatically and you retry. Pick "
    "temporary vs permanent by the user's preference (ask briefly if unsure). If you keep "
    "needing new sibling directories, suggest the user relaunch with 'clauded --broad' "
    "(grants the whole workspace). A newly granted dir works immediately for built-in edits, "
    "but a Bash subprocess writing there may need clauded restarted."
)


def _clauded_sh(bin_dir: str, session_settings: str) -> str:
    return f"""# claude-chmod launcher — sourced from ~/.zshrc
export PATH="{bin_dir}:$PATH"
clauded() {{
  local root; root="$(pwd -P)"
  # Recompile the session settings with this cwd granted rwx, everything else
  # read-only. Applied only to THIS session via --settings; plain `claude`
  # is never affected.
  local broad=""
  if [ "${{1:-}}" = "--broad" ] || [ "${{1:-}}" = "-b" ]; then broad="--broad"; shift; fi
  clmod session begin --root "$root" $broad || return 1
  CLAUDE_CHMOD_ACTIVE=1 claude --dangerously-skip-permissions \\
      --settings "{session_settings}" \\
      --append-system-prompt "{CLMOD_CONTEXT}" "$@"
  local st=$?
  clmod session end
  return $st
}}
"""


def _clauded_script(claude_chmod: str, session_settings: str) -> str:
    """Standalone `clauded` executable (no shell sourcing required).

    A script — not a function — because it only spawns subprocesses; nothing
    needs to mutate the parent shell. A trap guarantees the session overlay is
    torn down even if claude is interrupted (Ctrl-C).
    """
    return f"""#!/usr/bin/env bash
# clmod launcher. Grants the current directory rwx for this session only.
# Pass --broad (or -b) as the first arg to also grant the whole workspace
# (the parent dir) for autonomous multi-directory runs.
set -u
CHMOD={claude_chmod!r}
root="$(pwd -P)"
BROAD=""
if [ "${{1:-}}" = "--broad" ] || [ "${{1:-}}" = "-b" ]; then BROAD="--broad"; shift; fi
"$CHMOD" session begin --root "$root" $BROAD || exit 1
trap '"$CHMOD" session end >/dev/null 2>&1' EXIT INT TERM
CLAUDE_CHMOD_ACTIVE=1 claude --dangerously-skip-permissions \\
    --settings {session_settings!r} \\
    --append-system-prompt "{CLMOD_CONTEXT}" "$@"
"""


def _claudedd_script() -> str:
    """`claudedd` — clmod OFF. Full access, no OS sandbox, no permission hooks.

    Runs plain `claude --dangerously-skip-permissions` with NO clmod session
    settings, so nothing constrains the session and the `/sandbox` slash command
    works (it isn't blocked by an active sandbox). The escape hatch.
    """
    return """#!/usr/bin/env bash
# claudedd: clmod OFF — full access, no sandbox, no hooks. /sandbox works here.
# Use for unrestricted sessions or to manage the sandbox via /sandbox.
exec claude --dangerously-skip-permissions "$@"
"""


def _clmodt_script(clmod: str) -> str:
    """`clmodt` — temporary-grant shortcut. Equivalent to `clmod ... --temp`.

    Sets CLMOD_DEFAULT_TEMP=1 so mode ops default to session-scoped grants;
    subcommands (ls/status/etc.) are unaffected, and `--perm` still forces a
    permanent grant.
    """
    return f"""#!/usr/bin/env bash
# clmodt: temporary (session-scoped) grants. Same as `clmod ... --temp`.
exec env CLMOD_DEFAULT_TEMP=1 {clmod!r} "$@"
"""


def _path_bin_dir() -> str | None:
    """A PATH directory we can safely drop launchers into (prefer ~/.local/bin).

    This is more robust than editing the user's shell rc, which may be managed
    by a dotfile tool and regenerated.
    """
    override = os.environ.get("CLAUDE_CHMOD_BIN_TARGET")
    if override:
        os.makedirs(override, exist_ok=True)
        return override
    candidates = [os.path.expanduser("~/.local/bin"), os.path.expanduser("~/bin")]
    path_dirs = os.environ.get("PATH", "").split(os.pathsep)
    for c in candidates:
        if c in path_dirs and os.path.isdir(c) and os.access(c, os.W_OK):
            return c
    # Fall back to ~/.local/bin (create it); user may need to add it to PATH.
    fallback = os.path.expanduser("~/.local/bin")
    os.makedirs(fallback, exist_ok=True)
    return fallback


def _install_path_launchers() -> str | None:
    """Symlink claude-chmod and write the clauded script into a PATH dir."""
    target = _path_bin_dir()
    if not target:
        return None
    # Drop a stale launcher from the previous command name, if present.
    old = os.path.join(target, "claude-chmod")
    if os.path.islink(old) or os.path.exists(old):
        try:
            os.remove(old)
        except OSError:
            pass
    # Symlink clmod -> installed launcher (replace any stale link).
    link = os.path.join(target, "clmod")
    src = os.path.join(config.bin_dir(), "clmod")
    if os.path.islink(link) or os.path.exists(link):
        try:
            os.remove(link)
        except OSError:
            pass
    try:
        os.symlink(src, link)
    except OSError:
        shutil.copy2(src, link)
        os.chmod(link, 0o755)
    # clauded standalone script.
    clauded = os.path.join(target, "clauded")
    with open(clauded, "w", encoding="utf-8") as fh:
        fh.write(_clauded_script(link, config.session_settings_path()))
    os.chmod(clauded, 0o755)
    # clmodt temporary-grant shortcut.
    clmodt = os.path.join(target, "clmodt")
    with open(clmodt, "w", encoding="utf-8") as fh:
        fh.write(_clmodt_script(link))
    os.chmod(clmodt, 0o755)
    # claudedd escape hatch (clmod off).
    claudedd = os.path.join(target, "claudedd")
    with open(claudedd, "w", encoding="utf-8") as fh:
        fh.write(_claudedd_script())
    os.chmod(claudedd, 0o755)
    return target


def init(*, seed: bool = True, clone: bool = True, shell: bool = True) -> int:
    home = config.home_dir()
    for d in (home, config.compiled_dir(), config.backups_dir(),
              config.vendor_dir(), config.lib_dir(), config.bin_dir()):
        os.makedirs(d, exist_ok=True)

    _install_lib()
    _write_launchers()
    _write_clauded(home)
    path_dir = _install_path_launchers()      # primary: PATH-dir launchers (robust)
    if shell:
        _patch_zshrc(home)                     # secondary: shell rc (may be managed)
    if clone:
        _clone_runtime()

    acl_file = config.acl_path()
    if seed and not os.path.exists(acl_file):
        acl = Acl.seed(policy.DEFAULT_MODE, policy.default_entries())
        acl_mod.save(acl, acl_file)
        print(f"seeded default policy: {len(acl.entries)} entries -> {acl_file}")

    report = compiler.compile(acl_mod.load(acl_file))
    print(f"compiled session settings ({report['denyRules']} deny rules) + sandbox profile")
    print(f"  -> {report['settings']}")

    _print_next_steps(home, path_dir)
    return 0


def _install_lib() -> None:
    src = os.path.dirname(os.path.realpath(__file__))          # .../claude_chmod
    dest = os.path.join(config.lib_dir(), "claude_chmod")
    if os.path.realpath(src) == os.path.realpath(dest):
        return  # already running from the install location
    shutil.copytree(src, dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def _write_launchers() -> None:
    # Remove a stale launcher from the previous command name, if present.
    stale = os.path.join(config.bin_dir(), "claude-chmod")
    if os.path.exists(stale):
        os.remove(stale)
    for name, module in (("clmod", "cli"), ("pretooluse", "hook"), ("posthook", "posthook")):
        path = os.path.join(config.bin_dir(), name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(_LAUNCHER.format(module=module))
        os.chmod(path, 0o755)


def _write_clauded(home: str) -> None:
    path = os.path.join(home, "clauded.sh")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(_clauded_sh(config.bin_dir(), config.session_settings_path()))


def _patch_zshrc(home: str) -> None:
    zshrc = os.path.expanduser("~/.zshrc")
    block = (
        f"{_ZSHRC_BEGIN}\n"
        f'[ -f "{home}/clauded.sh" ] && source "{home}/clauded.sh"\n'
        f"{_ZSHRC_END}\n"
    )
    existing = ""
    if os.path.exists(zshrc):
        with open(zshrc, "r", encoding="utf-8") as fh:
            existing = fh.read()
    if _ZSHRC_BEGIN in existing:
        print("~/.zshrc already wired for claude-chmod (skipped)")
        return
    if existing:
        shutil.copy2(zshrc, zshrc + f".claude-chmod.bak.{time.strftime('%Y%m%d-%H%M%S')}")
    with open(zshrc, "a", encoding="utf-8") as fh:
        if existing and not existing.endswith("\n"):
            fh.write("\n")
        fh.write("\n" + block)
    print(f"wired ~/.zshrc to source {home}/clauded.sh")


def _clone_runtime() -> None:
    dest = os.path.join(config.vendor_dir(), "sandbox-runtime")
    if os.path.isdir(dest):
        print("sandbox-runtime already present (skipped clone)")
        return
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", SANDBOX_RUNTIME_URL, dest],
            check=True, capture_output=True, text=True, timeout=120,
        )
        print(f"cloned sandbox-runtime -> {dest}")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError) as e:
        print(f"WARN: could not clone sandbox-runtime ({e}); "
              "the built-in sandbox.filesystem config still applies.", file=sys.stderr)


def _print_next_steps(home: str, path_dir: str | None) -> None:
    print("\nclmod installed (session-only; your plain `claude` is unchanged).")
    if path_dir:
        print(f"  Launchers: {path_dir}/clmod  and  {path_dir}/clauded")
        if path_dir not in os.environ.get("PATH", "").split(os.pathsep):
            print(f"  NOTE: add {path_dir} to your PATH.")
    print("  1. Refresh your shell's command cache:  hash -r   (or open a new terminal)")
    print("  2. cd into a project and run:  clauded")
    print("     -> rwx to that folder, read-only everywhere else, secrets blocked,")
    print("        Bash sandboxed, and NO approval prompts.")
    print("  3. Grant more access when Claude hits a wall:")
    print("       clmodt +w ~/some/dir   (temporary — just this session)")
    print("       clmod  +w ~/some/dir   (permanent — until you revoke it)")
    print("  Escape hatch (no sandbox, no clmod, /sandbox works):  claudedd")
    print("  Inspect: clmod status   |   Diagnose: clmod doctor")


def uninstall() -> int:
    """Remove managed rules/hooks from settings.json and restore broad allows."""
    settings_file = config.settings_path()
    s = settings_io.load(settings_file)
    manifest = compiler.load_manifest()
    settings_io.backup(settings_file, config.backups_dir())

    compiler._strip_managed(s, manifest)
    # Restore quarantined allow rules.
    restored = manifest.get("quarantinedAllow", [])
    if restored:
        allow = s.setdefault("permissions", {}).setdefault("allow", [])
        for r in restored:
            if r not in allow:
                allow.append(r)
    # Drop our sandbox config + metadata.
    s.pop("claude-chmod", None)
    if "sandbox" in s:
        s["sandbox"].pop("filesystem", None)
        s["sandbox"].pop("enabled", None)
        if not s["sandbox"]:
            s.pop("sandbox")
    settings_io.save(s, settings_file)
    _unpatch_zshrc()
    print(f"removed managed rules/hooks; restored {len(restored)} allow rule(s).")
    print("Note: ~/.claude/chmod/ left in place; `rm -rf ~/.claude/chmod` to fully remove.")
    return 0


def _unpatch_zshrc() -> None:
    zshrc = os.path.expanduser("~/.zshrc")
    if not os.path.exists(zshrc):
        return
    with open(zshrc, "r", encoding="utf-8") as fh:
        lines = fh.readlines()
    out, skipping = [], False
    for line in lines:
        if line.strip() == _ZSHRC_BEGIN:
            skipping = True
            continue
        if line.strip() == _ZSHRC_END:
            skipping = False
            continue
        if not skipping:
            out.append(line)
    with open(zshrc, "w", encoding="utf-8") as fh:
        fh.writelines(out)
