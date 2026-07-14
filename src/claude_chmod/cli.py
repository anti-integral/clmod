"""The ``clmod`` command-line interface.

Two call shapes:

1. chmod-style mode ops:   ``clmod +w PATH``  /  ``-rwx PATH``  /  ``=r PATH``
2. subcommands:            ``ls status audit reset panic compile doctor init
                              session uninstall``

Every mutation recompiles settings.json + the sandbox profile so the on-disk
enforcement always matches the ACL.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

from . import acl as acl_mod
from . import compiler, config, grant, modes, policy, sandbox
from .acl import Acl, Session
from .paths import normalize

# Any token beginning with + - = is treated as a chmod-style mode op; invalid
# bits then produce a friendly ModeError rather than an argparse "invalid choice".
_OP_RE = re.compile(r"^([+\-=])([A-Za-z-]+)$")


# ----- small helpers ---------------------------------------------------------


def _load() -> Acl:
    return acl_mod.load(config.acl_path())


def _save_and_compile(acl: Acl) -> dict:
    acl_mod.save(acl, config.acl_path())
    return compiler.compile(acl)


def _tag(mode: str) -> str:
    return f"[{mode}]"


def _err(msg: str) -> int:
    print(f"clmod: {msg}", file=sys.stderr)
    return 2


# ----- chmod-style mode ops --------------------------------------------------


# Flags accepted alongside a mode op. --temp (also -t / --session) makes the
# grant session-scoped (auto-revoked when the clauded session ends). Forced
# permanent with --perm even when invoked via the clmodt alias.
_TEMP_FLAGS = {"--temp", "-t", "--session"}
_PERM_FLAGS = {"--perm", "--permanent"}


def cmd_op(op: str, bits: str, args: list[str]) -> int:
    modes.parse_bits(bits)   # validate early (raises ModeError, handled by main)
    temp = os.environ.get("CLMOD_DEFAULT_TEMP") == "1"   # set by the clmodt alias
    paths: list[str] = []
    for a in args:
        if a in _TEMP_FLAGS:
            temp = True
        elif a in _PERM_FLAGS:
            temp = False
        else:
            paths.append(a)
    if not paths:
        return _err(f"'{op}{bits}' needs at least one path")
    kind = "temporary (this session)" if temp else "permanent"

    # Inside a sandboxed clauded session Claude cannot write the ACL itself; the
    # PostToolUse hook applies the grant after you approve the native prompt.
    if os.environ.get("CLAUDE_CHMOD_ACTIVE") == "1":
        for raw in paths:
            print(f"  requested {kind}: {op}{bits} {normalize(raw)}")
        print("Approve the prompt to apply; then retry the blocked action.")
        return 0

    acl = _load()
    if temp and acl.session is None:
        print("note: no active clauded session — a temporary grant would not be "
              "auto-revoked. Start `clauded` first, or use a permanent grant.",
              file=sys.stderr)
    acl, report = grant.apply_grant(op, bits, paths, temp)

    for raw in paths:
        norm = normalize(raw)
        print(f"  {_tag(acl.lookup(norm))} {norm}   [{kind}]")
    print(f"compiled: {report['denyRules']} deny rules, sandbox profile updated")
    if temp:
        print("note: temporary grant — revoked automatically when this clauded session ends.")
    else:
        print("note: permanent grant — persists across sessions until you revoke it "
              "(clmod -<bits> PATH).")
    if report.get("quarantined"):
        print(f"note: quarantined broad allow rules: {', '.join(report['quarantined'])}")
    return 0


# ----- subcommands -----------------------------------------------------------


def cmd_ls(_args) -> int:
    acl = _load()
    print(f"default: {_tag(acl.default)}")
    if acl.session:
        print(f"session: {_tag(acl.session.mode)} {acl.session.root} (active)")
    for g in acl.session_grants:
        print(f"  {_tag(g.mode)} {g.path}   [temporary]")
    if not acl.entries:
        if not acl.session_grants:
            print("(no explicit rules)")
        return 0
    for e in acl.entries:
        print(f"  {_tag(e.mode)} {e.path}")
    return 0


def cmd_status(args) -> int:
    acl = _load()
    if args.path:
        norm = normalize(args.path)
        mode, reason = acl.explain(norm)
        secret = policy.is_secret_path(norm)
        print(f"{_tag('---' if secret else mode)} {norm}")
        print(f"  effective: {'--- (secret: always blocked)' if secret else mode}")
        print(f"  reason   : {reason}")
        return 0
    print("EFFECTIVE PERMISSIONS")
    print(f"  default region : {_tag(acl.default)}  (r=read w=write x=exec)")
    if acl.session:
        print(f"  session grant  : {_tag(acl.session.mode)} {acl.session.root}")
    for g in acl.session_grants:
        print(f"  temp grant     : {_tag(g.mode)} {g.path}")
    print("  explicit rules :")
    for e in acl.entries:
        print(f"    {_tag(e.mode)} {e.path}")
    print(f"  secrets        : [---] {', '.join(policy.SECRET_GLOBS[:4])} ...")
    return 0


def cmd_audit(args) -> int:
    acl = _load()
    norm = normalize(args.path)
    mode = acl.lookup(norm)
    secret = policy.is_secret_path(norm)
    fs = sandbox.build_filesystem(acl)

    def covered(globs):
        return any(_glob_covers(g, norm) for g in globs)

    print(f"Path: {norm}")
    print(f"Effective: {'--- (secret)' if secret else mode}\n")
    print("Enforcement chain:")
    # L1
    l1 = []
    if secret or not modes.has(mode, "w"):
        l1.append("write denied")
    if secret or not modes.has(mode, "r"):
        l1.append("read denied")
    print(f"  L1 (settings deny) : {', '.join(l1) if l1 else 'no managed deny (allowed)'}")
    # L2
    l2r = "deny" if covered(fs.get("denyRead", [])) and not covered(fs.get("allowRead", [])) else "allow"
    l2w = "allow" if covered(fs.get("allowWrite", [])) else "deny"
    print(f"  L2 (OS sandbox)    : read={l2r}, write={l2w}")
    # L3
    if secret:
        l3 = "deny (secret material)"
    else:
        bits = "".join(b for b in "rwx" if modes.has(mode, b)) or "-"
        l3 = f"allow up to '{bits}', deny beyond"
    print(f"  L3 (PreToolUse)    : {l3}")
    return 0


def cmd_reset(_args) -> int:
    acl = Acl.seed(policy.DEFAULT_MODE, policy.default_entries())
    report = _save_and_compile(acl)
    print(f"reset to default policy: {len(acl.entries)} entries, {report['denyRules']} deny rules")
    return 0


def cmd_panic(_args) -> int:
    acl = _load()
    # Clamp every entry to read-only (drop w and x); secrets stay ---.
    clamped = []
    for e in acl.entries:
        new = modes.apply_op(e.mode, "-", "wx")
        clamped.append((e.path, new))
    panicked = Acl.seed("r--", clamped)  # default read-only, no session
    report = _save_and_compile(panicked)
    print("PANIC: all write/execute revoked. Everything is read-only (r--).")
    print("Run 'clmod reset' to restore the default policy.")
    return 0


def cmd_compile(_args) -> int:
    report = compiler.compile(_load())
    print(f"compiled: {report['denyRules']} deny rules -> {report['settings']}")
    if report.get("backup"):
        print(f"backup: {report['backup']}")
    return 0


def cmd_session(args) -> int:
    acl = _load()
    if args.action == "begin":
        root = normalize(args.root)
        acl = acl.with_session(Session(root=root, mode=args.mode, default=args.default))
        broad_root = None
        if getattr(args, "broad", False):
            # Broaden to the whole workspace: grant the parent dir rwx too, so
            # sibling projects/files are writable without repeated grants.
            broad_root = os.path.dirname(root) or root
            acl = acl.with_session_grant(broad_root, "=", "rwx")
        _save_and_compile(acl)
        _print_banner(acl, root, broad_root)
    elif args.action == "end":
        acl = acl.end_session()          # clears cwd overlay AND temp grants
        _save_and_compile(acl)
    return 0


def _print_banner(acl: Acl, root: str, broad_root: str | None = None) -> None:
    bar = "=" * 70
    print(bar)
    print("  CLMOD SANDBOX ACTIVE  (no approval prompts; OS-sandboxed)")
    print(bar)
    if broad_root:
        print(f"  [+rwx] {broad_root}   <- BROAD: whole workspace (read/write/execute)")
    else:
        print(f"  [+rwx] {root}   <- this directory tree (read/write/execute)")
    print(f"  [+rwx] /tmp, caches, Claude Code state  (pre-allowed)")
    print(f"  [r--]  rest of filesystem (read-only)")
    print(f"  [---]  {', '.join(policy.SECRET_GLOBS[:3])} ... (no access)")
    print("  Blocked writes -> Claude runs `clmodt +w <dir>` for a one-key approval.")
    print(f"  `clmod status` for the full policy.")
    print(bar)


def cmd_doctor(_args) -> int:
    from .doctor import run as doctor_run
    return doctor_run()


def cmd_init(args) -> int:
    from .install import init as install_init
    return install_init(seed=not args.no_seed, clone=not args.no_clone, shell=not args.no_shell)


def cmd_uninstall(_args) -> int:
    from .install import uninstall
    return uninstall()


# ----- glob helper for audit -------------------------------------------------


def _glob_covers(glob: str, path: str) -> bool:
    base = glob[: -len("/**")] if glob.endswith("/**") else glob
    if base == "/":
        return True
    return path == base or path.startswith(base.rstrip("/") + "/")


# ----- argument parsing ------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="clmod", description=__doc__)
    sub = p.add_subparsers(dest="command")

    sub.add_parser("ls", help="list explicit rules")

    sp = sub.add_parser("status", help="show effective permissions")
    sp.add_argument("path", nargs="?", help="optional path to inspect")

    sp = sub.add_parser("audit", help="explain why a path has its perms (L1/L2/L3)")
    sp.add_argument("path")

    sub.add_parser("reset", help="restore the default policy")
    sub.add_parser("panic", help="revoke all write/execute immediately (read-only)")
    sub.add_parser("compile", help="recompile settings.json + sandbox from the ACL")
    sub.add_parser("doctor", help="diagnose the installation")

    sp = sub.add_parser("init", help="install hooks, launcher and default policy")
    sp.add_argument("--no-seed", action="store_true", help="do not seed the default ACL")
    sp.add_argument("--no-clone", action="store_true", help="do not clone sandbox-runtime")
    sp.add_argument("--no-shell", action="store_true", help="do not modify ~/.zshrc")

    sub.add_parser("uninstall", help="remove managed rules/hooks and restore allows")

    sp = sub.add_parser("session", help="(internal) manage the launcher session overlay")
    sp.add_argument("action", choices=["begin", "end"])
    sp.add_argument("--root", default=os.getcwd())
    sp.add_argument("--mode", default=modes.ALL)
    sp.add_argument("--default", default=None)
    sp.add_argument("--broad", action="store_true",
                    help="also grant the parent (whole workspace) rwx for the session")
    return p


_DISPATCH = {
    "ls": cmd_ls, "status": cmd_status, "audit": cmd_audit, "reset": cmd_reset,
    "panic": cmd_panic, "compile": cmd_compile, "doctor": cmd_doctor,
    "init": cmd_init, "uninstall": cmd_uninstall, "session": cmd_session,
}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        build_parser().print_help()
        return 0

    m = _OP_RE.match(argv[0])
    if m:
        try:
            return cmd_op(m.group(1), m.group(2), argv[1:])
        except modes.ModeError as e:
            return _err(str(e))

    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    return _DISPATCH[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
