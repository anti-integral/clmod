"""``claude-chmod doctor``: verify the installation is wired correctly."""

from __future__ import annotations

import os
import shutil

from . import compiler, config, sandbox, settings as settings_io

OK, WARN, FAIL = "OK  ", "WARN", "FAIL"


def _line(status: str, label: str, detail: str = "") -> tuple[str, str, str]:
    return (status, label, detail)


def collect() -> list[tuple[str, str, str]]:
    results: list[tuple[str, str, str]] = []
    settings_file = config.settings_path()

    if not os.path.exists(settings_file):
        results.append(_line(FAIL, "settings.json", f"missing at {settings_file}"))
        return results
    results.append(_line(OK, "settings.json", settings_file))

    s = settings_io.load(settings_file)

    meta = s.get("claude-chmod", {})
    results.append(_line(OK if meta.get("managed") else FAIL, "managed metadata",
                         f"compiledAt={meta.get('compiledAt', '?')}" if meta else "run: clmod compile"))

    # Hook registered + launcher present/executable.
    pre = (s.get("hooks") or {}).get("PreToolUse", [])
    cmds = [h.get("command", "") for blk in pre for h in blk.get("hooks", [])]
    hook_cmd = compiler.hook_command()
    if hook_cmd in cmds:
        if os.access(hook_cmd, os.X_OK):
            results.append(_line(OK, "PreToolUse hook", hook_cmd))
        else:
            results.append(_line(FAIL, "PreToolUse hook", f"launcher not executable: {hook_cmd}"))
    else:
        results.append(_line(FAIL, "PreToolUse hook", "not registered; run: clmod compile"))

    # ACL.
    results.append(_line(OK if os.path.exists(config.acl_path()) else WARN, "acl.json",
                         config.acl_path()))

    # No broad allows remain.
    allow = (s.get("permissions") or {}).get("allow", [])
    broad = [r for r in allow if r.strip() in compiler._BROAD_ALLOW]
    results.append(_line(OK if not broad else FAIL, "default-deny posture",
                         "no broad allows" if not broad else f"broad allows still present: {broad}"))

    # Sandbox config.
    sb = s.get("sandbox") or {}
    if sb.get("enabled") and sb.get("filesystem"):
        results.append(_line(OK, "sandbox.filesystem",
                             f"{len(sb['filesystem'].get('allowWrite', []))} writable root(s)"))
    else:
        results.append(_line(FAIL, "sandbox.filesystem", "not configured; run: clmod compile"))

    # Seatbelt profile.
    results.append(_line(OK if os.path.exists(config.profile_path()) else WARN, "seatbelt profile",
                         config.profile_path()))

    # sandbox-runtime vendored (optional fallback).
    results.append(_line(OK if sandbox.runtime_available(config.vendor_dir()) else WARN,
                         "sandbox-runtime", "vendored" if sandbox.runtime_available(config.vendor_dir())
                         else "not cloned (built-in sandbox still works)"))

    # claude binary.
    claude = shutil.which("claude") or (os.path.expanduser("~/.local/bin/claude")
                                        if os.path.exists(os.path.expanduser("~/.local/bin/claude")) else None)
    results.append(_line(OK if claude else WARN, "claude binary", claude or "not found on PATH"))

    return results


def run() -> int:
    results = collect()
    print("clmod doctor\n")
    for status, label, detail in results:
        print(f"  [{status}] {label:<22} {detail}")
    fails = [r for r in results if r[0] == FAIL]
    print()
    if fails:
        print(f"{len(fails)} problem(s) found.")
        return 1
    print("all good.")
    return 0
