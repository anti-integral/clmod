import json
import subprocess
import sys

from claude_chmod import hook
from claude_chmod.acl import Acl, Session


def _decision(event, acl):
    return hook.decide(event, acl)["hookSpecificOutput"]["permissionDecision"]


def _reason(event, acl):
    return hook.decide(event, acl)["hookSpecificOutput"]["permissionDecisionReason"]


def base_acl():
    # /Users/me/proj = rwx, everything else read-only, ~/.ssh = ---
    return Acl.seed("r--", [("/Users/me/proj", "rwx"), ("/Users/me/secret", "---")])


# ----- never returns ask -----------------------------------------------------


def test_never_returns_ask():
    acl = base_acl()
    events = [
        {"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}, "cwd": "/Users/me/proj"},
        {"tool_name": "Edit", "tool_input": {"file_path": "/Users/me/other/x"}, "cwd": "/Users/me"},
        {"tool_name": "Write", "tool_input": {}, "cwd": "/Users/me/proj"},
        {"tool_name": "Bash", "tool_input": {"command": "echo hi"}, "cwd": "/Users/me/proj"},
        {"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": "/Users/me/other"},
    ]
    for e in events:
        assert _decision(e, acl) != "ask"


# ----- read -------------------------------------------------------------------


def test_read_allowed_under_default_readonly():
    acl = base_acl()
    e = {"tool_name": "Read", "tool_input": {"file_path": "/Users/me/other/notes.md"}, "cwd": "/Users/me"}
    assert _decision(e, acl) == "allow"


def test_read_denied_in_no_access_dir():
    acl = base_acl()
    e = {"tool_name": "Read", "tool_input": {"file_path": "/Users/me/secret/data"}, "cwd": "/Users/me"}
    assert _decision(e, acl) == "deny"


def test_secret_basename_always_denied_even_in_rwx():
    acl = base_acl()
    # .env lives inside the rwx project, but is still blocked.
    e = {"tool_name": "Read", "tool_input": {"file_path": "/Users/me/proj/.env"}, "cwd": "/Users/me/proj"}
    d = hook.decide(e, acl)["hookSpecificOutput"]
    assert d["permissionDecision"] == "deny"
    assert "secret" in d["permissionDecisionReason"].lower()


# ----- write ------------------------------------------------------------------


def test_write_allowed_in_rwx():
    acl = base_acl()
    e = {"tool_name": "Edit", "tool_input": {"file_path": "/Users/me/proj/src/main.py"}, "cwd": "/Users/me/proj"}
    assert _decision(e, acl) == "allow"


def test_write_denied_in_readonly_with_grant_command():
    acl = base_acl()
    e = {"tool_name": "Write", "tool_input": {"file_path": "/Users/me/other/x.txt"}, "cwd": "/Users/me"}
    out = hook.decide(e, acl)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    reason = out["permissionDecisionReason"]
    # offers BOTH the temporary and permanent grant commands
    assert "clmodt +w /Users/me/other" in reason
    assert "clmod +w /Users/me/other" in reason


# ----- bash -------------------------------------------------------------------


def test_bash_allowed_when_x_granted():
    acl = base_acl()
    e = {"tool_name": "Bash", "tool_input": {"command": "npm test"}, "cwd": "/Users/me/proj"}
    assert _decision(e, acl) == "allow"


def test_bash_denied_without_x_with_grant_command():
    acl = base_acl()
    e = {"tool_name": "Bash", "tool_input": {"command": "ls -la"}, "cwd": "/Users/me/other"}
    out = hook.decide(e, acl)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    reason = out["permissionDecisionReason"]
    assert "clmodt +x /Users/me/other" in reason
    assert "clmod +x /Users/me/other" in reason


def test_bash_leading_cd_changes_root():
    acl = base_acl()
    # cd into the rwx project from a read-only cwd -> allowed
    e = {"tool_name": "Bash", "tool_input": {"command": "cd /Users/me/proj && npm test"}, "cwd": "/Users/me/other"}
    assert _decision(e, acl) == "allow"


def test_unknown_tool_defers():
    acl = base_acl()
    e = {"tool_name": "WebFetch", "tool_input": {"url": "https://x"}, "cwd": "/Users/me/proj"}
    assert _decision(e, acl) == "defer"


def test_grant_command_triggers_native_ask():
    acl = base_acl()
    for cmd in ("clmodt +w /Users/me/other", "clmod +x /Users/me/other --perm"):
        e = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "/Users/me/proj"}
        assert _decision(e, acl) == "ask"


def test_clmod_subcommand_not_treated_as_grant():
    acl = base_acl()
    # `clmod status` is a read, not a permission change — rooted in rwx proj -> allow
    e = {"tool_name": "Bash", "tool_input": {"command": "clmod status"}, "cwd": "/Users/me/proj"}
    assert _decision(e, acl) == "allow"


def test_session_overlay_affects_decision():
    acl = base_acl().with_session(Session(root="/Users/me/other", mode="rwx"))
    e = {"tool_name": "Write", "tool_input": {"file_path": "/Users/me/other/x"}, "cwd": "/Users/me/other"}
    assert _decision(e, acl) == "allow"


# ----- main() end-to-end via stdin/stdout ------------------------------------


def test_main_reads_stdin_writes_json(tmp_path, monkeypatch):
    acl_file = tmp_path / "acl.json"
    from claude_chmod import acl as acl_mod
    acl_mod.save(base_acl(), str(acl_file))
    monkeypatch.setenv("CLAUDE_CHMOD_HOME", str(tmp_path))

    event = {"tool_name": "Write", "tool_input": {"file_path": "/Users/me/other/x"}, "cwd": "/Users/me"}
    proc = subprocess.run(
        [sys.executable, "-m", "claude_chmod.hook"],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        env={**__import__("os").environ, "CLAUDE_CHMOD_HOME": str(tmp_path), "PYTHONPATH": "src"},
    )
    assert proc.returncode == 0
    out = json.loads(proc.stdout)
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
