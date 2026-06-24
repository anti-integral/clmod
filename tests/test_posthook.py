import pytest

from claude_chmod import config, grant, posthook
from claude_chmod import acl as acl_mod
from claude_chmod.acl import Acl, Session


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CHMOD_HOME", str(tmp_path / "chmod"))
    monkeypatch.setenv("CLAUDE_CHMOD_SETTINGS", str(tmp_path / "settings.json"))
    # seed a baseline ACL with an active session so temp grants have somewhere to live
    acl_mod.save(Acl.seed("r--", []).with_session(Session(root="/Users/me/work", mode="rwx")),
                 config.acl_path())
    return tmp_path


def _bash(cmd):
    return {"tool_name": "Bash", "tool_input": {"command": cmd}}


def test_posthook_applies_permanent_grant(env):
    posthook.handle(_bash("clmod +w /Users/me/proj"))
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/proj/x") == "rw-"
    assert any(e.path == "/Users/me/proj" for e in acl.entries)   # permanent


def test_posthook_applies_temporary_grant(env):
    posthook.handle(_bash("clmodt +w /Users/me/other"))
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/other/x") == "rw-"
    assert acl.session_grants != () and acl.entries == ()        # temp only


def test_posthook_ignores_non_grant_commands(env):
    assert posthook.handle(_bash("npm test")) is None
    assert posthook.handle(_bash("clmod status")) is None
    assert posthook.handle({"tool_name": "Edit", "tool_input": {}}) is None
    # ACL untouched
    acl = acl_mod.load(config.acl_path())
    assert acl.entries == () and acl.session_grants == ()


def test_posthook_returns_additional_context(env):
    out = posthook.handle(_bash("clmod +w /Users/me/proj"))
    assert out["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert "retry" in out["hookSpecificOutput"]["additionalContext"].lower()


def test_parse_grant_command_variants():
    assert grant.parse_grant_command("clmod +w /x") == ("+", "w", ["/x"], False)
    assert grant.parse_grant_command("clmodt +rwx /x") == ("+", "rwx", ["/x"], True)
    assert grant.parse_grant_command("clmod +w /x --temp") == ("+", "w", ["/x"], True)
    assert grant.parse_grant_command("clmodt +w /x --perm") == ("+", "w", ["/x"], False)
    assert grant.parse_grant_command("clmod status") is None
    assert grant.parse_grant_command("npm test") is None
    assert grant.parse_grant_command("clmod +z /x") is None       # invalid bits
