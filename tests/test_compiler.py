import json
import os

import pytest

from claude_chmod import compiler, config, sandbox
from claude_chmod import acl as acl_mod
from claude_chmod.acl import Acl, Session


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "chmod"
    settings = tmp_path / "settings.json"
    monkeypatch.setenv("CLAUDE_CHMOD_HOME", str(home))
    monkeypatch.setenv("CLAUDE_CHMOD_SETTINGS", str(settings))
    return {"home": home, "settings": settings}


def _write_settings(path, data):
    with open(path, "w") as fh:
        json.dump(data, fh)


def _read_settings(path):
    with open(path) as fh:
        return json.load(fh)


def test_compile_registers_hook_and_sandbox(env):
    acl = Acl.seed("r--", [("/Users/me/proj", "rwx")])
    report = compiler.compile(acl)
    s = _read_settings(env["settings"])

    # Hook registered.
    pre = s["hooks"]["PreToolUse"]
    assert any("pretooluse" in h["command"] for blk in pre for h in blk["hooks"])
    # Sandbox enabled with filesystem.
    assert s["sandbox"]["enabled"] is True
    assert "allowWrite" in s["sandbox"]["filesystem"]
    # Metadata stamped.
    assert s["claude-chmod"]["managed"] is True


def test_compile_quarantines_broad_allows(env):
    _write_settings(env["settings"], {
        "permissions": {"allow": ["Read(*)", "Edit(*)", "Bash(python3:*)", "Bash(git:*)"]},
    })
    compiler.compile(Acl.seed("r--", []))
    s = _read_settings(env["settings"])
    allow = s["permissions"]["allow"]
    # Broad file allows removed; specific Bash allows kept.
    assert "Read(*)" not in allow
    assert "Edit(*)" not in allow
    assert "Bash(python3:*)" in allow
    assert "Bash(git:*)" in allow
    # Quarantined recorded in manifest.
    man = compiler.load_manifest()
    assert "Read(*)" in man["quarantinedAllow"]


def test_managed_denies_for_readonly_and_secrets(env):
    acl = Acl.seed("r--", [("/Users/me/ro", "r--"), ("/Users/me/proj", "rwx")])
    denies = compiler.managed_denies(acl)
    # read-only dir gets write denies but no read deny
    assert "Edit(/Users/me/ro/**)" in denies
    assert "Write(/Users/me/ro/**)" in denies
    assert "Read(/Users/me/ro/**)" not in denies
    # rwx dir gets no denies
    assert not any("/Users/me/proj/" in d for d in denies)
    # secret patterns present
    assert any(".env" in d for d in denies)


def test_session_rwx_not_denied_even_if_persistent_rule_readonly(env):
    acl = Acl.seed("r--", [("/Users/me/proj", "r--")]).with_session(
        Session(root="/Users/me/proj", mode="rwx")
    )
    denies = compiler.managed_denies(acl)
    # session grants rwx -> must NOT emit a write deny that would shadow it
    assert "Edit(/Users/me/proj/**)" not in denies
    assert "Write(/Users/me/proj/**)" not in denies


def test_compile_is_idempotent(env):
    acl = Acl.seed("r--", [("/Users/me/ro", "r--")])
    compiler.compile(acl)
    s1 = _read_settings(env["settings"])
    compiler.compile(acl)
    s2 = _read_settings(env["settings"])
    # Deny list and hook count stable across recompiles (no duplication).
    assert s1["permissions"]["deny"] == s2["permissions"]["deny"]
    assert len(s1["hooks"]["PreToolUse"]) == len(s2["hooks"]["PreToolUse"]) == 1


def test_compile_preserves_user_rules(env):
    _write_settings(env["settings"], {
        "permissions": {
            "allow": ["Bash(git:*)"],
            "deny": ["Bash(rm -rf /)"],
        },
        "env": {"FOO": "bar"},
    })
    compiler.compile(Acl.seed("r--", [("/Users/me/ro", "r--")]))
    s = _read_settings(env["settings"])
    assert "Bash(git:*)" in s["permissions"]["allow"]
    assert "Bash(rm -rf /)" in s["permissions"]["deny"]      # user deny preserved
    assert s["env"]["FOO"] == "bar"                            # unrelated keys preserved


def test_compile_backs_up_existing_settings(env):
    _write_settings(env["settings"], {"permissions": {"allow": ["Read(*)"]}})
    report = compiler.compile(Acl.seed("r--", []))
    assert report["backup"] is not None
    assert os.path.exists(report["backup"])


def test_sandbox_filesystem_mapping(env):
    acl = Acl.seed("r--", [("/Users/me/proj", "rwx"), ("/Users/me/ro", "r--")])
    fs = sandbox.build_filesystem(acl)
    assert "/Users/me/proj/**" in fs["allowWrite"]
    assert "/**" in fs["denyWrite"]                  # default r-- => deny writes globally
    assert "denyRead" not in fs or "/**" not in fs.get("denyRead", [])  # reads open by default
