import json

import pytest

from claude_chmod import cli, config
from claude_chmod import acl as acl_mod


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CHMOD_HOME", str(tmp_path / "chmod"))
    monkeypatch.setenv("CLAUDE_CHMOD_SETTINGS", str(tmp_path / "settings.json"))
    # Tests exercise the out-of-session (direct write) path; clear inherited env.
    monkeypatch.delenv("CLAUDE_CHMOD_ACTIVE", raising=False)
    monkeypatch.delenv("CLMOD_DEFAULT_TEMP", raising=False)
    return tmp_path


def test_op_add_write_grants_and_compiles(env, capsys):
    rc = cli.main(["+w", "/Users/me/proj"])
    assert rc == 0
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/proj/x") == "rw-"
    # settings.json was produced with a deny posture
    with open(config.settings_path()) as fh:
        s = json.load(fh)
    assert s["claude-chmod"]["managed"] is True


def test_op_revoke(env):
    cli.main(["=rwx", "/Users/me/proj"])
    cli.main(["-x", "/Users/me/proj"])
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/proj") == "rw-"


def test_op_set_exact_no_access(env):
    cli.main(["=---", "/Users/me/secret"])
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/secret") == "---"


def test_ls_and_status(env, capsys):
    cli.main(["=rwx", "/Users/me/proj"])
    capsys.readouterr()
    cli.main(["ls"])
    out = capsys.readouterr().out
    assert "/Users/me/proj" in out and "[rwx]" in out


def test_status_path_secret(env, capsys):
    cli.main(["status", "/Users/me/proj/.env"])
    out = capsys.readouterr().out
    assert "secret" in out.lower()


def test_audit_shows_three_layers(env, capsys):
    cli.main(["=r--", "/Users/me/ro"])
    capsys.readouterr()
    cli.main(["audit", "/Users/me/ro/file"])
    out = capsys.readouterr().out
    assert "L1" in out and "L2" in out and "L3" in out


def test_panic_clamps_to_readonly(env):
    cli.main(["=rwx", "/Users/me/proj"])
    cli.main(["panic"])
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/proj") == "r--"
    assert acl.default == "r--"


def test_session_begin_end(env, capsys):
    rc = cli.main(["session", "begin", "--root", "/Users/me/work", "--mode", "rwx"])
    assert rc == 0
    acl = acl_mod.load(config.acl_path())
    assert acl.session is not None and acl.lookup("/Users/me/work/x") == "rwx"
    cli.main(["session", "end"])
    acl = acl_mod.load(config.acl_path())
    assert acl.session is None


def test_compile_subcommand(env):
    cli.main(["=rwx", "/Users/me/proj"])
    assert cli.main(["compile"]) == 0


def test_invalid_bits(env):
    assert cli.main(["+z", "/Users/me/proj"]) == 2


def test_temp_flag_creates_session_grant_not_persistent(env):
    cli.main(["+w", "/Users/me/proj", "--temp"])
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/proj/x") == "rw-"
    assert acl.session_grants != ()
    assert acl.entries == ()                      # nothing permanent written


def test_clmodt_env_defaults_to_temp(env, monkeypatch):
    monkeypatch.setenv("CLMOD_DEFAULT_TEMP", "1")
    cli.main(["+x", "/Users/me/proj"])
    acl = acl_mod.load(config.acl_path())
    assert acl.session_grants != () and acl.entries == ()


def test_perm_flag_overrides_clmodt_default(env, monkeypatch):
    monkeypatch.setenv("CLMOD_DEFAULT_TEMP", "1")
    cli.main(["+w", "/Users/me/proj", "--perm"])
    acl = acl_mod.load(config.acl_path())
    assert acl.entries != () and acl.session_grants == ()


def test_session_end_clears_temp_grants(env):
    cli.main(["session", "begin", "--root", "/Users/me/work"])
    cli.main(["+w", "/Users/me/other", "--temp"])
    cli.main(["session", "end"])
    acl = acl_mod.load(config.acl_path())
    assert acl.session is None and acl.session_grants == ()


def test_broad_session_grants_parent(env):
    cli.main(["session", "begin", "--root", "/Users/me/proj/app", "--broad"])
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/proj/app/x") == "rwx"           # cwd
    assert acl.lookup("/Users/me/proj/sibling/y") == "rwx"       # whole workspace (parent)
    cli.main(["session", "end"])
    acl = acl_mod.load(config.acl_path())
    assert acl.lookup("/Users/me/proj/sibling/y") == "r--"       # revoked on end


def test_in_session_op_defers_to_posthook(env, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDE_CHMOD_ACTIVE", "1")
    rc = cli.main(["+w", "/Users/me/proj"])
    assert rc == 0
    # In-session: nothing is written by the CLI (the PostToolUse hook does it).
    acl = acl_mod.load(config.acl_path())
    assert acl.entries == () and acl.session_grants == ()
    assert "Approve the prompt" in capsys.readouterr().out
