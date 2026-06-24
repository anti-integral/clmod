import json
import os

import pytest

from claude_chmod import config, doctor, install
from claude_chmod import acl as acl_mod


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CHMOD_HOME", str(tmp_path / "chmod"))
    monkeypatch.setenv("CLAUDE_CHMOD_SETTINGS", str(tmp_path / "settings.json"))
    monkeypatch.setenv("CLAUDE_CHMOD_BIN_TARGET", str(tmp_path / "localbin"))
    return tmp_path


def test_init_lays_down_tree_and_compiles(env):
    rc = install.init(seed=True, clone=False, shell=False)
    assert rc == 0
    # launchers
    assert os.access(os.path.join(config.bin_dir(), "clmod"), os.X_OK)
    assert os.access(os.path.join(config.bin_dir(), "pretooluse"), os.X_OK)
    # PATH-dir launchers (robust, no shell sourcing needed)
    localbin = str(env / "localbin")
    assert os.path.exists(os.path.join(localbin, "clmod"))   # symlink
    assert os.access(os.path.join(localbin, "clauded"), os.X_OK)    # script
    assert os.access(os.path.join(localbin, "clmodt"), os.X_OK)     # temp-grant alias
    assert os.access(os.path.join(localbin, "claudedd"), os.X_OK)   # escape hatch
    with open(os.path.join(localbin, "clauded")) as fh:
        clauded_src = fh.read()
    assert "--append-system-prompt" in clauded_src                  # standing context
    with open(os.path.join(localbin, "claudedd")) as fh:
        claudedd_src = fh.read()
    assert "--settings" not in claudedd_src                          # clmod fully off
    assert "--dangerously-skip-permissions" in claudedd_src
    # lib copied
    assert os.path.exists(os.path.join(config.lib_dir(), "claude_chmod", "hook.py"))
    # acl seeded
    acl = acl_mod.load(config.acl_path())
    assert len(acl.entries) > 0
    # settings produced + hook registered
    with open(config.settings_path()) as fh:
        s = json.load(fh)
    cmds = [h["command"] for blk in s["hooks"]["PreToolUse"] for h in blk["hooks"]]
    assert any("pretooluse" in c for c in cmds)
    post = [h["command"] for blk in s["hooks"]["PostToolUse"] for h in blk["hooks"]]
    assert any("posthook" in c for c in post)
    assert os.access(os.path.join(config.bin_dir(), "posthook"), os.X_OK)
    assert s["sandbox"]["enabled"] is True


def test_doctor_passes_after_init(env):
    install.init(seed=True, clone=False, shell=False)
    results = doctor.collect()
    fails = [r for r in results if r[0] == doctor.FAIL]
    assert not fails, f"doctor reported failures: {fails}"


def test_uninstall_restores_broad_allow(env):
    # pre-existing user settings with a broad allow
    with open(config.settings_path(), "w") as fh:
        json.dump({"permissions": {"allow": ["Read(*)", "Bash(git:*)"]}}, fh)
    install.init(seed=True, clone=False, shell=False)
    # after init, Read(*) quarantined
    with open(config.settings_path()) as fh:
        assert "Read(*)" not in json.load(fh)["permissions"]["allow"]
    install.uninstall()
    with open(config.settings_path()) as fh:
        s = json.load(fh)
    assert "Read(*)" in s["permissions"]["allow"]      # restored
    assert "Bash(git:*)" in s["permissions"]["allow"]  # preserved
    assert "claude-chmod" not in s                       # metadata removed
