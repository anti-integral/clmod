import os

from claude_chmod import sandbox
from claude_chmod.acl import Acl, Session


def test_filesystem_default_readonly_denies_writes_globally():
    fs = sandbox.build_filesystem(Acl.seed("r--", [("/Users/me/proj", "rwx")]))
    assert "/**" in fs["denyWrite"]
    assert "/Users/me/proj/**" in fs["allowWrite"]
    # reads open by default (no global denyRead)
    assert "/**" not in fs.get("denyRead", [])


def test_filesystem_session_overlay_grants_write():
    acl = Acl.seed("r--", []).with_session(Session(root="/Users/me/cwd", mode="rwx"))
    fs = sandbox.build_filesystem(acl)
    assert "/Users/me/cwd/**" in fs["allowWrite"]


def test_filesystem_secrets_denied():
    fs = sandbox.build_filesystem(Acl.seed("r--", []))
    ssh = os.path.realpath(os.path.expanduser("~/.ssh")) + "/**"
    assert ssh in fs["denyRead"]
    assert ssh in fs["denyWrite"]


def test_seatbelt_profile_allows_devices(tmp_path):
    p = str(tmp_path / "p.sb")
    sandbox.write_seatbelt_profile(Acl.seed("r--", [("/tmp/x", "rwx")]), p)
    text = open(p).read()
    assert '(deny file-write* (subpath "/"))' in text
    assert '(allow file-write* (subpath "/dev"))' in text       # devices stay writable
    assert "/private/tmp/x" in text                              # granted dir (realpath)
