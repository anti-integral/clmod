import os

from claude_chmod import acl as acl_mod
from claude_chmod.acl import Acl, Entry, Session

# /Users/... paths are not symlinks on macOS, so realpath leaves them unchanged
# and lookup (which expects already-normalized input) matches stored entries.


def test_lookup_longest_prefix_wins():
    a = Acl.seed("r--", [("/Users/me/proj", "rwx"), ("/Users/me/proj/secrets", "---")])
    assert a.lookup("/Users/me/proj/src/main.py") == "rwx"
    assert a.lookup("/Users/me/proj/secrets/key") == "---"
    assert a.lookup("/elsewhere/file") == "r--"   # default


def test_lookup_default_when_no_match():
    a = Acl.seed("---", [])
    assert a.lookup("/anything") == "---"


def test_with_op_creates_and_updates_entry():
    a = Acl(default="r--")
    a = a.with_op("/Users/me/proj", "+", "w")
    assert a.lookup("/Users/me/proj/x") == "rw-"   # +w on default r-- -> rw-
    a = a.with_op("/Users/me/proj", "+", "x")
    assert a.lookup("/Users/me/proj/x") == "rwx"
    a = a.with_op("/Users/me/proj", "-", "w")
    assert a.lookup("/Users/me/proj/x") == "r-x"


def test_set_mode_and_remove():
    a = Acl(default="r--").set_mode("/Users/me/proj", "rwx")
    assert a.lookup("/Users/me/proj") == "rwx"
    a = a.remove("/Users/me/proj")
    assert a.lookup("/Users/me/proj") == "r--"


def test_immutability():
    a = Acl(default="r--")
    b = a.with_op("/Users/me/proj", "+", "w")
    assert a.entries == ()        # original unchanged
    assert b.entries != ()


def test_session_overlay_grants_cwd():
    a = Acl.seed("r--", [("/Users/me/proj", "r--")])
    s = a.with_session(Session(root="/Users/me/proj", mode="rwx"))
    assert s.lookup("/Users/me/proj/file") == "rwx"     # session overrides rule
    assert a.lookup("/Users/me/proj/file") == "r--"     # base unchanged


def test_session_default_override():
    a = Acl.seed("rw-", []).with_session(Session(root="/Users/me/proj", mode="rwx", default="---"))
    assert a.lookup("/somewhere/else") == "---"     # session default applies
    assert a.lookup("/Users/me/proj/x") == "rwx"


def test_explain():
    a = Acl.seed("r--", [("/Users/me/proj", "rwx")])
    mode, reason = a.explain("/Users/me/proj/x")
    assert mode == "rwx" and "/Users/me/proj" in reason
    mode, reason = a.explain("/elsewhere")
    assert mode == "r--" and "default" in reason


def test_roundtrip_serialization(tmp_path):
    a = Acl.seed("r--", [("/Users/me/proj", "rwx"), ("/Users/me/proj/secrets", "---")])
    a = a.with_session(Session(root="/Users/me/cwd", mode="rwx", default="r--"))
    p = str(tmp_path / "acl.json")
    acl_mod.save(a, p)
    b = acl_mod.load(p)
    assert b.default == a.default
    assert b.entries == a.entries
    assert b.session == a.session


def test_load_missing_returns_empty(tmp_path):
    a = acl_mod.load(str(tmp_path / "nope.json"))
    assert a.entries == ()


def test_session_grant_is_temporary_and_layered():
    a = Acl.seed("r--", [("/Users/me/proj", "r--")]).with_session(
        Session(root="/Users/me/proj", mode="rwx")
    )
    a = a.with_session_grant("/Users/me/other", "+", "w")
    assert a.lookup("/Users/me/other/x") == "rw-"   # temp grant applies
    assert a.entries == (Entry("/Users/me/proj", "r--"),)  # persistent rules untouched


def test_end_session_clears_overlay_and_temp_grants():
    a = (
        Acl.seed("r--", [])
        .with_session(Session(root="/Users/me/proj", mode="rwx"))
        .with_session_grant("/Users/me/other", "+", "w")
    )
    b = a.end_session()
    assert b.session is None
    assert b.session_grants == ()
    assert b.lookup("/Users/me/other/x") == "r--"


def test_session_grant_roundtrip(tmp_path):
    a = Acl.seed("r--", []).with_session_grant("/Users/me/x", "+", "rwx")
    p = str(tmp_path / "acl.json")
    acl_mod.save(a, p)
    assert acl_mod.load(p).session_grants == a.session_grants


def test_explain_labels_temp_grant():
    a = Acl.seed("r--", []).with_session_grant("/Users/me/x", "+", "w")
    _, reason = a.explain("/Users/me/x/f")
    assert "temporary" in reason
