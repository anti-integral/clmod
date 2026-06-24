import os

from claude_chmod import paths

# Use /Users/... bases: unlike /tmp, /var, /etc on macOS these are not symlinks,
# so realpath leaves them unchanged and exact assertions are stable.


def test_normalize_relative_against_base():
    assert paths.normalize("sub/file.txt", "/Users/me/proj") == "/Users/me/proj/sub/file.txt"


def test_normalize_dotdot():
    assert paths.normalize("/Users/me/proj/../other") == "/Users/me/other"


def test_normalize_resolves_symlink_dirs():
    # /tmp is a symlink to /private/tmp on macOS; realpath must resolve it.
    assert paths.normalize("/tmp/x") == os.path.realpath("/tmp/x")


def test_is_within_segment_boundary():
    assert paths.is_within("/a/b/c", "/a/b")
    assert paths.is_within("/a/b", "/a/b")
    assert not paths.is_within("/a/bc", "/a/b")   # not a path-segment prefix
    assert not paths.is_within("/a", "/a/b")


def test_anchor_glob():
    assert paths.anchor_glob("/Users/me/proj") == "/Users/me/proj/**"
    assert paths.anchor_glob("/Users/me/proj/") == "/Users/me/proj/**"


def test_resolve_file_tool_path():
    ti = {"file_path": "notes.md"}
    assert paths.resolve_file_tool_path(ti, "/Users/me/proj") == "/Users/me/proj/notes.md"
    assert paths.resolve_file_tool_path({}, "/Users/me/proj") is None


def test_bash_root_plain_uses_cwd():
    assert paths.bash_root("npm test", "/Users/me/proj") == "/Users/me/proj"


def test_bash_root_leading_cd():
    assert paths.bash_root("cd ../lib && npm install", "/Users/me/proj") == "/Users/me/lib"
    assert paths.bash_root("cd /Users/shared/log; tail -f x", "/Users/me/proj") == "/Users/shared/log"


def test_bash_root_empty_is_cwd():
    assert paths.bash_root("", "/Users/me/proj") == "/Users/me/proj"


def test_split_top_level_respects_quotes():
    # The && inside quotes must not split.
    parts = paths._split_top_level("echo 'a && b' && ls")
    assert parts == ["echo 'a && b'", "ls"]
