from claude_chmod import modes


def test_parse_and_render_canonical_order():
    assert modes.parse_mode("xwr") == "rwx"
    assert modes.parse_mode("r") == "r--"
    assert modes.parse_mode("---") == "---"
    assert modes.parse_mode("r-x") == "r-x"


def test_w_implies_r():
    # write-only normalizes up to include read
    assert modes.parse_mode("-w-") == "rw-"
    assert modes.parse_mode("-wx") == "rwx"
    assert modes.apply_op("---", "+", "w") == "rw-"


def test_apply_op_add_subtract_set():
    assert modes.apply_op("r--", "+", "x") == "r-x"
    assert modes.apply_op("rwx", "-", "w") == "r-x"   # removing w keeps r and x
    assert modes.apply_op("rwx", "-", "rwx") == "---"
    assert modes.apply_op("r--", "=", "rwx") == "rwx"
    assert modes.apply_op("rwx", "=", "r") == "r--"


def test_has():
    assert modes.has("r-x", "x")
    assert not modes.has("r--", "w")
    assert modes.has("rw-", "r")


def test_invalid_bit_raises():
    import pytest

    with pytest.raises(modes.ModeError):
        modes.parse_bits("rwz")
    with pytest.raises(modes.ModeError):
        modes.apply_op("r--", "?", "w")
