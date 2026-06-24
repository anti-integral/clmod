"""Filesystem locations for claude-chmod state and the Claude Code settings file.

All locations honor environment overrides so the whole system can be exercised
against a throwaway HOME in tests without touching the user's real config.
"""

from __future__ import annotations

import os

# Where claude-chmod keeps its own state (ACL, manifest, compiled artifacts).
ENV_HOME = "CLAUDE_CHMOD_HOME"
# Override the Claude Code settings.json path (tests / non-standard installs).
ENV_SETTINGS = "CLAUDE_CHMOD_SETTINGS"


def home_dir() -> str:
    return os.environ.get(ENV_HOME) or os.path.expanduser("~/.claude/chmod")


def acl_path() -> str:
    return os.path.join(home_dir(), "acl.json")


def manifest_path() -> str:
    return os.path.join(home_dir(), "manifest.json")


def compiled_dir() -> str:
    return os.path.join(home_dir(), "compiled")


def profile_path() -> str:
    return os.path.join(compiled_dir(), "sandbox.profile.sb")


def session_settings_path() -> str:
    """The settings file ``clauded`` passes to ``claude --settings``.

    We own this file wholesale and layer it on top of the user's normal config
    only for clauded sessions, so plain ``claude`` is never affected.
    """
    return os.path.join(compiled_dir(), "session-settings.json")


def backups_dir() -> str:
    return os.path.join(home_dir(), "backups")


def vendor_dir() -> str:
    return os.path.join(home_dir(), "vendor")


def lib_dir() -> str:
    return os.path.join(home_dir(), "lib")


def bin_dir() -> str:
    return os.path.join(home_dir(), "bin")


def settings_path() -> str:
    """The settings file the compiler writes.

    Defaults to the session settings file (clauded-only, non-invasive). Tests
    and an opt-in "govern plain claude too" mode override via CLAUDE_CHMOD_SETTINGS.
    """
    if os.environ.get(ENV_SETTINGS):
        return os.environ[ENV_SETTINGS]
    return session_settings_path()


def global_settings_path() -> str:
    """The user's real Claude Code settings.json (read-only for our purposes)."""
    cfg = os.environ.get("CLAUDE_CONFIG_DIR")
    if cfg:
        return os.path.join(cfg, "settings.json")
    return os.path.expanduser("~/.claude/settings.json")
