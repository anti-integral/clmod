"""Safe read / write / backup of Claude Code's settings.json.

We only ever mutate four regions of the file (``permissions``, ``hooks``,
``sandbox`` and our own ``claude-chmod`` metadata key) and we always snapshot
the previous contents to a timestamped backup before writing, so a bad compile
is one ``cp`` away from recovery.
"""

from __future__ import annotations

import json
import os
import shutil
import time


def load(path: str) -> dict:
    """Load settings.json; return an empty dict if the file does not exist."""
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def backup(path: str, backups_dir: str) -> str | None:
    """Copy the current settings file into ``backups_dir`` with a timestamp.

    Returns the backup path, or None if there was nothing to back up.
    """
    if not os.path.exists(path):
        return None
    os.makedirs(backups_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(backups_dir, f"settings.{stamp}.json")
    # Avoid clobbering within the same second.
    n = 1
    while os.path.exists(dest):
        dest = os.path.join(backups_dir, f"settings.{stamp}.{n}.json")
        n += 1
    shutil.copy2(path, dest)
    return dest


def save(settings: dict, path: str) -> None:
    """Atomically write ``settings`` to ``path`` (temp file + os.replace)."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(settings, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
