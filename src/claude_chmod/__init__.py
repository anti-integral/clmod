"""claude-chmod: chmod-style per-directory permissions + sandbox for Claude Code.

The package projects a single ACL (folder -> rwx) down onto three native Claude
Code enforcement layers:

- L1  settings.json permission rules (deny/allow)
- L2  the OS sandbox (sandbox.filesystem -> Seatbelt on macOS)
- L3  a PreToolUse hook that intercepts Read/Write/Edit/Bash

See the design doc for the full rationale.
"""

__version__ = "0.1.0"
