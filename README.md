# clmod — `chmod` for Claude Code

**The idea:** Unix has `chmod` — you decide, per directory, what a program may
read, write, or execute. Claude Code has no equivalent: it's all-or-nothing —
either it prompts you on nearly every action, or you run
`--dangerously-skip-permissions` and hand the agent your entire machine. **clmod
replicates the `chmod` model for Claude:** per-directory `rwx` permissions for the
agent, OS-enforced, with **zero approval prompts** during normal work.

```bash
clauded             # start Claude here: rwx in this project, read-only elsewhere, secrets blocked
clmodt +w ~/other   # grant write for THIS session (auto-revoked on exit)
clmod  +w ~/other   # grant write permanently
clmod status        # what can Claude touch?
claudedd            # escape hatch: clmod off, full access
```

You get the speed of `--dangerously-skip-permissions` (no prompts) with a real,
per-folder boundary instead of your whole home directory.

---

## Install

macOS (Seatbelt) or Linux/WSL2 (bubblewrap) · Python 3.10+ · Claude Code ≥ 2.1.126

```bash
git clone https://github.com/anti-integral/clmod.git && cd clmod
./install.sh
hash -r          # refresh your shell's command cache
```

Installs the `clmod` / `clmodt` / `clauded` / `claudedd` commands into
`~/.local/bin` plus a safe default policy. It **never touches your global
`~/.claude/settings.json`** — everything is applied per-session via `--settings`,
so plain `claude` behaves exactly as before. Re-runnable; `clmod uninstall`
reverts it.

---

## Commands

| Command | What it does |
|---|---|
| `clauded` | Start Claude sandboxed: `rwx` here, read-only elsewhere, secrets blocked, no prompts. cwd grant auto-revoked on exit. |
| `clauded --broad` | Same, but grant the whole workspace (the parent dir) — for autonomous, multi-directory runs. |
| `claudedd` | Escape hatch: clmod **off**. Full access, no sandbox; `/sandbox` works here. |
| `clmod +w DIR` | Grant **permanently** (`+r` read, `+x` run Bash here, `+rwx` all). |
| `clmodt +w DIR` | Grant **temporarily** — this session only. |
| `clmod -w DIR` · `clmod '=rwx' DIR` | Revoke · set exactly (quote `=` in zsh). |
| `clmod status [PATH]` | Show what Claude can touch (and why). |
| `clmod audit PATH` | Explain the decision for one path. |
| `clmod reset` · `clmod panic` | Restore defaults · revoke all write/execute now. |
| `clmod doctor` · `clmod uninstall` | Health-check · remove. |

`r` = read · `w` = write/edit (implies `r`) · `x` = run Bash rooted in the dir.

**When Claude hits a wall,** it runs the grant command itself and you get a
one-key **Allow/Deny** prompt; approve and it continues. Temporary vs permanent
is your call (Claude asks if unsure). You never stop to hand-edit config.

---

## How it works

One file — `~/.claude/chmod/acl.json` — maps folders to `rwx` bits, compiled onto
three layers Claude Code enforces natively, so nothing slips through:

| Layer | Mechanism | Covers |
|---|---|---|
| **L1** | `permissions.deny` rules | built-in `Read` / `Edit` / `Write` |
| **L2** | `sandbox.filesystem` → Seatbelt / bubblewrap | Bash **and every subprocess it spawns** |
| **L3** | `PreToolUse` + `PostToolUse` hooks | path interception + the secure grant flow |

The OS sandbox (L2) is the only thing that stops a `python` script from writing
outside the box — but built-in edits bypass it, so L1/L3 catch those. Each layer
covers the others' blind spot, and all three hold even under
`--dangerously-skip-permissions`.

**Grants can't be faked.** In a session Claude can't write the ACL file (the
sandbox forbids it). Granting means running a `clmod` command → the hook forces a
native Allow/Deny prompt → a PostToolUse hook (outside the sandbox) applies it
**only after you approve**. A prompt-injected agent can't silently widen its own
access.

### Default policy

| Directory | Mode |
|---|---|
| current dir (via `clauded`) | `rwx` |
| temp, build/tool caches, Claude Code's own state | `rwx` (pre-allowed) |
| rest of home | `r--` |
| system binaries / config | `r-x` / `r--` |
| secrets — `~/.ssh`, `~/.aws`, `**/.env`, `**/*.pem` | `---` |

Secrets stay blocked **even inside a granted directory**. Common caches and temp
dirs are pre-allowed so routine work (npm, cargo, builds, scratch files) never
gets blocked.

---

## Why not just Claude Code's built-ins?

| Native option | The gap | clmod |
|---|---|---|
| `--dangerously-skip-permissions` | no prompts, but full-machine access | no prompts **and** a per-folder boundary |
| default / `acceptEdits` prompts | safe, but approval fatigue on nearly every action | zero prompts during normal work |
| auto mode | heuristic per-action prompting — can misclassify | deterministic, OS-enforced per-**directory** boundary |
| `sandbox.filesystem` | global/static JSON globs; only covers Bash (not built-in edits); no in-flow grants | `chmod` UX, per-session scope, built-in tools covered too, one-key grants |

In one line: native gives you *prompt / don't-prompt modes* and a *static global
sandbox*. clmod gives a **per-directory, per-session, default-deny capability
model** — no routine prompts, complete tool coverage, in-flow approvals,
always-blocked secrets — plus `claudedd` to drop back to full native behavior any
time.

---

## Notes & limits

- **Not a complete jail.** The OS sandbox has known escape vectors and macOS TCC
  can override it. clmod raises the floor dramatically vs. full bypass; it is not
  a substitute for not running untrusted code.
- A fresh grant works instantly for built-in edits, but a Bash *subprocess*
  writing to a newly-granted dir may need `clauded` restarted (the OS profile
  loads at launch).
- zsh: quote the `=` form — `clmod '=rwx' ~/x`.

## Tests · License

`python3 -m pytest` (~80 unit/integration tests) · MIT
