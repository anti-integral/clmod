# clmod — chmod-style permissions & sandboxing for Claude Code

Run Claude Code with **zero approval prompts** (`--dangerously-skip-permissions`)
while it stays boxed into the folders you actually grant it — like `chmod`, but
for an AI agent.

```bash
clauded                 # in a project: rwx here, read-only elsewhere, secrets blocked, no prompts
clmodt +w ~/other/dir   # grant write for THIS session only (auto-revoked on exit)
clmod  +w ~/other/dir   # grant write permanently (until you revoke it)
clmod status            # see exactly what Claude can touch
clmod panic             # revoke all write/execute instantly
claudedd                # escape hatch: clmod OFF, full access, /sandbox works
```

You normally run `claude --dangerously-skip-permissions` for speed and hate the
constant approval prompts — but that gives the agent your whole machine. clmod
keeps the no-prompt speed **and** gives you a real, per-directory boundary.

---

## Install

Requirements: macOS (Seatbelt) or Linux/WSL2 (bubblewrap), Python 3.10+, and
Claude Code ≥ 2.1.126 (for `sandbox.filesystem` + hook `defer`).

```bash
git clone https://github.com/anti-integral/clmod.git
cd clmod
./install.sh           # or: python3 -m claude_chmod.cli init
```

`install.sh` lays down `~/.claude/chmod/`, installs the `clmod` / `clmodt` /
`clauded` / `claudedd` launchers into `~/.local/bin`, seeds a safe default
policy, and compiles. It **does not touch** your global `~/.claude/settings.json`
— all enforcement is applied per-session via `--settings`, so plain `claude`
behaves exactly as before. Re-runnable. `clmod uninstall` reverts everything.

Then:

```bash
hash -r        # refresh your shell's command cache
cd ~/some/project
clauded
```

---

## The commands

| Command | What it does |
|---|---|
| `clauded` | Launch Claude **sandboxed**: rwx in the current dir, read-only elsewhere, secrets blocked, Bash OS-sandboxed, **no approval prompts**. Auto-revokes the cwd grant on exit. |
| `claudedd` | Launch Claude **unrestricted**: clmod off, no sandbox, no hooks. Full access; `/sandbox` works here. The escape hatch. |
| `clmod +w PATH` | Grant write **permanently** (persists across sessions). `+r` read, `+x` run-Bash-here, `+rwx` all. |
| `clmodt +w PATH` | Same, but **temporary** — only for the current `clauded` session, auto-revoked on exit. |
| `clmod -w PATH` | Revoke write. `-rwx` = no access (`---`). |
| `clmod '=rwx' PATH` | Set exactly (quote `=` in zsh). |
| `clmod status [PATH]` | Show effective permissions (everywhere, or for one path + why). |
| `clmod audit PATH` | Explain the L1/L2/L3 decision for a path. |
| `clmod reset` | Restore the default policy. |
| `clmod panic` | Revoke all write/execute immediately → read-only. |
| `clmod doctor` | Health-check the install. |
| `clmod uninstall` | Remove managed rules/hooks; restore your config. |

`r` = read, `w` = write/edit (implies `r`), `x` = run Bash rooted in that dir.

### When Claude hits a wall

In a `clauded` session, if Claude needs access it doesn't have, it runs the grant
command itself and you get a **one-key Allow/Deny prompt**. Approve it and the
grant applies automatically — then Claude continues. You choose temporary
(`clmodt`) vs permanent (`clmod`); Claude asks if it's unsure. You never stop to
hand-edit config.

---

## How it works — one ACL, three enforcement layers

A single file, `~/.claude/chmod/acl.json`, maps folders to `rwx` bits. `clmod`
compiles it onto the three permission layers Claude Code enforces natively:

| Layer | Mechanism | What it governs |
|-------|-----------|-----------------|
| **L1** | `permissions.deny` rules | built-in `Read`/`Edit`/`Write` tools |
| **L2** | `sandbox.filesystem` → Seatbelt/bubblewrap | Bash **and every subprocess it spawns** |
| **L3** | a `PreToolUse` hook | path interception + the grant/approval UX |

Why all three: the OS sandbox (L2) is the only thing that stops a `python` script
from writing outside the project — but built-in `Edit`/`Write` **bypass** the
sandbox, so those are caught by L1/L3. Each layer covers the others' blind spot,
and all three hold even under `--dangerously-skip-permissions` (deny rules and
hook decisions are evaluated *before* the bypass mode).

**Grants are secure, not honor-system.** Inside a session Claude cannot write the
ACL file — the OS sandbox forbids it. The only way to grant is to run a `clmod`
command, which the PreToolUse hook forces to a native Allow/Deny prompt; the
actual change is applied by a **PostToolUse hook that runs outside the sandbox,
only after you approve**. So a prompt-injected agent can't silently widen its own
access.

### Default policy

| Class | Example | Mode |
|-------|---------|------|
| current dir (via `clauded`) | working tree | `rwx` |
| scratch | `/tmp`, `$TMPDIR` | `rwx` |
| home (rest) | `~/*` | `r--` |
| system binaries | `/usr/bin`, `/bin` | `r-x` |
| system config | `/etc`, `/System` | `r--` |
| Downloads | `~/Downloads` | `r--` |
| secrets | `~/.ssh`, `~/.aws`, `**/.env`, `**/*.pem` | `---` |

Secrets are blocked **even inside a granted directory** — a `.env` in your `rwx`
project still can't be read.

---

## Why this beats Claude Code's native options

Claude Code already gives you permission *modes* and a sandbox. clmod is the
ergonomic, safe-by-default layer that ties them together. Concretely:

**vs. `--dangerously-skip-permissions` / `bypassPermissions`** — no prompts, but
the agent has your entire machine: every repo, your dotfiles, SSH keys, browser
profiles. clmod keeps the no-prompt speed but adds a real boundary: read-only by
default, write only where you grant, secrets never readable.

**vs. default prompt mode / `acceptEdits`** — safe, but you approve something on
nearly every action. That fatigue is *why* people reach for the dangerous flag.
clmod gives you safety with **no prompts during normal work** — you're only asked
the rare time the agent needs to step outside its box.

**vs. auto mode** — auto mode *classifies* each action as safe/risky to decide
whether to prompt. It's a smart heuristic, not a hard boundary: it's per-action,
not per-directory, and a misclassification (or a prompt injection) can still let
a write land somewhere it shouldn't. clmod is a deterministic, OS-enforced
filesystem boundary — "this folder, these bits" — that doesn't depend on guessing
intent.

**vs. the native sandbox alone (`sandbox.filesystem`)** — this is the engine
clmod builds on, and it's good, but on its own:
- It's **global and static** — you hand-write `allowRead`/`denyRead`/`allowWrite`
  glob arrays in JSON, the same for every session. clmod gives you a `chmod`
  mental model (`clmod +w dir`) and **per-session** scoping (the cwd is granted
  on launch and revoked on exit).
- It only covers **Bash subprocesses** — built-in `Read`/`Edit`/`Write` skip it
  entirely. clmod adds the deny-rule + hook layers so built-in tools are bounded
  too. Native sandbox + nothing else = the agent can still `Edit` any file.
- There's **no in-flow grant** — if the agent gets blocked you stop, edit JSON,
  restart. clmod turns that into a one-key approval mid-task.

**In one line:** native gives you *modes* (prompt / don't prompt) and a *static
global sandbox*. clmod gives you a *per-directory, per-session, default-deny
capability model with zero routine prompts, complete tool coverage, in-flow
approvals, and always-blocked secrets* — and a clean `claudedd` escape hatch back
to full native behavior whenever you want it.

---

## Safety notes & limitations

- **Not a complete jail.** The OS sandbox has documented escape vectors (domain
  fronting, allowed unix sockets, weaker-nested modes), and macOS TCC can deny
  paths the sandbox allows. clmod raises the floor dramatically vs. full bypass;
  it is not a substitute for not running untrusted code.
- A grant to a directory affects **built-in edits immediately**, but a Bash
  *subprocess* writing to a newly-granted dir may need `clauded` restarted (the
  OS sandbox profile loads at launch).
- zsh users: quote the `=` form — `clmod '=rwx' ~/x` (zsh expands a leading `=`).
- clmod never edits your global `~/.claude/settings.json`; everything is applied
  per-session via `--settings`.

## Tests

```bash
python3 -m pytest        # ~80 unit/integration tests
```

## License

MIT
