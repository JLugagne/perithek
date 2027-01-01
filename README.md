<p align="center">
  <img src="docs/assets/logo.svg" alt="perithek logo" width="128" height="128" />
</p>

<h1 align="center">perithek</h1>

<p align="center">
  <strong>Same commands, now in a microVM.</strong><br />
  Type <code>claude</code> or <code>opencode</code> as usual, locally or over SSH. Perithek runs them inside an isolated <a href="https://docs.docker.com/ai/sandboxes/">Docker Sandbox (<code>sbx</code>)</a> and lets you approve blocked hosts, add secrets, mount folders, and open a VM shell right over your session — without leaving your terminal.
</p>

<p align="center">
  <a href="https://github.com/JLugagne/perithek/actions/workflows/ci.yml"><img src="https://github.com/JLugagne/perithek/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/JLugagne/perithek/releases"><img src="https://img.shields.io/github/v/release/JLugagne/perithek?sort=semver" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-lightgrey.svg" alt="Platforms: Linux & macOS" />
</p>

<p align="center">
  <img src="docs/assets/screen1.png" alt="Perithek running an unobstructed agent session with a single-row status bar" width="820" />
</p>

---

## Why Perithek?

[Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/) runs your coding agent inside an isolated microVM where it can install packages, run tools, and build containers safely without touching your host.

The friction is everything around it:

- Your agent stalls on a blocked domain → you switch windows, run `sbx policy approval ls`, copy the ID, and allow it by hand.
- You need a shell inside the VM → you open another pane and run `sbx env exec -it`.
- You need to add a secret, mount another folder, or tweak `sbxenv.yaml` → you leave your session, edit YAML manually, run `sbx env rm`, and start over.

**Perithek puts `sbx` behind the commands you already type** — locally or over SSH, with **zero guest setup**, **zero `tmux`**, and **zero focus stealing**. Your agent stays full screen, and every sandbox action happens right on top of your session.

| Raw `sbx` workflow | With `perithek` |
| --- | --- |
| Notice agent stalled → switch terminal → `sbx policy approval ls` → copy ID → `allow` | Non-blocking toast + status bar + `[!N]` window title → click or `Alt+M` `a` → `y` |
| Open another terminal/pane for `sbx env exec -it` | `Alt+H` for a docked split VM shell (`Alt+Arrows` to focus) or `Alt+I` for a floating VM console |
| Manually pass secrets through CLI commands | `Alt+M` `s` → add static secrets over `stdin` (never shell history) or host command secrets |
| Hand-edit `sbxenv.yaml` → `sbx env rm` → `sbx env run` | `Alt+M` `e` (or `perithek edit`) → WYSIWYG editor with live YAML preview → in-place hot recreation |
| Guess which domains were blocked or why a rule is shadowed | `Alt+M` `n` → live connection log, one-key allow/deny, and outer-policy shadow detection |

---

## See It in Action

### 1. Stay in your agent — zero clutter, full transparency

No sidebar, no extra panes until you ask for them. Your agent gets the full terminal (`W × (H - 1)`) with full keyboard, mouse, and paste transparency. One bottom row tracks your focus mode, sandbox, live VM `CPU` / `MEM`, and approval/unread counts.

### 2. Every sandbox control behind `Alt+M`

Press `Alt+M` to open a `which-key`-style menu directly above the status bar with live badges and single-key shortcuts. Press `Esc` or `Alt+M` to return straight to your cursor.

<p align="center">
  <img src="docs/assets/screen2.png" alt="Perithek Host Action Menu triggered with Alt+M" width="820" />
</p>

- **`[a]` Approvals & Notifs** — Approve or dismiss pending network requests and inspect blocked hosts; pinned approvals stay live-updated from the event worker while the dialog is open.
- **`[n]` Network Policy** — Filter connections, allow/deny hosts in sandbox scope, remove rules, and spot outer (`global`/`org`/`kit`) deny shadowing; Connections and Approvals update live while open.
- **`[s]` Secrets** — Manage sandbox-scoped static secrets (`stdin`-only, wiped in memory) and host command secrets in `./sbxenv.yaml`.
- **`[f]` Folders** — Add, remove, or toggle `:ro`/`RW` mounts with guided in-place hot recreation.
- **`[e]` Edit `sbxenv.yaml`** — Full-viewport side-by-side WYSIWYG editor (4-section form on the left, live YAML preview on the right) for `./sbxenv.yaml` and `./.perithek.yaml`.
- **`[k]` Skills Store** — Browse, install from Git, import, update, and remove shared `sbx` skills.
- **`[t]` Theme** — Live-preview 10 dark/light themes or follow your terminal automatically (`auto`).
- **`[c]` Settings** — Rebind all 7 shortcuts and change docked split position/size live, saved atomically to `config.json`.

Drag with the left mouse button over rendered text in the agent, VM, split, or modal dialogs to select it; release copies the selection to the system clipboard through OSC 52. Plain clicks still use the normal PTY and status-bar/toast hitbox behavior, and hover/drag motion reaches the active PTY when its mouse mode is enabled (host mouse modes `1000`/`1002`/`1003`/`1006`).

### 3. Open a VM shell and catch blocked hosts without breaking flow

Need to inspect the container or run tests inside the microVM alongside your agent? Press `Alt+H` for a docked split VM shell (switch panes with `Alt+Up/Down/Left/Right`) or `Alt+I` for a floating VM window. Both lazy shells request their exact initial PTY resize immediately on spawn, so the first shell prompt clears the startup splash as soon as it arrives.

When the sandbox hits a blocked host — like `gitlab.com:443` below — Perithek shows non-blocking toast cards, lights up the status bar (`▲ 1 apr | ✕ 1 unread`), and updates your window title (`[!2]`) **without stealing your keyboard focus**.

<p align="center">
  <img src="docs/assets/screen3.png" alt="Docked split VM console alongside opencode with non-blocking blocked and approval toast cards" width="820" />
</p>

### 4. Approve in one click or keystroke

Click the toast card or status bar counter (or press `Alt+M` then `a`) to open **Approvals & Notifications** over your session. Multi-select with `Space` / `Shift+A`, approve with `y`/`Enter` or dismiss with `x`, then press `Esc` to keep working. New approvals, external resolutions, and blocked-host notifications keep updating the open dialog without reopening it.

<p align="center">
  <img src="docs/assets/screen4.png" alt="Approvals and Notifications modal dialog showing pending approval and blocked host feed" width="820" />
</p>

### 5. Secrets and sandbox config in place

Add sandbox-scoped static secrets via `Alt+M` → `s` without touching shell history — values go straight to `sbx secret set` over `stdin` and are zeroed in memory immediately after. For mounts, resources, ports, MCP servers, or declarative allow/deny policies, open the WYSIWYG editor (`Alt+M` → `e` or `perithek edit`): policy-only edits apply live with zero restart, creation-field edits can run confirmed hot recreation in place, and pressing `s` on the recreation prompt saves the files atomically for the next launch without recreating the VM.

<p align="center">
  <img src="docs/assets/screen5.png" alt="Secrets modal dialog managing sandbox-scoped secrets inside the live session" width="820" />
</p>

---

## Quick Start

### 1. Install

```sh
curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | sh
```

Supports Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`) with SHA-256 verification. Make sure [Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/) is installed and in your `PATH`.

Update later anytime with `perithek upgrade`.

### 2. Wire your shell (so `claude` and `opencode` just work)

```sh
# bash (~/.bashrc)
eval "$(perithek init bash)"

# zsh (~/.zshrc)
eval "$(perithek init zsh)"

# fish (~/.config/fish/config.fish)
perithek init fish | source
```

Prefer tab completions without wrapping `claude`/`opencode`? Pass `--no-wrappers`.

### 3. Type your usual command

```sh
cd /path/to/your-project

# Runs inside a microVM (opens template picker if ./sbxenv.yaml does not exist yet)
claude
# or: opencode
# or explicitly: perithek run -a claude

# Mount extra folders and forward agent flags
perithek run -a opencode . ../shared-docs:ro -- --model sonnet

# Configure a project before launching (WYSIWYG editor for ./sbxenv.yaml + ./.perithek.yaml)
perithek edit
```

### Default Shortcuts

Every shortcut and split option can be customized live in `Alt+M` → `c` (**Settings**) or in `~/.config/perithek/config.json`.

| Shortcut | Action |
| --- | --- |
| `Alt+M` | Toggle the **Host Action Menu** (`a` Approvals, `n` Network, `s` Secrets, `f` Folders, `e` Editor, `k` Skills, `t` Theme, `c` Settings) |
| `Alt+I` | Toggle the centered **Floating VM Console** |
| `Alt+H` | Toggle the **Docked Split VM Console** (`bottom`, `top`, `left`, or `right`) |
| `Alt+Up` / `Down` / `Left` / `Right` | Switch focus between the **Agent** and **Split VM** panes |
| `Shift+PageUp` / `Shift+PageDown` | Scroll local terminal history |
| `Esc` | Close the current menu, modal, or nested sub-form |

> **macOS note:** Set your terminal emulator to send `Option` as `Meta`/`Esc+`, or rebind shortcuts in `Alt+M` → `c` (**Settings**).

---

## Security & Design

- **Zero guest footprint** — Single host-side binary; nothing is installed inside the microVM.
- **Clean project files** — Keeps `./sbxenv.yaml` strictly valid for `sbx env plan` / `sbx env run` and stores Perithek metadata (template inheritance, declarative `policies.allow`/`policies.deny`) in `./.perithek.yaml`.
- **Hardened host execution** — Direct `argv` invocation (no `/bin/sh -c`), `sandboxOptions.writableEnvFiles: false` locked on every write, strict host/path validation, explicit host-user origin checks on every modal action, and zeroed memory buffers for secrets.

## Documentation

| Guide | Description |
| --- | --- |
| **[Installation Guide](docs/installation.md)** | Prerequisites, installer options, manual release install, building from source, shell integration, and upgrading. |
| **[Usage & Configuration Guide](docs/usage.md)** | Full CLI reference, `sbxenv.yaml` templates, every modal dialog & keybinding, `config.json` options, and troubleshooting. |
| **[UI Specifications](docs/ui-specs/README.md)** | Layout geometry, WYSIWYG editor design, theme tokens, status bar rules, and interaction state machines. |
| **[Architecture & Contributing](docs/project/INDEX.md)** | Domain modules, build/test commands (`make test`, `make lint`), and tooling notes. |

## Requirements

- **OS / Arch:** Linux (`x86_64`, `aarch64`) or macOS (`x86_64`, `aarch64`)
- **Runtime:** Docker Sandboxes (`sbx`, tested with `v0.54.1`) in `PATH`
- **Terminal:** POSIX terminal with 24-bit truecolor support (works locally and over SSH)

## License

Released under the [MIT License](LICENSE).
