<p align="center">
  <img src="docs/assets/logo.svg" alt="perithek logo" width="128" height="128" />
</p>

<h1 align="center">perithek</h1>

<p align="center">
  <strong>A native Zig host terminal wrapper for Docker Sandboxes (<code>sbx</code>)</strong><br />
  Live network approvals, policy control, secrets, workspace mounts, and an instant VM shell — right inside your existing terminal.
</p>

<p align="center">
  <a href="https://github.com/JLugagne/perithek/releases"><img src="https://img.shields.io/github/v/release/JLugagne/perithek?sort=semver" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-lightgrey.svg" alt="Platforms: Linux & macOS" />
  <img src="https://img.shields.io/badge/zig-0.17.1-f7a41d.svg" alt="Zig 0.17.1" />
</p>

---

## Why Perithek?

Running AI coding agents inside [Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/) keeps your host safe, but managing blocked network requests, approvals, secrets, workspace mounts, and debugging shells usually means juggling extra terminal windows, `tmux` panes, or repetitive CLI commands.

**Perithek** wraps `sbx env run` natively inside your current terminal's alternate screen — with **zero guest installation**, **zero `tmux` dependency**, and **zero focus stealing**.

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                                                                        │
│                        Active Agent PTY (claude, opencode, …)                          │
│                     Full keyboard, mouse & paste transparency                          │
│                                                                                        │
│  ┌─────────────────────── Host Action Menu (Alt+H) ─────────────────────────────────┐  │
│  │  [a] Approvals & Notifs (2)   [n] Network (5)   [s] Secrets (1)   [f] Folders (2)│  │
│  └──────────────────────────────────────────────────────────────────────────────────┘  │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ [ AGENT ] claude-myrepo │ claude │ tpl:zig.yaml   ▲ 2 apr │ ✕ 5 unread │ Alt+H · Alt+G │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

## Features

- **Zero-install native wrapper** — Runs entirely on the host using `libghostty-vt` (VT emulation) and `libvaxis` (TUI). Nothing is installed inside the sandbox image.
- **Full keyboard transparency** — In `AGENT` or `VM` mode, all keystrokes, mouse events, and bracketed pastes pass straight through except your two configured shortcuts (`Alt+H` and `Alt+G`) and local VT scrollback (`Shift+PageUp` / `Shift+PageDown`).
- **Instant VM console (`Alt+G`)** — Lazily opens an interactive shell inside the sandbox (`sbx env exec -it`) and toggles back to your agent without losing context.
- **Unobtrusive status bar & `OSC 2` alerts** — Shows focus mode, sandbox name, agent, template, pending approvals, unread blocked requests, and `OFFLINE` status when `sandboxd` is unreachable. Updates your terminal window title (`[!<N>] perithek · <agent> (<sandbox>)`) and optionally rings `BEL` on new approval requests — without ever stealing focus.
- **Interactive host action menu (`Alt+H`)** — Four on-demand modal dialogs:
  - **`[a]` Approvals & Notifications** — Approve or dismiss pending `sbx` network approval requests and inspect a deduplicated feed of blocked hosts.
  - **`[n]` Network Policy** — Filter connections (`All` / `Blocked` / `Allowed`), allow or deny hosts in sandbox scope, remove sandbox rules, and spot outer (`global`/`org`/`kit`) deny shadowing.
  - **`[s]` Secrets** — Add or remove sandbox-scoped static secrets (passed exclusively over `stdin` and zeroed in memory with `std.crypto.secureZero`) or host command secrets persisted to `./sbxenv.yaml`.
  - **`[f]` Folders & Hot Recreation** — Add, remove, or toggle `:ro` / `RW` mounts in `./sbxenv.yaml` and safely recreate the sandbox in place without leaving Perithek.
- **Reusable templates** — First launch in a directory without `./sbxenv.yaml` opens a template picker supporting both **inherit/override** (`# perithek-template:`) and **standalone copy** modes.
- **Shell integration** — Built-in init scripts and tab completions for `bash`, `zsh`, and `fish`, with optional wrappers so running `claude` or `opencode` launches inside Perithek automatically.
- **Hardened by design** — Direct `argv` execution (no `/bin/sh -c`), `writableEnvFiles: false` enforced on written `sbxenv.yaml`, strict input/path validation, and `ReleaseSafe` production builds.

## Quick Start

### 1. Install

```sh
curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | sh
```

Supports Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`), with automatic SHA-256 checksum verification. Make sure [Docker Sandboxes (`sbx`)](https://docs.docker.com/ai/sandboxes/) is installed and in your `PATH`.

### 2. Optional: Enable shell wrappers & completions

```sh
# bash (~/.bashrc)
eval "$(perithek init bash)"

# zsh (~/.zshrc)
eval "$(perithek init zsh)"

# fish (~/.config/fish/config.fish)
perithek init fish | source
```

Prefer completions without overriding `claude`/`opencode`? Pass `--no-wrappers`.

### 3. Launch an agent

```sh
cd /path/to/your-project
perithek run --agent claude
```

Or pass extra folder mounts and agent flags:

```sh
perithek run --agent opencode . ../shared-docs:ro -- --model sonnet
```

Once inside your session:

| Shortcut | Action |
| --- | --- |
| `Alt+H` | Open/close the **Host Action Menu** (`[a]` Approvals, `[n]` Network, `[s]` Secrets, `[f]` Folders) |
| `Alt+G` | Toggle between the **Agent PTY** and the lazy **VM Console** |
| `Shift+PageUp` / `Shift+PageDown` | Scroll local terminal history |
| `Esc` | Close the current menu or modal dialog |

> **macOS note:** Make sure your terminal emulator sends `Option` as `Meta`/`Esc+`, or rebind `host_shortcut` / `guest_shortcut` (e.g. to `Ctrl+Space` / `Ctrl+G`) in `~/.config/perithek/config.json`.

## Documentation

| Guide | Description |
| --- | --- |
| **[Installation Guide](docs/installation.md)** | Prerequisites, installer options, manual release install, building from source, shell integration, and upgrading. |
| **[Usage & Configuration Guide](docs/usage.md)** | Full CLI reference, `sbxenv.yaml` templates, every modal dialog & keybinding, `config.json` options, and troubleshooting. |
| **[UI Specifications](docs/ui-specs/README.md)** | Layout geometry, truecolor palette tokens, status bar rules, and interaction state machines. |
| **[Architecture & Contributing](docs/project/INDEX.md)** | Domain modules, build/test commands (`make test`, `make lint`), and tooling notes. |

## Requirements

- **OS / Arch:** Linux (`x86_64`, `aarch64`) or macOS (`x86_64`, `aarch64`)
- **Runtime:** Docker Sandboxes (`sbx`, tested with `v0.54.1`) in `PATH`
- **Terminal:** POSIX terminal emulator with 24-bit truecolor support (Ghostty, Alacritty, Kitty, WezTerm, iTerm2, etc.)

## License

Released under the [MIT License](LICENSE).
