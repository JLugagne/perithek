# Usage & Configuration Guide

This guide explains how to launch sandboxes with **Perithek**, manage templates and `sbxenv.yaml`, use every interactive modal dialog, and configure host preferences.

---

## CLI Reference

```text
perithek run [-a|--agent <agent>] [--name <name>] [folder...] [-- <agent_args...>]
perithek init <bash|zsh|fish> [--no-wrappers]
perithek completion <bash|zsh|fish>
perithek --help | -h
perithek --version
```

### `perithek run` Flags & Arguments

| Flag / Argument | Description |
| --- | --- |
| `-a`, `--agent <agent>` | Agent to launch inside the sandbox (e.g. `claude`, `opencode`, `vibe`, `pi`). Valid names are 1–63 ASCII bytes matching `[a-zA-Z0-9][a-zA-Z0-9._-]*`. Optional when `./sbxenv.yaml` already declares `agent:`. |
| `--name <name>` | Override the sandbox name. |
| `[folder...]` | Zero or more extra host folders to mount using `HOST[:TARGET][:ro]` syntax. Plain `.` refers to the primary workspace and is not duplicated. |
| `-- <agent_args...>` | Passed verbatim after `--` to `sbx env run` (for example `--resume`, `--model sonnet`, etc.). |

### Common Examples

```sh
# Launch using the agent declared in ./sbxenv.yaml (or open the startup template picker if absent)
perithek run

# Launch Claude Code in the current project directory
perithek run --agent claude

# Mount extra host folders (read-only or with a custom container target) before sandbox creation
perithek run -a claude . ../docs:ro ../shared:/workspace/shared:ro

# Override the sandbox name and pass flags directly to the agent
perithek run -a opencode --name api-refactor -- --model sonnet

# Temporarily run a different agent against an existing ./sbxenv.yaml
# (uses a 0600 temporary overlay YAML without modifying ./sbxenv.yaml)
perithek run -a opencode
```

### Sandbox Name Precedence

Perithek resolves the sandbox name in this order:
1. Explicit `--name <name>` flag on the CLI.
2. Effective `name:` field from merged `sbxenv.yaml`.
3. Derived `<agent>-<workdir_basename>` (e.g. `claude-myrepo`).

### Extra Folder Arguments on Existing Sandboxes

If you pass extra `[folder...]` arguments that are not already declared in merged `sbxenv.yaml`:
- When the sandbox **does not exist yet**, Perithek atomically merges the canonicalized mounts into `./sbxenv.yaml` before launching.
- When the sandbox **already exists**, Perithek refuses to silently mutate it and asks you to use the **`[f]` Folders dialog** inside the session so you can explicitly confirm hot recreation.

---

## First Launch & Templates (`sbxenv.yaml`)

When you run `perithek run` in a directory with **no `./sbxenv.yaml`**, Perithek opens the **Startup Template Picker** before launching the sandbox (subsequent launches skip the picker automatically).

### Template Sources

The left pane lists:
1. Every `*.yaml` and `*.yml` file in your templates directory (`$XDG_CONFIG_HOME/perithek/templates/` or `~/.config/perithek/templates/`, configurable via `templates_dir`), sorted alphabetically.
2. `~/.sbxenv.yaml` (when present on your host; copy mode only).
3. `Minimal blank` (creates a minimal standalone `./sbxenv.yaml`).

The right pane displays a read-only YAML preview of the highlighted item.

### Override (Inherit) vs. Copy Mode

- **Override / Inherit** *(default for files in your templates directory)*:
  - Writes a minimal `./sbxenv.yaml` with a `# perithek-template: <filename>` header, `schemaVersion: "1"`, `name`, `agent`, `workspace: .`, and `sandboxOptions.writableEnvFiles: false`.
  - Passes both `<templates_dir>/<filename>` and `./sbxenv.yaml` to every `sbx env` command, using `sbx`'s native deep-merge (and skipping `~/.sbxenv.yaml`). Updates to your shared template apply automatically to projects that inherit from it.
- **Copy (Standalone)**:
  - Copies the template (or `~/.sbxenv.yaml`) directly into `./sbxenv.yaml` with `name`, `agent`, `workspace: .`, and `sandboxOptions.writableEnvFiles: false`, omitting `# perithek-template:`.

### Example Template

Save reusable templates in `~/.config/perithek/templates/` (for example `~/.config/perithek/templates/go.yaml`):

```yaml
schemaVersion: "1"
agent: claude
kits:
  - go
sandboxOptions:
  writableEnvFiles: false
```

### Template Picker Keys

| Key | Action |
| --- | --- |
| `Up` / `Down` or `j` / `k` | Navigate templates |
| `Tab` | Toggle between **Override (inherit)** and **Copy (standalone)** mode |
| `a` | Edit or cycle the agent name (when `-a`/`--agent` was omitted and the template omits `agent:`) |
| `Enter` | Write `./sbxenv.yaml` and launch the sandbox |
| `Esc` | Exit cleanly (code `0`, zero disk writes) |

---

## Working Inside a Session

### Focus Modes & Keyboard Transparency

Perithek runs inside your terminal's alternate screen with four focus states:

- **`AGENT`** — Your coding agent (`sbx env run`).
- **`VM`** — An interactive shell inside the sandbox (`sbx env exec -it`), spawned lazily the first time you press `Alt+I` (floating window) or `Alt+H` (docked split pane). Both lazy console PTYs receive their exact initial resize immediately on spawn so the first shell prompt clears the startup splash as soon as it arrives.
- **`MENU`** — Compact host action dock docked above the status bar (`Alt+M`).
- **`DIALOG`** — Centered modal dialog (`a`, `n`, `s`, or `f`).

In **`AGENT`** and **`VM`** modes, all keys, mouse events (when the guest app enables mouse mode), and bracketed pastes pass straight through to the active PTY. Perithek intercepts only:
- Your configured **host shortcut** (default `Alt+M`)
- Your configured **guest shortcut** (default `Alt+I`)
- Your configured **split shortcut** (default `Alt+H`)
- Local VT scrollback (`Shift+PageUp` / `Shift+PageDown`, plus mouse wheel when guest mouse mode is off)

Background `sbx events --json` updates **never** steal focus or open popups.

**Text selection & clipboard:** drag with the left mouse button over any rendered text (agent, VM, or split panes, and modal dialogs or overlays). Selected cells render with reverse video and releasing copies the selected text to the system clipboard through OSC 52. A plain left click without dragging keeps its normal PTY or status-bar/toast click behavior, and keyboard or paste input clears the selection. Host mouse tracking also enables button-event drag (`1002`) and any-event hover (`1003`) motion reporting, so hover/motion reaches the active PTY when its mouse mode is enabled.

### Status Bar & Window Title (`OSC 2`)

The single bottom row displays live session state:

```text
[ AGENT ] claude-myrepo │ claude │ tpl:zig.yaml        ▲ 2 apr │ ✕ 5 unread │ Alt+M menu · Alt+I vm
```

- **Focus badge:** `[ AGENT ]` (blue), `[ VM ]` (purple), `[ MENU ]` (yellow), `[ DIALOG ]` (cyan).
- **Counters:** `▲ <N> apr` shows open network approval requests; `✕ <N> unread` shows newly blocked host notifications since you last opened `[a]` Approvals & Notifs.
- **`OFFLINE` badge:** Shown in red whenever `sandboxd` is unreachable; Perithek automatically reconnects and resynchronizes state with exponential backoff.
- **Narrow terminals (`< 80` columns):** Automatically hides agent name, template label, and shortcut hints while keeping the focus badge, `OFFLINE` indicator, and approval/unread counters visible.
- **Terminal window title (`OSC 2`):** Updates lazily to `[!<total>] perithek · <sandbox>` when `open_approvals + unread_count > 0` (and omits `[!<total>]` when `0`), then clears/restores the title on exit. If `bell_alert` is `true` in `config.json`, Perithek emits an ASCII `BEL` (`0x07`) when a new approval request arrives after startup sync.

### Instant VM Console (`Alt+I` / `Alt+H`)

Press **`Alt+I`** at any time while in `AGENT` mode to open a floating interactive shell inside the running sandbox (using `vm_shell`, default `bash`, falling back to `/bin/sh`), or press **`Alt+H`** for an independent docked split console. Both lazy console PTYs request their exact initial resize immediately on spawn so the first shell prompt clears the startup splash as soon as it arrives. Press **`Alt+I`** again — or exit the shell — to return seamlessly to your agent without interrupting it; **`Alt+H`** toggles the docked split pane, with **`Alt+Up/Down/Left/Right`** switching focus.

---

## Host Action Menu (`Alt+M`) & Modal Dialogs

Press **`Alt+M`** from `AGENT` or `VM` mode to open the host action menu:

| Key | Dialog |
| --- | --- |
| `a` | **Approvals & Notifications** |
| `n` | **Network Policy** |
| `s` | **Secrets** |
| `f` | **Folders (`sbxenv.yaml`)** |
| `e` | **Edit `sbxenv.yaml`** (in-session WYSIWYG editor) |
| `Esc` or `Alt+M` | Close menu and return to the previous PTY |

### `[e]` Edit `sbxenv.yaml`

Edit `./sbxenv.yaml` and `./.perithek.yaml` in the side-by-side WYSIWYG editor. On `Ctrl+S`, policy-only changes save and offer live policy sync without restarting the sandbox. Creation-field changes open the **Confirm Sandbox Recreation** modal:

- `y` or `Enter` runs hot recreation now.
- `s` saves `./sbxenv.yaml` and `./.perithek.yaml` atomically **without recreating the sandbox**; the changes apply on the next launch.
- `Esc` or `n` cancels and keeps the editor open.

---

### `[a]` Approvals & Notifications

Combines pinned pending network approval requests (top) with a deduplicated 256-entry notification feed of blocked requests (bottom). Opening this dialog immediately resets `unread_count` to `0` and updates your window title. While open, pinned approvals stay live-updated from the background event worker on every approval-epoch change, and blocked-host notifications continue to update the feed.

| Key | Action |
| --- | --- |
| `Tab` | Switch focus between **Pinned Approvals** and **Notification Feed** |
| `j` / `k` or `Up` / `Down` | Select item |
| `Left` / `Right` *(Approvals)* | Cycle offered grant options when multiple options exist |
| `y` *(Approvals)* | Approve selected request with the highlighted grant option |
| `x` *(Approvals)* | Reject / dismiss selected request |
| `a` *(Feed)* | Allow the selected blocked host in sandbox scope (prompts if an opposite rule conflicts) |
| `d` *(Feed)* | Acknowledge / remove selected notification entry |
| `D` *(Feed)* | Clear all notification entries |
| `Esc` | Close dialog |

---

### `[n]` Network Policy

Inspect live connection logs (`sbx policy log`), active network rules (`sbx policy ls`) tagged by scope (`sandbox`, `global`, `org`, `kit`), and pending approvals.

- While the dialog stays open, **Connections** updates immediately from live blocked events and whole-snapshot resyncs, and **Approvals** updates whenever the event worker approval epoch changes. **Active Rules** refreshes on entry and after every policy mutation.
- All allow/deny/remove actions are strictly scoped to **`--sandbox <sandbox>`**.
- If a `global`, `org`, or `kit` deny rule shadows a sandbox allow rule, Perithek displays a warning.
- If an opposite sandbox-scoped local network rule already exists for a host, Perithek asks for explicit confirmation before removing the conflicting rule and retrying.

| Key | Action |
| --- | --- |
| `Tab` | Cycle sections: **Connections** → **Active Rules** → **Approvals** |
| `f` | Cycle connection filter: **All** → **Blocked** → **Allowed** |
| `j` / `k` or `Up` / `Down` | Select row |
| `a` | Allow selected host (`--sandbox <sandbox>`) |
| `b` | Deny selected host (`--sandbox <sandbox>`) |
| `m` | Open manual host allow/deny entry form |
| `r` | Remove selected **sandbox-scoped** local network rule (with confirmation) |
| `Left` / `Right`, `y`, `x` | Cycle options / approve / dismiss when **Approvals** section is focused |
| `Esc` | Cancel sub-form or close dialog |

---

### `[s]` Secrets

Manage sandbox-scoped service secrets (`sbx secret ls --sandbox <sandbox>`). Raw secret values are never displayed. Non-service entries (such as custom or registry credentials) are shown as read-only metadata.

| Key | Action |
| --- | --- |
| `j` / `k` or `Up` / `Down` | Select secret |
| `a` | Open the **Add Secret** form (`Tab`/`Shift+Tab` cycle fields, `Space`/`Left`/`Right` or `s`/`c` on the Mode field switch mode, `Enter` submits, `Esc` cancels & zeroes buffer) |
| `e` / `Enter` | Edit the selected service secret (service fixed; mode and command/refresh or masked value prefilled; overwrite confirmation required) |
| `d` | Delete selected service secret (requires confirmation; also cleans up local `./sbxenv.yaml`) |
| `Esc` | Cancel sub-form or close dialog |

#### Two Secret Modes

1. **Command mode (`--command`):**
   - Fields: `service`, `host command`, and `refresh` policy (`55m` default, `on-demand`, or `<N>[smh]` such as `1h`).
   - Persists the declaration in `./sbxenv.yaml` so it survives sandbox recreation.
   - **Security checks:** The host command must start with an absolute executable path, contain zero shell metacharacters (`; | & $ \` < > ( )` or newlines), and point to an executable regular file **outside** all declared writable host sandbox mounts.
2. **Static mode (`stdin`):**
   - Fields: `service` and a masked value input (`••••••`).
   - Piped exclusively via `stdin` to `sbx secret set --no-input`, immediately wiped from memory with `std.crypto.secureZero`, and **never** written to `./sbxenv.yaml`.
   - Note: static sandbox-scoped secrets are deleted if the sandbox is recreated (`sbx env rm`).

If the target service already exists in sandbox scope, Perithek prompts for explicit overwrite confirmation before passing `--force`.

---

### `[f]` Folders & Hot Recreation

View and edit workspace mounts in `./sbxenv.yaml`:
- Displays the primary `workspace` (non-removable) and all `additionalWorkspaces` with `RW` / `RO (:ro)` badges.
- Inherited template mounts are displayed as read-only inherited entries and cannot be mutated from local `./sbxenv.yaml`.
- Rejects duplicate mounts and rejects writable (`RW`) mounts that would enclose a declared command secret executable.

| Key | Action |
| --- | --- |
| `j` / `k` or `Up` / `Down` | Select mount row |
| `a` | Open **Add Mount** form (`Host path`, `read only (:ro)` checkbox checked by default, optional container target path; `Tab` switches fields, `Space` toggles `:ro`, `Enter` submits) |
| `r` | Toggle `RO` / `RW` on the selected local extra mount |
| `d` | Remove the selected local extra mount |
| `Esc` | Cancel sub-form or close dialog |

#### Hot Recreation Flow

Because Docker Sandboxes apply mount changes on sandbox creation, committing a folder change opens a **destructive confirmation modal** explicitly listing:
- **Lost:** Ephemeral container state, current agent session, any open VM console, and static sandbox-scoped secrets.
- **Preserved:** Host files, `# perithek-template` header, other `./sbxenv.yaml` sections, and command secrets declared in `./sbxenv.yaml`.

Once confirmed (`Enter` / `y`), Perithek performs a 6-step hot recreation without exiting:
1. Closes any open VM console PTY.
2. Cleanly terminates and reaps the agent PTY.
3. Removes the sandbox via `sbx env rm --no-input --force`.
4. Atomically writes `./sbxenv.yaml` (`tmp` + `fsync` + `rename`, `writableEnvFiles: false`).
5. Launches a fresh agent PTY via `sbx env run`.
6. Resynchronizes approvals/logs/baselines and returns focus to `AGENT`.

If any step fails, a non-dismissible **Recovery Error** modal lets you **`Retry` (`r`)** idempotently from the failed step or **`Exit` (`q`)** cleanly.

---

## Host Configuration (`config.json`)

Perithek reads an optional JSON config file at:
- `$XDG_CONFIG_HOME/perithek/config.json`, or
- `$HOME/.config/perithek/config.json` (when `XDG_CONFIG_HOME` is unset).

When the file is absent, Perithek uses built-in defaults. **Unknown keys are rejected** so secret values can never accidentally be stored in `config.json`.

### Example `config.json`

```json
{
  "host_shortcut": "Alt+M",
  "guest_shortcut": "Alt+I",
  "split_shortcut": "Alt+H",
  "bell_alert": true,
  "vm_shell": "bash",
  "templates_dir": "/home/alice/.config/perithek/templates",
  "agents": ["claude", "opencode", "codex", "gemini", "copilot", "cursor-agent", "vibe", "pi", "aider", "amp", "cline", "goose", "crush", "droid", "qwen"]
}
```

### Configuration Keys

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `host_shortcut` | `string` | `"Alt+M"` | Chord to open/close the Host Action Menu. Must differ from `guest_shortcut` and `split_shortcut`. |
| `guest_shortcut` | `string` | `"Alt+I"` | Chord to toggle the floating VM Console. Must differ from `host_shortcut` and `split_shortcut`. |
| `split_shortcut` | `string` | `"Alt+H"` | Chord to toggle the docked split VM Console. Must differ from `host_shortcut` and `guest_shortcut`. |
| `bell_alert` | `boolean` | `false` | Emit terminal `BEL` (`0x07`) when a new approval request arrives after startup sync. |
| `vm_shell` | `string` | `"bash"` | Shell executable invoked inside the sandbox for the VM console (single path/name, no whitespace; falls back to `/bin/sh`). |
| `templates_dir` | `string` | `~/.config/perithek/templates/` | Host directory scanned for reusable `*.yaml`/`*.yml` templates. |
| `agents` | `string[]` | `["claude", "opencode", "codex", "gemini", "copilot", "cursor-agent", "vibe", "pi", "aider", "amp", "cline", "goose", "crush", "droid", "qwen"]` | Shell-safe agent identifiers for which `perithek init <shell>` generates wrapper functions and tab completions. |

### Valid Shortcut Chords

Shortcut parsing is case-insensitive (`Alt+M`, `alt+m`, `CTRL+space`, etc.):
- **`Alt+<key>`** — Any printable non-space ASCII character, `Space`, `Tab`, `Enter`, or `F1`–`F12`.
- **`Ctrl+<key>`** — ASCII letters `A`–`Z` **except `I` and `M`** (to avoid colliding with `Tab` and `Enter`), `Space`, or `F1`–`F12`.
- **`Shift+<key>`** — `Tab` or `F1`–`F12` only (bare `Shift+<char>` is rejected so uppercase typing is never intercepted).

---

## Troubleshooting

### `Alt+M`, `Alt+I`, or `Alt+H` types special characters on macOS
macOS terminals treat `Option` as an accent/dead key by default. Either:
- Enable **"Option as Meta"** / **"Left Option as Esc+"** in your terminal emulator settings (Ghostty: `macos-option-as-alt = true`, iTerm2: *Profiles → Keys → Esc+*, Alacritty: `window.option_as_alt = "OnlyLeft"`), **or**
- Rebind shortcuts in `~/.config/perithek/config.json` to `Ctrl` chords, for example `"host_shortcut": "Ctrl+Space"` and `"guest_shortcut": "Ctrl+G"`.

### `Not a TTY` error when running `perithek run`
Interactive sessions require both `stdin` and `stdout` to be connected to a TTY. Non-interactive commands (`perithek --help`, `perithek --version`, `perithek init`, `perithek completion`) work without a TTY.

### `folder arguments differ from present sandbox`
Docker Sandboxes bind workspace mounts at creation time. Launch without the new folder argument and add it via **`Alt+M` → `[f]` Folders**, which confirms and performs an in-place hot recreation.

### Status bar shows `OFFLINE`
`sandboxd` (the Docker Sandboxes daemon) is currently unreachable. Perithek keeps your terminal session alive and retries connection with backoff; once `sandboxd` returns, Perithek automatically resynchronizes approvals and network logs.

### Running an agent directly without the shell wrapper
If you enabled `perithek init <shell>` wrappers and want to invoke the host binary directly:
```sh
command claude --version
```
