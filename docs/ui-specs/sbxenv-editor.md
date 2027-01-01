# WYSIWYG `sbxenv.yaml` Editor & Skills Dialog (`docs/ui-specs/sbxenv-editor.md`)

Visual layout, pane geometry, token usage, and keyboard interaction for the native `libvaxis` WYSIWYG `sbxenv.yaml` editor (`FLD-EDT-001`, `FLD-POL-001`, `TRM-CLI-004`) and the `[k]` Skills store modal (`SKL-MGT-001`).

---

## 1. Side-by-Side WYSIWYG `sbxenv.yaml` Editor

### Entry Modes
1. **Standalone CLI (`perithek edit [path]`)**: full alternate screen (`W x H`), no sandbox PTY behind it.
   - If target file exists: opens directly in **Editor View**.
   - If target file is absent: opens **Template Initialization View** first (`Override`/`Copy` from templates dir, `~/.sbxenv.yaml`, or `Minimal blank`), then enters **Editor View** pre-populated from the chosen source.
   - Supports `Ctrl+S` (atomic save) and `Ctrl+R` (save & launch `perithek run`).
2. **Startup via `perithek run` (no `./sbxenv.yaml`)**: the startup template picker (`FLD-TPL-001`) offers `Enter` (quick write & launch) or `e` (open the highlighted template in the full **WYSIWYG Editor** before launching).
3. **In-session modal (`Alt+M -> [e]`)**: full viewport (`W x (H - 1)` above the 1-row bottom status bar), matching standalone `perithek edit` display (`56/44` side-by-side split on `W >= 80`, narrow `[Ctrl+P: YAML Preview]` toggle on `W < 80`).
   - Loads `./sbxenv.yaml` and `./.perithek.yaml` (plus any linked template parent read-only for inheritance badges, with legacy `# perithek-template:` read compatibility).
   - On `Ctrl+S`:
     - If any sandbox-creation field changed (`name`, `agent`, template link, `workspace`, `additionalWorkspaces`, `sandboxOptions`, `env`, `ports`, `kits`, `secrets`, `mcp`): opens the destructive **Recreation Confirmation Modal** (`FLD-REC-001`). `y`/`Enter` executes 6-step hot recreation + declarative policy sync; `s` saves `./sbxenv.yaml` and `./.perithek.yaml` atomically without recreating the sandbox so the changes apply on the next launch; `Esc`/`n` cancels and stays in the editor.
     - If **only** `./.perithek.yaml` policies changed: saves `./.perithek.yaml` atomically (leaving `./sbxenv.yaml` untouched) and opens a lightweight **Apply Policies Live?** confirmation modal (`y` applies via `sbx policy allow/deny --sandbox <name>`, `n` keeps saved file without daemon calls — zero sandbox recreation).

### Split Geometry (`W >= 80`)

**Left pane (56% width)** = Structured WYSIWYG Section Editor.
**Right pane (44% width)** = Live Generated YAML File Preview (styled as an opened file buffer: shows `sbxenv.yaml` clean and minimal, plus a stacked section for `.perithek.yaml` whenever `.perithek.yaml` has template/policies).

```text
╭─ [1] Identity  [2] Options  [3] Network  [4] Runtime ─╮╭─ [sbxenv.yaml ●]  .perithek.yaml ● ──╮
│                                                       ││  1 │ schemaVersion: "1"              │
│  Name        [ api-dev_____________________________ ] ││  2 │ name: "api-dev"                 │
│  Agent       [ claude______________________________ ] ││  3 │ agent: "claude"                 │
│  Template    go.yaml  (Override / Inherit) [t] swap   ││  4 │ workspace:                      │
│                                                       ││  5 │   path: "."                     │
│  Primary Workspace                                    ││  6 │   clone: false                  │
│  Path        [ .___________________________________ ] ││  7 │ additionalWorkspaces:           │
│  Clone repo  [ ] Isolated in-container git clone      ││  8 │   - path: "/work/docs"          │
│                                                       ││  9 │     readOnly: true              │
│  Additional Workspaces (1 local · 1 inherited)        ││ 10 │ sandboxOptions:                 │
│  ▸ /work/docs               [RO]     (local)          ││ 11 │   cpus: 4                       │
│    /opt/shared              [RO]     (tpl: go.yaml)   ││ 12 │   memory: "8g"                  │
│    [a] Add  [e] Edit  [r] RO/RW  [d] Remove           ││ 13 │   skills: "readonly"            │
│                                                       ││ 14 │   writableEnvFiles: false       │
│  ✓ Valid sbxenv.yaml · writableEnvFiles locked false  ││ ── │ ── .perithek.yaml ────────────  │
│                                                       ││  1 │ schemaVersion: "1"              │
│                                                       ││  2 │ template: "go.yaml"             │
│                                                       ││  3 │ policies:                       │
│                                                       ││  4 │   allow: ["api.github.com"]     │
╰─ Tab section · ↑/↓ field · Ctrl+S save · Esc close ───╯╰─ YAML Preview (live · PgUp/PgDn) ────╯
```

### Narrow Terminals (`W < 80`)
- Displays the active pane full-width (`Form` by default) with a header badge `[Ctrl+P: YAML Preview]`.
- `Ctrl+P` toggles between the WYSIWYG Form and the Live YAML File Preview.

### Right Pane — Live YAML File Preview Styling
- **Header**: `<basename>` + amber `●` (`#fbbf24`) when dirty + muted template badge (`[tpl: <name>]` or `[standalone]`). After a save-only recreation prompt, the status line confirms the files were saved and will apply on the next launch.
- **Line gutter**: dim line numbers (`#64748b`) + subtle vertical separator `│`.
- **Syntax tinting** (reusing active `Theme` tokens):
  - File divider (`── .perithek.yaml ──`): accent/cyan
  - YAML keys: sky/blue
  - String values: green
  - Booleans / numbers: amber
  - `writableEnvFiles: false`: dim green lock hint
- **Updates synchronously** from the in-memory `EditorDocument` serializer after every validated field edit (zero disk writes until `Ctrl+S`).
- **Scroll**: `PgUp`/`PgDn` (or `Ctrl+U`/`Ctrl+D`) scrolls the YAML preview independently without leaving the focused form field.

### Left Pane — Four WYSIWYG Sections

#### Section `[1] Identity` (Identity & Workspaces)
- **Name**: text input validated by `SBX-NAM-001` (shows derived default `<agent>-<workdir>` as placeholder if cleared).
- **Agent**: text input / preset cycler (`claude`, `opencode`, `codex`, `gemini`, `copilot`, `cursor-agent`, `vibe`, `pi`, `aider`, `amp`, `cline`, `goose`, `crush`, `droid`, `qwen`, or any valid `SEC-INP-001` identifier).
- **Template link**: displays `Override (inherit: <file>)` or `Standalone (copy/blank)`. Pressing `t` opens template switcher / toggles Override ↔ Copy (materializing inherited sections locally when converting to Copy).
- **Workspace**: `path` input + `clone` checkbox (`Space` toggles `workspace.clone`).
- **Additional Workspaces (multiple folders)**: interactive list showing unlimited local workspace folders + read-only inherited template mounts (`(tpl: <name>)`). Sub-actions: `a` Add mount form (`Host path`, `:ro` checkbox default checked, optional container target), `e` Edit selected local mount in place (path, target, `:ro`), `r` toggle `RO`/`RW` on local mount, `d` remove local mount, `PageUp`/`PageDown` fast scroll. Enforces `FLD-REC-001.E1` containment check against command secret executables.

#### Section `[2] Options` (`sandboxOptions`)
- **CPUs**: integer input (`0` = auto; displays inherited value badge when unset locally).
- **Memory**: binary unit input (`512m`, `4g`, `8g`, etc.; empty = auto).
- **Skills mode**: 3-way selector (`off` | `readonly` | `readwrite`, `Left`/`Right` or `Space` cycles) + inline button **`[k] Manage Skills Store`** that opens the `[k]` Skills modal dialog (`SKL-MGT-001`) directly on top of the editor and returns to the editor on `Esc`.
- **Policy Profile**: picker modal populated from `sbx policy profile ls --no-input --json` (Up/Down or `j`/`k` select, `Enter` apply, `m` manual text entry, `Esc` cancel, plus `(manual entry...)` and `(unset)` rows); gracefully degrades directly to the manual text form when no profiles are available, offline, or unauthenticated.
- **Pull Policy**: 4-way selector (`default` | `always` | `missing` | `never`).
- **Custom Template Image**: optional container image/template string (`sandboxOptions.template`).
- **FUSE access**: checkbox (`Space` toggles `sandboxOptions.fuse`).
- **Writable Env Files**: read-only locked row `writableEnvFiles: false [LOCKED]` (cannot be toggled; enforces `FLD-STR-001.I6`).

#### Section `[3] Network` (Network Policies)
- **Governance Profile**: mirrors `sandboxOptions.profile` (quick summary); `Enter` opens the same profile picker as Options → Policy Profile.
- **Declarative `.perithek.yaml` Rules (`policies.allow` / `policies.deny`)**: list of allow/deny rules persisted in `./.perithek.yaml` (keeping `./sbxenv.yaml` clean and uncluttered):
  - Each row shows `[ALLOW]` (green), `[DENY]` (red), `<host>`, and source badge `(local)` or `(tpl: <name>)`.
  - Keys: `a` Add Allow host, `b` Add Deny host, `Space` toggle local `ALLOW` ↔ `DENY`, `d` remove local rule, `i` Import active sandbox-scoped network rules from `sbx policy ls <sandbox> --no-input --json` (available when a sandbox exists), `PageUp`/`PageDown` fast scroll.
  - Validates every host via `SEC-INP-001.I3`; blocks duplicates and opposite conflicts within the same file (`FLD-POL-001.E1`).
- **Effective sbx Network Rules (read-only)**: read-only rows loaded from `sbx policy ls <sandbox> --no-input --json` when entering the Network section (and refreshed after `i`/import), displayed after declarative and inherited rows:
  - Each active network resource row shows `[ALLOW]` (green) or `[DENY]` (red), `<host>`, and a dim source badge: `(sbx: default)` (including `default-deny-all` and `sbx policy init` defaults), `(sbx: kit)`, `(sbx: global)`, `(sbx: org)`, or `(sbx: sandbox)`.
  - Mutating keys (`Space`, `d`, `r`, `e`, `Left`/`Right`) refuse these rows with a sanitized inline `sbx policy rule is read-only` message; filesystem and inactive rules are excluded.

#### Section `[4] Runtime` (Environment, Ports, Kits, Secrets, MCP)
Sub-tabbed compact list view (`Left`/`Right` arrows, `h`/`l`, or `[`/`]` to cycle sub-tabs; clearly hinted in the Runtime bar):
- **`Env`**: key-value pairs (`KEY=VALUE`), add/edit/delete; warns never to place raw secrets in `env`.
- **`Ports`**: mappings `{ sandbox, host?, hostIP?, protocol? }` (validates `1..65535` and `tcp`/`udp`); renders compact `127.0.0.1:3000 -> 3000/tcp`.
- **`Kits`**: string refs (`org/kit:latest`) or `{ source, args? }`, add/remove.
- **`Secrets`**: command secrets (`service`, `command`, `refresh`) and `ref` secrets (`service`, `ref`) — never static values! Displays host-execution warning and enforces `CRT-MGT-001` executable safety checks.
- **`MCP`**: `mcp.servers[]` entries (`name`, `command` + `args`, or `url`), add/edit/delete. Displays host-execution security notice for command-backed servers.

### Unsaved Changes Guard
Pressing `Esc` when `dirty == true` opens a compact confirmation modal:
- `[s] Save & Close` (shows the Recreation Confirmation Modal for creation changes, where `[s]` saves for next launch without recreation, or the Policy Sync prompt for policy-only changes)
- `[d] Discard changes`
- `[Esc] Stay in editor`

### Recreation Confirmation Modal
- Border `#f87171`, title `Confirm Sandbox Recreation`.
- Warns that recreation loses ephemeral container state, the current agent session, any open VM console PTY, and static sandbox-scoped secrets.
- Keys: `y`/`Enter` recreate now, `s` save only without recreating (writes `./sbxenv.yaml` and `./.perithek.yaml` atomically; applies on next launch), `Esc`/`n` cancel.

---

## 2. Host Action Menu Update (`Alt+H`, `TUI-NAV-001`)

Updated rounded 2-column `which-key` dock (7 actions in 4×2 grid on `W >= 72`, 1 column on narrow terminals) rendered on elevated `surface_elevated` with high-contrast `border_menu`:

```text
╭────────────────────────────── Host Actions ──────────────────────────────╮
│  [a] → Approvals & Notifs  (2)      [n] → Network Policy        ✓ 0     │
│  [s] → Secrets             (1)      [f] → Folders               (2)     │
│  [e] → Edit sbxenv.yaml             [k] → Skills Store          (3)     │
│  [t] → Theme               auto                                         │
╰───────────────────────── esc close · Alt+I vm ───────────────────────────╯
```

---

## 3. Skills Store Modal Dialog (`[k]`, `SKL-MGT-001`)

Centered rounded-border modal accessible from `Alt+M -> [k]` AND from the WYSIWYG editor (`Options -> skills -> k`):

```text
╭─ Skills Store ───────────────────────────────────────────────────────────╮
│  Mode: [readonly] (sbxenv.yaml)   Store: ~/.local/state/…/agent-skills   │
├──────────────────────────────────────────────────────────────────────────┤
│  Installed Skills (2)                 │  Preview (SKILL.md · read-only)  │
│  ▸ frontend-design                    │  name: frontend-design           │
│    pdf                                │  description: Create production… │
│                                       │                                  │
│                                       │  Note: New/imported skills link  │
│                                       │  into running sandboxes on next  │
│                                       │  start. Removals are immediate.  │
├───────────────────────────────────────┴──────────────────────────────────┤
│  ✓ Ready                                                                 │
╰─ a add (git) · i import · u/U update · d remove · r refresh · Esc close ─╯
```

### Sub-Forms & Confirmations
- **`[a]` Add from Git Repository**:
  - `Repository` input (Git URL or `owner/repo` shorthand; validated by `SKL-MGT-001.I5`)
  - `Skills filter` optional input (comma-separated skill names; empty = install all discovered skills)
  - `[ ] Overwrite existing (--force)` checkbox (`Space` toggles)
  - `Enter` runs `sbx skills add --no-input [--force] [--skill ...] <repo>` asynchronously with live braille spinner (`tui.loader`).
- **`[i]` Import Local Agent Skills**:
  - Runs `sbx skills import --no-input --dry-run` first and displays the sanitized preview in a confirmation modal (`[y] Import`, `[f] Import with --force`, `[Esc] Cancel`).
- **`[u]` / `[U]` Update**:
  - `u` updates the selected skill (`sbx skills update --no-input <skill>`), `U` updates all repository skills (`sbx skills update --no-input`), both with async loader.
- **`[d]` Remove Skill**:
  - Red-bordered confirmation modal (`#f87171`) naming the skill and noting immediate link removal in running sandboxes (`y`/`Enter` runs `sbx skills rm --no-input --force <skill>`, `Esc`/`n` cancels).
