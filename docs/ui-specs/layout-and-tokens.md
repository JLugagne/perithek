# Layout, Color Tokens, Status Bar, and `OSC 2`

## 1. Ergonomic Principles
- **No persistent sidebar**: the interface consists solely of the active PTY viewport, the 1-row bottom status bar, the on-demand host action menu, and on-demand modal dialogs (`TUI-NAV-001`).
- **Zero focus stealing**: background `sbx events --json` updates never open a popup or capture keyboard focus (`SEC-AUT-001`, `TUI-NAV-001`).
- **Keyboard transparency**: in `AGENT` or `VM` focus mode, all keys, mouse events (when VT mouse mode is on), and bracketed pastes go directly to the active PTY except the two configured shortcuts (`CFG-HST-001`, `TUI-NAV-002`) and local VT scrollback keys (`Shift+PageUp`/`Shift+PageDown` and mouse wheel when VT mouse mode is off, `TRM-RND-001`).

## 2. Alternate Screen Geometry (`libvaxis` + `libghostty-vt`)
For a host terminal of width `W` and height `H` (`H >= 2`, `TRM-RND-001`):
- **Active PTY viewport**: rows `0 .. H - 2`, dimensions `W x (H - 1)` applied via `TIOCSWINSZ`.
- **Status bar**: row `H - 1` (fixed 1 row).
- **Host action menu**: compact dock directly above the status bar (top border `#facc15`).
- **Modal dialogs**: centered inside rows `0 .. H - 2`, border `#22d3ee` (or `#f87171` for destructive confirmation).
- **Minimum size guard**: when `H < 2` or `W < 10`, pause PTY draws and display a minimal size notice.

## 3. Status Bar Anatomy (Row `H - 1`, `TUI-BAR-001`)

### Standard Width (`W >= 80`)
Shortcut hints display the configured `host shortcut` and `guest shortcut` dynamically (defaults `Alt+H` and `Alt+G`). When `sandboxd` is unreachable (`SBX-EVT-001.E2`), an `OFFLINE` badge renders in `#f87171` before the approval/unread counters.
```text
[ AGENT ] claude-perithek │ claude │ tpl:zig.yaml        ▲ 2 apr │ ✕ 5 unread │ Alt+H menu · Alt+G vm
```
In `VM` focus mode:
```text
[  VM   ] claude-perithek │ claude │ tpl:zig.yaml        ▲ 0 apr │ ✕ 0 unread │ Alt+H menu · Alt+G agent
```

### Narrow Width (`W < 80`)
Priority order (`TUI-BAR-001.E1`): keep focus badge, offline indicator (`OFFLINE` when `sandboxd` is unreachable), approval count, and unread counter visible; hide agent name, template label, and shortcut hints; truncate sandbox name with an ellipsis (`…`).
```text
[ AGENT ] claude-peri…                                                 ▲ 2 apr │ ✕ 5
```

## 4. Truecolor Palette Tokens (24-bit RGB)

| Element | Foreground / Accent | Background | Usage |
|---|---|---|---|
| `AGENT` badge | `#08121f` (bold) | `#38bdf8` | Active focus on agent PTY (`sbx env run`) |
| `VM` badge | `#19082b` (bold) | `#c084fc` | Active focus on lazy VM console PTY (`sbx env exec -it`) |
| `MENU` badge / border | `#1f1603` / `#facc15` | `#facc15` / `#191d2b` | Compact bottom host action menu |
| `DIALOG` badge / border | `#062127` / `#22d3ee` | `#22d3ee` / `#151925` | Standard modal dialogs (`a`, `n`, `s`, `f`) |
| Approvals / warning | `#fbbf24` | `rgba(251, 191, 36, 0.16)` | Open approvals counter, pinned cards, `BEL` indicator |
| Blocked / destructive / offline | `#f87171` | `rgba(248, 113, 113, 0.20)` | Unread counter, blocked rows, offline indicator, destructive confirmation |
| Success / allowed / RW | `#4ade80` | `rgba(74, 222, 128, 0.18)` | Allowed hosts, persisted command secrets, confirmations |
| Bar base / secondary | `#e4e8f5` / `#8892b0` | `#1a1f2e` | Status segments and metadata |

## 5. Window Title (`OSC 2`) and Optional `BEL` (`TUI-OSC-001`)
- **Total count**: `total = open_approvals + unread_count`.
- **When `total > 0`**: `[!<total>] perithek · <agent> (<sandbox>)`.
- **When `total == 0`**: `perithek · <agent> (<sandbox>)`.
- **Lazy emission**: emit `OSC 2` only when the formatted title changes.
- **Reset on view**: opening Notifications and Approvals (`a`) resets `unread_count` to `0` and updates `OSC 2` immediately; historical startup log entries and events arriving while the dialog is open do not increment `unread_count`, live blocked events advance per-host baselines, reconnect resync counts only positive block deltas above observed baselines, and hot recreation resets baselines and clears stale approvals.
- **Optional `BEL` (`0x07`)**: emitted only when `bell_alert` is `true` in `config.json` and a previously unseen open approval ID arrives after initial startup resynchronization; blocked connections never emit `BEL`.
- **Sanitization & exit cleanup**: all labels pass `SEC-DSP-001` before output (zero ANSI sequences, zero control characters, zero `ESC`/`BEL`/`ST`, zero Unicode bidi override/isolate characters); on normal or signal exit (`SIGINT`, `SIGTERM`, `SIGHUP`), `perithek` restores or clears the window title.

## 6. Focus State Machine (`TUI-NAV-001`, `TUI-NAV-002`)

| Current Mode | Input | Transition |
|---|---|---|
| `AGENT` | Configured `guest shortcut` (`Alt+G`) | Spawn lazy VM PTY if absent -> `VM` |
| `VM` | Configured `guest shortcut` or shell exit | Preserve agent context -> `AGENT` |
| `MENU` or `DIALOG` | VM shell exits in background | Keep overlay open; update return target to `AGENT` (`TRM-PTY-002.I5`) |
| `AGENT` or `VM` | Configured `host shortcut` (`Alt+H`) | Remember previous PTY -> `MENU` |
| `MENU` | `a` / `n` / `s` / `f` | Open modal dialog -> `DIALOG` |
| `MENU` | `Esc` or configured `host shortcut` (`Alt+H`) | Close menu -> previously active PTY (`AGENT` or `VM`) |
| `DIALOG` (sub-form / confirm) | `Esc` | Cancel nested sub-form/confirmation -> parent modal dialog |
| `DIALOG` (top-level) | `Esc` | Close dialog -> previously active PTY (`AGENT` or `VM`) |
| `DIALOG` (recreating) | `Esc` / shortcuts | Disabled during steps 1..6 (`FLD-REC-001.I5`); finishes -> `AGENT` or fails -> recovery error modal |
| `DIALOG` (recovery error) | `Esc` | Disabled (`FLD-REC-001.E2`); accepts only `Retry` (`r`) or `Exit` (`q`) |
| `DIALOG` (any) | Configured `host` or `guest` shortcut | Ignored (no PTY switch, no menu open, no stray text) |
| `MENU` or `DIALOG` | Mouse events / bracketed paste | Consumed by overlay; zero bytes forwarded to either PTY (`TUI-NAV-002.I4`, `I5`) |
