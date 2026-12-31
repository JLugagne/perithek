# Layout, Color Tokens, Status Bar, and `OSC 2`

## 1. Ergonomic Principles
- **No persistent sidebar**: the interface consists solely of the agent PTY viewport, the centered floating VM window, the 1-row bottom status bar, non-blocking bottom-right toast cards, the on-demand host action menu, and on-demand modal dialogs (`TUI-NAV-001`, `TUI-NTF-001`).
- **Zero focus stealing**: background `sbx events --json` updates never open a modal or capture keyboard focus (`SEC-AUT-001`, `TUI-NAV-001`, `TUI-NTF-001`).
- **Keyboard & mouse transparency**: in `AGENT` or `VM` focus mode, keys and bracketed pastes go directly to the active PTY except the two configured shortcuts (`CFG-HST-001`, `TUI-NAV-002`) and local VT scrollback keys (`Shift+PageUp`/`Shift+PageDown`, `TRM-RND-001`). Host SGR mouse mode (`1000`/`1006`) captures left clicks on status bar `apr`/`unread` hitboxes (`TUI-BAR-001.I5`) and visible toast cards (`TUI-NTF-001.I5`) to open `[a]` directly, while forwarding interior viewport mouse events to the active PTY only when its VT mouse mode is enabled (translating coordinates inside the floating VM window).

## 2. Alternate Screen Geometry (`libvaxis` + `libghostty-vt`)
For a host terminal of width `W` and height `H` (`H >= 2`, `TRM-RND-001`):
- **Agent PTY viewport**: rows `0 .. H - 2`, dimensions `W x (H - 1)` applied via `TIOCSWINSZ`. Always rendered as the background layer.
- **Startup splash screen (`TRM-RND-001.I7`)**: rendered centered inside rows `0 .. H - 2` before the agent PTY emits its first output byte AND centered inside the floating VM window interior before the lazy VM console PTY emits its first output byte, using 24-bit truecolor Unicode half-blocks (`▀`, `▄`, `█`) rasterized from `docs/assets/logo.svg` (`#FA5D34` coral-orange chevrons, `#18181B` dark body, `#FFFFFF` `>` chevron) plus sanitized single-line status text (`Starting <agent> in <sandbox>...` or `Starting VM shell in <sandbox>...`); clears automatically on the first byte from that PTY (compact text fallback when pane is smaller than `32x16`).
- **Floating VM console window (`TRM-RND-001.I1`)**: when `focus == VM` and `W >= 24, H >= 10`, rendered centered over the visible agent viewport with outer margins `margin_x = max(2, W / 12)` and `margin_y = max(1, (H - 1) / 10)`, 1-cell `#c084fc` border with header `[ VM · <sandbox> ]` and `Alt+G agent` hint, and inner PTY `TIOCSWINSZ` dimensions `(W - 2 * margin_x - 2) x ((H - 1) - 2 * margin_y - 2)`. Falls back to full `W x (H - 1)` when `W < 24` or `H < 10`.
- **Bottom-right notification toast cards (`TUI-NTF-001`)**: up to 3 stacked compact cards anchored directly above row `H - 1` with a 1-column right margin, max width `min(48, W - 4)` columns, suppressed when `W < 40` or `H < 8`, hidden when `MENU`/`DIALOG`/`.recreating` is open. Blocked/diagnostic cards use `#f87171` border with 6-second auto-dismiss and `x<N>` host deduplication; open approval cards use `#fbbf24` border and persist until resolved or `[a]` is opened. Left-clicking a visible toast card opens `[a]` directly.
- **Status bar (`TUI-BAR-001`)**: row `H - 1` (fixed 1 row). Records exact rendered column hitboxes for `▲ N apr` and `✕ N unread`; left-clicking either hitbox from `AGENT`, `VM`, or `MENU` opens `[a]` directly (`TUI-BAR-001.I5`).
- **Host action menu (`TUI-NAV-001.I6`)**: `which-key`-style floating/bottom panel directly above row `H - 1` with rounded Unicode border (`╭─╮│╰─╯`, zero ASCII dashed borders), `#facc15` header title (`Perithek`) + shortcut badge, clean 2-column `key  →  label` layout for `W >= 72` (1-column fallback when `W < 72`), semantic colored badges (green `✓ 0` or omitted when zero, amber/red only when `> 0`), and a centered bottom footer (`esc  close  ·  Alt+G  vm`).
```text
╭─ Perithek ──────────────────────────────────────────────────────── Alt+H ─╮
│                                                                           │
│   a  →  Approvals & Notifs   ▲ 2 apr   ✓ 0 unread      s  →  Secrets      │
│   n  →  Network Policy       ✕ 22 blocked              f  →  Folders      │
│                                                                           │
│                      esc  close   ·   Alt+G  vm                           │
╰───────────────────────────────────────────────────────────────────────────╯
```
- **Modal dialogs**: centered inside rows `0 .. H - 2`, border `#22d3ee` (or `#f87171` for destructive confirmation), with uniform padding, header/footer alignment, and clipped columns across `[a]`, `[n]`, `[s]`, `[f]`.
- **Minimum size guard**: when `H < 2` or `W < 10`, pause PTY draws and display a minimal size notice.

### Visual Layout — Floating VM Window & Bottom-Right Toast Cards
```text
┌─ Agent PTY visible behind margins ──────────────────────────────────────────┐
│  (live agent viewport rendered underneath)                                  │
│      ╭─[ VM · claude-perithek ]────────────────────────── Alt+G agent ─╮    │
│      │ agent@claude-perithek:/workspace$ ls                            │    │
│      │ src/  tests/  build.zig  sbxenv.yaml                            │    │
│      │ agent@claude-perithek:/workspace$ _                             │    │
│      ╰─────────────────────────────────────────────────────────────────╯    │
│                                  ╭─ ✕ Blocked ──────────────────────────╮   │
│                                  │ registry.npmjs.org blocked x3        │   │
│                                  │ Click or Alt+H a to inspect          │   │
│                                  ╰──────────────────────────────────────╯   │
└─────────────────────────────────────────────────────────────────────────────┘
[  VM   ] claude-perithek │ claude │ tpl:zig.yaml  ▲ 1 apr │ ✕ 3 unread │ Alt+H menu
                                                   └─click─┘ └──click───┘
```

## 3. Status Bar Anatomy (Row `H - 1`, `TUI-BAR-001`)

### Standard Width (`W >= 80`)
Shortcut hints display the configured `host shortcut` and `guest shortcut` dynamically (defaults `Alt+H` and `Alt+G`). When `sandboxd` is unreachable (`SBX-EVT-001.E2`), an `OFFLINE` badge renders in `#f87171` before the approval/unread counters.
```text
[ AGENT ] claude-perithek │ claude │ tpl:zig.yaml        ▲ 2 apr │ ✕ 5 unread │ Alt+H menu · Alt+G vm
```
In `VM` focus mode (when `open_approvals == 0` / `unread_count == 0`, zero counters render in `#4ade80` with `✓` instead of red `✕` / amber `▲`):
```text
[  VM   ] claude-perithek │ claude │ tpl:zig.yaml        ✓ 0 apr │ ✓ 0 unread │ Alt+H menu · Alt+G agent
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
