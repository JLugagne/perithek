# Layout, Color Tokens, Status Bar, and `OSC 2`

## 1. Ergonomic Principles
- **No persistent sidebar**: the interface consists solely of the agent PTY viewport, the centered floating VM window, the 1-row bottom status bar, non-blocking bottom-right toast cards, the on-demand host action menu, and on-demand modal dialogs (`TUI-NAV-001`, `TUI-NTF-001`).
- **Zero focus stealing**: background `sbx events --json` updates never open a modal or capture keyboard focus (`SEC-AUT-001`, `TUI-NAV-001`, `TUI-NTF-001`).
- **Keyboard & mouse transparency**: in `AGENT`, `VM`, or `SPLIT` focus mode, keys and bracketed pastes go directly to the active PTY except the configured shortcuts (`Alt+M` menu, `Alt+I` floating VM, `Alt+H` docked split VM, directional `Alt+Up/Down/Left/Right` when split is visible — all customizable in `config.json` / `[c]` Settings) and local VT scrollback keys (`Shift+PageUp`/`Shift+PageDown`, `TRM-RND-001`). Host SGR mouse modes (`1000`/`1002`/`1003`/`1006`) capture left clicks on status bar `apr`/`unread` hitboxes (`TUI-BAR-001.I5`) and visible toast cards (`TUI-NTF-001.I5`) to open `[a]` directly, forward hover/motion events to the active PTY when its VT mouse mode is enabled, and forward interior viewport mouse events with coordinates translated inside the floating VM window and docked split pane. Plain left-click behavior stays unchanged; dragging with the left button held selects rendered text across the interface and agent/VM/split viewports, highlights selected cells with reverse video, and copies the selection to the system clipboard via OSC 52 on release (`TUI-SEL-001`). Keyboard or paste input clears the selection.

## 2. Alternate Screen Geometry (`libvaxis` + `libghostty-vt`)
For a host terminal of width `W` and height `H` (`H >= 2`, `TRM-RND-001`):
- **Agent PTY viewport**: rows `0 .. H - 2`, dimensions `W x (H - 1)` applied via `TIOCSWINSZ`. Always rendered as the background layer.
- **Startup splash screen (`TRM-RND-001.I7`)**: rendered centered inside rows `0 .. H - 2` before the agent PTY emits its first output byte AND centered inside the floating VM window interior before the lazy VM console PTY emits its first output byte, using 24-bit truecolor Unicode half-blocks (`▀`, `▄`, `█`) rasterized from `docs/assets/logo.svg` (`#FA5D34` coral-orange chevrons, `#18181B` dark body, `#FFFFFF` `>` chevron) plus sanitized single-line status text (`Starting <agent> in <sandbox>...` or `Starting VM shell in <sandbox>...`); clears automatically on the first byte from that PTY (compact text fallback when pane is smaller than `32x16`). Both lazy consoles request their exact initial `TIOCSWINSZ` resize immediately after spawn so the shell redraws and clears the splash on its first prompt byte like the split console.
- **Docked split VM console (`TRM-PTY-002`, `TRM-RND-001.I1`)**: toggled by `split_shortcut` (default `Alt+H`), spawning an independent second lazy VM PTY (`sbx env exec -it`). Splits `W x (H - 1)` along `split_position` (`bottom` default, `top`, `left`, or `right`) using `split_size_percent` (`20..70`, default `35`) with a 1-cell themed divider highlighting the focused pane (`AGENT` vs `SPLIT`). Directional `Alt+Up`/`Down`/`Left`/`Right` (configurable) switch focus between `AGENT` and `SPLIT`.
- **Floating VM console window (`TRM-RND-001.I1`)**: toggled by `guest_shortcut` (default `Alt+I`); when `focus == VM` and `W >= 24, H >= 10`, rendered centered over the visible background panes with outer margins `margin_x = max(2, W / 12)` and `margin_y = max(1, (H - 1) / 10)`, 1-cell `border_vm` border with header `[ VM · <sandbox> ]` and `Alt+I agent` hint, and inner PTY `TIOCSWINSZ` dimensions `(W - 2 * margin_x - 2) x ((H - 1) - 2 * margin_y - 2)`. Falls back to full `W x (H - 1)` when `W < 24` or `H < 10`.
- **Bottom-right notification toast cards (`TUI-NTF-001`)**: up to 3 stacked compact cards anchored directly above row `H - 1` with a 1-column right margin, max width `min(48, W - 4)` columns, suppressed when `W < 40` or `H < 8`, hidden when `MENU`/`DIALOG`/`.recreating` is open. Blocked/diagnostic cards use `#f87171` border with 6-second auto-dismiss and `x<N>` host deduplication; open approval cards use `#fbbf24` border and persist until resolved or `[a]` is opened. Left-clicking a visible toast card opens `[a]` directly.
- **Status bar (`TUI-BAR-001`)**: row `H - 1` (fixed 1 row). Records exact rendered column hitboxes for `▲ N apr` and `✕ N unread`; left-clicking either hitbox from `AGENT`, `VM`, or `MENU` opens `[a]` directly (`TUI-BAR-001.I5`).
- **Host action menu (`TUI-NAV-001.I6`)**: `which-key`-style floating/bottom panel directly above row `H - 1` with rounded Unicode border (`╭─╮│╰─╯`, zero ASCII dashed borders), `#facc15` header title (`Perithek`) + shortcut badge, clean 2-column `key  →  label` layout for `W >= 72` (1-column fallback when `W < 72`), semantic colored badges (green `✓ 0` or omitted when zero, amber/red only when `> 0`), and a centered bottom footer (`esc  close  ·  Alt+I  vm`).
```text
╭─ Perithek ──────────────────────────────────────────────────────── Alt+M ─╮
│                                                                           │
│   a  →  Approvals & Notifs   ▲ 2 apr   ✓ 0 unread      s  →  Secrets      │
│   n  →  Network Policy       ✕ 22 blocked              f  →  Folders      │
│                                                                           │
│                      esc  close   ·   Alt+I  vm                           │
╰───────────────────────────────────────────────────────────────────────────╯
```
- **Modal dialogs**: centered inside rows `0 .. H - 2`, border `#22d3ee` (or `#f87171` for destructive confirmation), with uniform padding, header/footer alignment, and clipped columns across `[a]`, `[n]`, `[s]`, `[f]`.
- **Minimum size guard**: when `H < 2` or `W < 10`, pause PTY draws and display a minimal size notice.

### Visual Layout — Floating VM Window & Bottom-Right Toast Cards
```text
┌─ Agent PTY visible behind margins ──────────────────────────────────────────┐
│  (live agent viewport rendered underneath)                                  │
│      ╭─[ VM · claude-perithek ]────────────────────────── Alt+I agent ─╮    │
│      │ agent@claude-perithek:/workspace$ ls                            │    │
│      │ src/  tests/  build.zig  sbxenv.yaml                            │    │
│      │ agent@claude-perithek:/workspace$ _                             │    │
│      ╰─────────────────────────────────────────────────────────────────╯    │
│                                  ╭─ ✕ Blocked ──────────────────────────╮   │
│                                  │ registry.npmjs.org blocked x3        │   │
│                                  │ Click or Alt+M a to inspect          │   │
│                                  ╰──────────────────────────────────────╯   │
└─────────────────────────────────────────────────────────────────────────────┘
[  VM   ] claude-perithek │ claude │ tpl:zig.yaml  ▲ 1 apr │ ✕ 3 unread │ Alt+M menu
                                                   └─click─┘ └──click───┘
```

## 3. Status Bar Anatomy (Row `H - 1`, `TUI-BAR-001`)

### Standard Width (`W >= 80`)
Shortcut hints display the configured `host shortcut` and `guest shortcut` dynamically (defaults `Alt+M` and `Alt+I`; the split shortcut defaults to `Alt+H`). When `sandboxd` is unreachable (`SBX-EVT-001.E2`), an `OFFLINE` badge renders in danger red before the approval/unread counters.
When terminal width allows and a live VM telemetry sample is available (`TUI-BAR-001.I6`), perithek displays compact VM CPU & memory usage (`CPU 18% · MEM 1.2/8.0G`, tinted warning at >= 80% and danger at >= 95%); if the terminal is not wide enough, CPU/MEM hides automatically without crowding counters or wrapping:
```text
[ AGENT ] claude-perithek │ claude │ tpl:zig.yaml   CPU 18% · MEM 1.2/8.0G │ ▲ 2 apr │ ✕ 5 unread │ Alt+M menu · Alt+I vm
```
Responsive drop order as width shrinks: (1) shortcut hints, (2) VM CPU/MEM metrics, (3) template label, (4) agent name, (5) sandbox name ellipsis truncation — always preserving focus badge, `OFFLINE` indicator, and approval/unread counters.
In `VM` focus mode (when `open_approvals == 0` / `unread_count == 0`, zero counters render in `#4ade80` with `✓` instead of red `✕` / amber `▲`):
```text
[  VM   ] claude-perithek │ claude │ tpl:zig.yaml        ✓ 0 apr │ ✓ 0 unread │ Alt+M menu · Alt+I agent
```

### Narrow Width (`W < 80`)
Priority order (`TUI-BAR-001.E1`): keep focus badge, offline indicator (`OFFLINE` when `sandboxd` is unreachable), approval count, and unread counter visible; hide agent name, template label, and shortcut hints; truncate sandbox name with an ellipsis (`…`).
```text
[ AGENT ] claude-peri…                                                 ▲ 2 apr │ ✕ 5
```

## 4. Color Themes, System Light/Dark Mode & Panel Elevation (`TUI-THM-001`)

Perithek renders every panel through an active `Theme` palette (`src/tui/tokens.zig`) rather than fixed dark-only RGB constants.
- **Default (`"theme": "auto"` in `config.json`)**: follows the host terminal / system light or dark appearance via terminal **Mode 2031** (`libvaxis` `color_scheme` event), **OSC 11** background luminance query, or `COLORFGBG` fallback (defaulting deterministically to `"dark"` if none reply). Live OS light↔dark switches update the palette immediately.
- **Built-in presets**: `"auto"`, `"dark"`, `"light"`, `"catppuccin-mocha"`, `"catppuccin-latte"`, `"tokyo-night"`, `"gruvbox-dark"`, `"gruvbox-light"`, `"nord"`, `"high-contrast-dark"`, `"high-contrast-light"`.
- **Distinct Surface Elevation & Panel Borders** (prevents panels from blending into each other):
  - `surface_base`: floating VM backdrop / lowest layer
  - `surface_panel`: modal dialog interior (distinct luminance step from `surface_base` and `surface_bar`)
  - `surface_elevated`: host action menu dock & toast cards (distinct luminance step above `surface_panel`)
  - `surface_bar`: status bar row `H - 1`
  - `surface_selection`: active highlighted list row (clearly visible selection bar across full row width)
  - High-contrast distinct borders: `border_vm` (purple/violet), `border_menu` (amber/gold), `border_dialog` (cyan/teal), `border_danger` (red), `border_subtle` (clearly visible divider inside split views & tabs).
- **Interactive `[t]` Theme Picker (`Alt+M -> t`)**: live-previews themes as the host-user navigates (`j`/`k`/`Up`/`Down`/`PageUp`/`PageDown`), persists `"theme"` atomically to `config.json` on `Enter`, and reverts on `Esc` with zero disk writes.

### Reference Dark & Light Base Palettes

| Semantic Token | Built-in `dark` | Built-in `light` | Usage |
|---|---|---|---|
| `surface_base` | `#0f1320` | `#eef2f6` | Floating VM interior backdrop |
| `surface_panel` | `#182033` | `#ffffff` | Modal dialogs (`a`, `n`, `s`, `f`, `e`, `k`, `t`) |
| `surface_elevated` | `#222c44` | `#e2e8f0` | Host action menu dock & toast cards |
| `surface_bar` | `#111827` | `#cbd5e1` | Bottom status bar (row `H - 1`) |
| `surface_selection` | `#2b3b5e` | `#dbeafe` | Active highlighted row background |
| `border_vm` | `#c084fc` | `#7c3aed` | Floating VM panel border |
| `border_menu` | `#facc15` | `#b45309` | Host action menu border & title |
| `border_dialog` | `#38bdf8` | `#0284c7` | Standard modal dialog border |
| `border_subtle` | `#475569` | `#94a3b8` | Inner split dividers & inactive tabs |
| `text_primary` / `text_secondary` | `#f1f5f9` / `#94a3b8` | `#0f172a` / `#475569` | Primary labels & metadata |
| `success` / `success_bg` | `#4ade80` / `#14532d` | `#15803d` / `#dcfce7` | Allowed hosts, RW badges, confirmations |
| `danger` / `danger_bg` | `#f87171` / `#4c1d24` | `#b91c1c` / `#fee2e2` | Blocked hosts, `(blocked xN)`, destructive confirms |
| `warning` / `warning_bg` | `#fbbf24` / `#453214` | `#b45309` / `#fef3c7` | Open approvals, dirty markers, cautions |
| `AGENT` badge (`fg` / `bg`) | `#08121f` / `#38bdf8` | `#ffffff` / `#0284c7` | Active focus on agent PTY |
| `VM` badge (`fg` / `bg`) | `#19082b` / `#c084fc` | `#ffffff` / `#7c3aed` | Active focus on lazy VM console PTY |
| `MENU` badge (`fg` / `bg`) | `#1f1603` / `#facc15` | `#ffffff` / `#b45309` | Active focus on host action menu |
| `DIALOG` badge (`fg` / `bg`) | `#062127` / `#22d3ee` | `#ffffff` / `#0e7490` | Active focus on modal dialogs |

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
| `AGENT` | Configured `guest shortcut` (`Alt+I`) | Spawn lazy VM PTY if absent -> `VM` |
| `VM` | Configured `guest shortcut` or shell exit | Preserve agent context -> `AGENT` |
| `MENU` or `DIALOG` | VM shell exits in background | Keep overlay open; update return target to `AGENT` (`TRM-PTY-002.I5`) |
| `AGENT` or `VM` | Configured `host shortcut` (`Alt+M`) | Remember previous PTY -> `MENU` |
| `MENU` | `a` / `n` / `s` / `f` | Open modal dialog -> `DIALOG` |
| `MENU` | `Esc` or configured `host shortcut` (`Alt+M`) | Close menu -> previously active PTY (`AGENT` or `VM`) |
| `DIALOG` (sub-form / confirm) | `Esc` | Cancel nested sub-form/confirmation -> parent modal dialog |
| `DIALOG` (top-level) | `Esc` | Close dialog -> previously active PTY (`AGENT` or `VM`) |
| `DIALOG` (recreating) | `Esc` / shortcuts | Disabled during steps 1..6 (`FLD-REC-001.I5`); finishes -> `AGENT` or fails -> recovery error modal |
| `DIALOG` (recovery error) | `Esc` | Disabled (`FLD-REC-001.E2`); accepts only `Retry` (`r`) or `Exit` (`q`) |
| `DIALOG` (any) | Configured `host` or `guest` shortcut | Ignored (no PTY switch, no menu open, no stray text) |
| `MENU` or `DIALOG` | Mouse events / bracketed paste | Consumed by overlay; zero bytes forwarded to either PTY (`TUI-NAV-002.I4`, `I5`) |
