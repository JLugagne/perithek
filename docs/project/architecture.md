---
watches:
  - "src/**"
  - "tests/**"
ignore:
  - "**/testdata/**"
hash_mode: surface
code_hash: sha256:fab99a24c4b0e2286ca72552d56c1d97ce63a878ab949546904c78a90b9ffc04
---

# Perithek — Domain Architecture & Module Wiring

Perithek organizes production code into 8 domain modules under `src/` whose import boundaries are enforced mechanically at compile time by `build.zig`.

## Domain Modules

| Module | Root File | Allowed Internal Imports | Spec Domain |
| --- | --- | --- | --- |
| `security` | `src/security/mod.zig` | none | `SEC-INP-001`, `SEC-DSP-001`, `SEC-MEM-001`, `SEC-AUT-001` |
| `config` | `src/config/mod.zig` | `security` | `CFG-HST-001` |
| `sandbox` | `src/sandbox/mod.zig` | `security`, `config` | `SBX-NAM-001`, `SBX-BCK-001`, `SBX-EVT-001`, `SBX-IN-001` |
| `terminal` | `src/terminal/mod.zig` | `security`, `config`, `sandbox` (+ `ghostty-vt`, `vaxis`, libc) | `TRM-PTY-001..002`, `TRM-RND-001`, `TRM-CLI-001..002` |
| `tui` | `src/tui/mod.zig` | `security`, `config`, `sandbox`, `terminal` (+ `vaxis`) | `TUI-NAV-001..002`, `TUI-IN-001`, `TUI-BAR-001`, `TUI-OSC-001` |
| `folders` | `src/folders/mod.zig` | `security`, `config`, `sandbox`, `terminal`, `tui` (+ `vaxis`, `libyaml`, libc) | `FLD-STR-001`, `FLD-TPL-001`, `FLD-REC-001` |
| `network` | `src/network/mod.zig` | `security`, `config`, `sandbox`, `tui` (+ `vaxis`) | `NET-APR-001`, `NET-NTF-001`, `NET-POL-001` |
| `secrets` | `src/secrets/mod.zig` | `security`, `sandbox`, `folders`, `tui` (+ `vaxis`) | `CRT-MGT-001` |

## Implemented Module Files

- `security` (`src/security/mod.zig`):
  - `src/security/input.zig` — hostname, service, sandbox name, host/mount/target path, executable, daemon/approval/option/policy ID, and direct-argv validators (rejects shells).
  - `src/security/display.zig` — UI text and window-title sanitization, OSC 2 title builder, and raw VT passthrough marker.
  - `src/security/secret_buf.zig` — fixed-capacity zeroing `SecretBuffer`, safe-optimize check, generic failure messaging, leak detection, and redaction.
  - `src/security/authz.zig` — origin-based user action authorization, CLI privilege checks, daemon/agent event ingest state, and modal focus state.
- `config` (`src/config/mod.zig`):
  - `src/config/config.zig` — XDG config/templates path resolution and `HostConfig` defaults/parsing/loading including optional `"agents"` wrapper list with strict shell-safe validation (`isValidShellWrapperAgent`, `CFG-HST-001`).
  - `src/config/shortcut.zig` — keyboard chord parsing, equality, and canonical formatting.
- `sandbox` (`src/sandbox/mod.zig`):
  - `src/sandbox/naming.zig` — sandbox name validation, derivation, and resolution.
  - `src/sandbox/backend.zig` — `SbxBackend` vtable contract, DTOs (`Event` includes optional `count`), and sanitized `BackendError` / `Outcome` types.
  - `src/sandbox/cli_adapter.zig` — `CliSbxBackend` direct-argv adapter with pluggable `Runner` and secret stdin support.
  - `src/sandbox/fake_backend.zig` — `FakeSbxBackend` fixture-backed in-memory test double recording calls and arguments.
  - `src/sandbox/json_parsers.zig` — strict parsers for `ls`, `policy log`, `policy ls`, `approval ls`, `secret ls`, and `sbx v0.54.1` NDJSON events (`data.reason` fallback, `data.count`).
  - `src/sandbox/ring_queue.zig` — 256-entry `RingQueue`/`SharedQueue` preserving `approval.*` and `policy.approval.*` families on overflow.
  - `src/sandbox/resync.zig` — CoW/RC `ResyncState` (`ApprovalsBox`/`NetworkLogBox`/`BaselinesBox`), zero-alloc `normalizeBaselineHost`, `data.count` reconciliation (`applyLiveBlockedCount`), `Snapshot` fetch, backoff, and offline cause tracking.
  - `src/sandbox/events.zig` — dedicated-thread `EventWorker` (`SBX-IN-001`), 64 KiB `LineFramer`, `sbx v0.54.1` `known_event_types` (`policy.network`, `policy.approval`, `sandbox.ports`, `sync`, etc.), per-stream `sync_completed` reset, and reconnect/resync loop.
- `terminal` (`src/terminal/mod.zig`, links libc, imports `ghostty-vt` and `vaxis`):
  - `src/terminal/pty.zig` — `PtyHandle` POSIX PTY spawn/resize/reap/terminate, fake test handles, output queue, and reply buffer.
  - `src/terminal/manager.zig` — `Manager` lifecycle for agent/VM PTYs, `Spawner`/`HostTerminal`/`Hooks` seams, focus/overlay/scroll state, and direct-argv builders.
  - `src/terminal/vt.zig` — `VtState` wrapping `ghostty-vt` (`Terminal`, `TerminalStream`, `RenderState`) with scrollback, sync-output hold, paste/mouse encoding, and reply sink.
  - `src/terminal/viewport.zig` — `Viewport` rendering `VtState` into a `vaxis` `Screen`/`Window` with minimum-size pause guard and reserved status row.
  - `src/terminal/shell_init.zig` — `bash`/`zsh`/`fish` shell init with dynamic wrappers from `config.agents` (`initScriptAlloc`, `TRM-CLI-002`) and completion generators.
  - `src/terminal/cli.zig` — `perithek run [-a|--agent <agent>]` open-ended CLI parser (`TRM-CLI-001`), `--folder` mount resolution, `0o600` temp overlay YAML (`TRM-CLI-001.I7`), `EnvStore`/`TemplatePicker`/`SessionRunner` vtables, `InitHooks`/`runFromInitWithHooks`, `TerminalSession`, `SignalGuard`, and `runCli`.
- `tui` (`src/tui/mod.zig`, imports `vaxis`):
  - `src/tui/tokens.zig` — unified 24-bit truecolor `Rgb` palette tokens.
  - `src/tui/focus.zig` — `FocusMachine` (`agent`/`vm`/`menu`/`dialog`), dialog layers, recreation state, and key decisions.
  - `src/tui/menu.zig` — `MenuModel` host action menu dock, counts, and `computeChromeLayout`.
  - `src/tui/router.zig` — bounded streaming `Router` (`TUI-IN-001`), `TerminalPort`/`OverlaySink` seams, `encodeKey`/`matchChord`, and 64 KiB partial-sequence cap.
  - `src/tui/status_bar.zig` — UTF-8/wide-column `StatusBarState`, `renderRow`, and `StatusBarRenderer`.
  - `src/tui/osc2.zig` — lazy `Osc2Controller` window title, unread reset, and `BEL` gating (`TUI-OSC-001`).
  - `src/tui/session.zig` — live interactive session loop, bounded `ExitTail` diagnostics, `DialogHost`/`DialogProvider` seam, `OverlayState`, `runner()`, and `runnerWithProvider()` returning `terminal.cli.SessionRunner`.
- `folders` (`src/folders/mod.zig`, links libc, imports `vaxis` and `yaml_c`/`libyaml`):
  - `src/folders/yaml_codec.zig` — `libyaml` AST codec hardened against duplicate keys, multi-doc streams, and alias bombs; enforces `writableEnvFiles: false` and template header comments (`FLD-STR-001`).
  - `src/folders/store.zig` — atomic temp/fsync/rename host store with fault-injection `Hooks`, `canonicalizeRequestMounts`, and `envStore()` implementing `terminal.cli.EnvStore`.
  - `src/folders/templates.zig` — alphabetical template discovery (`templates_dir`, home default, minimal blank) and `materialize` (`override`/`copy`, `FLD-TPL-001`).
  - `src/folders/template_dialog.zig` — `vaxis` two-pane startup template selection dialog (`Dialog`) and `picker()` implementing `terminal.cli.TemplatePicker`.
- `network` (`src/network/mod.zig`, imports `vaxis`):
  - `src/network/approvals.zig` — `ApprovalStore`/`ApprovalItem`, grant/dismiss option helpers, backend and event-worker sync, and counter updates (`NET-APR-001`).
  - `src/network/notifications.zig` — bounded `NotificationFeed` with blocked-host deduplication, diagnostic entries, and selection/ack (`NET-NTF-001`).
  - `src/network/notifs_dialog.zig` — `NotifsDialog`, `AllowHostCallback`, and `vaxis` `NotifsDialogRenderer` for approvals and notification feed.
  - `src/network/policy.zig` — `RuleScope` classification, outer-deny shadowing, allow/deny/remove host actions, and conflict resolution (`NET-POL-001`).
  - `src/network/network_dialog.zig` — `NetworkDialog` (connections/rules/approvals, filter, sub-form/confirm layers), `vaxis` `NetworkDialogRenderer`, and `SessionDialogs` implementing `tui.session.DialogProvider`.

## Composition Root & Integration Tests

- `src/main.zig` is the sole composition root wiring all 8 domain modules into `perithek`; `main(init: std.process.Init) u8` dispatches CLI (`TRM-IN-001`, `TRM-IN-002`) via `terminal.cli.runFromInitWithHooks` with `folders.store.envStore()`, `folders.template_dialog.picker()`, and `tui.session.runnerWithProvider(&provider)` backed by `network.network_dialog.SessionDialogs` (`NET-IN-001`).
- `build.zig` and `build.zig.zon` pin `ghostty` (`vt-1.1.0`, `ghostty-vt` + `uucode`), `vaxis` (`v0.6.0` sharing Ghostty's `uucode`), and `libyaml` (`0.2.5`, `TDR-0003`) compiled via `buildLibyaml` + `b.addTranslateC` (`yaml_c`, no C stubs) and attached to `folders`.
- `tests/integration.zig` wires cross-domain integration tests across all 7 `tropis` ingress points.
- `testdata/sbx/help/`, `testdata/sbx/json/` (including `sbx v0.54.1` `events.json` and `real_v054_{policy_ls,policy_log,approval_ls}.json`), and `testdata/sbxenv/` (`minimal.yaml`, `full.yaml`, `malformed.yaml`) back `ADR-0002`, `SBX-BCK-001`, `SBX-EVT-001`, `FLD-STR-001`, and `NET-APR-001`.

## Shared Test Primitives (Test-Only)

- `src/testutil/prop.zig` is wired as the `testutil` module exclusively on `b.addTest` targets in `build.zig` (never linked into `perithek`) and provides `forAll` (deterministic `-Dprop-iters=<N>` PRNG) and `randomAdversarialString`.

## Non-Obvious Gotchas

- Never invoke `/bin/sh` or `sh -c` from `src/` (`ADR-0002`, `SEC-INP-001`); the only allowed `"/bin/sh"` reference is the VM shell fallback argument inside `src/terminal/` (`TRM-PTY-002`).
- Every unit test must allocate with `std.testing.allocator` (`TDR-0004`, `SEC-MEM-001`); `scripts/lint-zig.sh` rejects `page_allocator`, `c_allocator`, and `GeneralPurposeAllocator` inside `test` blocks.
- Release builds must use `.ReleaseSafe` only (`zig build release`); `ReleaseFast` and `ReleaseSmall` are rejected at build time.
