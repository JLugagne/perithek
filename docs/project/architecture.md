---
watches:
  - "src/**"
  - "tests/**"
ignore:
  - "**/testdata/**"
hash_mode: surface
code_hash: sha256:fae4df278d0256080291d49aa81c4dceeb70741c4ba2f2e30ec5617e5513f3f6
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
  - `src/security/input.zig` & `src/security/display.zig` — direct-argv/path/ID validators (rejecting shells), UI/title sanitization, OSC 2 builder, and raw VT passthrough marker.
  - `src/security/secret_buf.zig` & `src/security/authz.zig` — fixed-capacity zeroing `SecretBuffer`, safe-optimize/redaction helpers, origin authz, CLI privilege checks, ingest & modal focus state.
- `config` (`src/config/mod.zig`):
  - `src/config/config.zig` & `src/config/shortcut.zig` — XDG paths, `HostConfig` with shell-safe `"agents"` wrappers (`CFG-HST-001`), and chord parsing/formatting.
- `sandbox` (`src/sandbox/mod.zig`):
  - `src/sandbox/naming.zig` — sandbox name validation, derivation, and resolution.
  - `src/sandbox/backend.zig` — `SbxBackend` vtable contract (incl. optional `removeEnvironmentNamed`/`runEnvironmentNamed`), DTOs (`Event` optional `count`), and sanitized `BackendError`/`Outcome`.
  - `src/sandbox/cli_adapter.zig` — `CliSbxBackend` direct-argv adapter with pluggable `Runner`, secret stdin, and named `env rm`/`run`.
  - `src/sandbox/fake_backend.zig` — `FakeSbxBackend` fixture-backed test double recording calls, env names/paths, and injectable `rm` failures.
  - `src/sandbox/json_parsers.zig` — strict parsers for `ls`, `policy log`/`ls`, `approval ls`, `secret ls`, and `sbx v0.54.1` NDJSON events (`data.reason`, `data.count`).
  - `src/sandbox/ring_queue.zig` — 256-entry `RingQueue`/`SharedQueue` preserving `approval.*` and `policy.approval.*` families on overflow.
  - `src/sandbox/resync.zig` — CoW/RC `ResyncState` (`ApprovalsBox`/`NetworkLogBox`/`BaselinesBox`), `normalizeBaselineHost`, `applyLiveBlockedCount`, `Snapshot` fetch, backoff, and offline cause tracking.
  - `src/sandbox/events.zig` — dedicated-thread `EventWorker` (`SBX-IN-001`), 64 KiB `LineFramer`, `sbx v0.54.1` `known_event_types`, per-stream `sync_completed` reset, and reconnect/resync loop.
- `terminal` (`src/terminal/mod.zig`, links libc, imports `ghostty-vt` and `vaxis`):
  - `src/terminal/pty.zig` — `PtyHandle` POSIX PTY spawn/resize/reap/terminate, fake handles, output queue, and reply buffer.
  - `src/terminal/manager.zig` — `Manager` agent/VM PTY lifecycle, `Spawner`/`HostTerminal`/`Hooks` seams, recreation helpers (`closeVmForRecreation`, `detachAndReapAgentForRecreation`, `relaunchAgentForRecreation`, `shutdownForExit`), and argv builders (`buildRecreationAgentArgv`).
  - `src/terminal/vt.zig` & `src/terminal/viewport.zig` — `VtState` (`ghostty-vt`) with scrollback/sync-output/paste/mouse/replies, and `Viewport` rendering into `vaxis` `Screen`/`Window`.
  - `src/terminal/shell_init.zig` & `src/terminal/cli.zig` — `bash`/`zsh`/`fish` wrappers (`TRM-CLI-002`), `perithek run [-a|--agent]` parser (`TRM-CLI-001`), `0o600` temp overlay YAML, `EnvStore`/`TemplatePicker`/`SessionRunner` vtables, `runFromInitWithHooks`, `SignalGuard`, and `runCli`.
- `tui` (`src/tui/mod.zig`, imports `vaxis`):
  - `src/tui/tokens.zig`, `src/tui/focus.zig` & `src/tui/menu.zig` — 24-bit `Rgb` tokens, `FocusMachine` (`agent`/`vm`/`menu`/`dialog`), `MenuModel`, and `computeChromeLayout`.
  - `src/tui/router.zig` — bounded streaming `Router` (`TUI-IN-001`), `TerminalPort`/`OverlaySink`, `encodeKey`/`matchChord`, and 64 KiB partial-sequence cap.
  - `src/tui/status_bar.zig` & `src/tui/osc2.zig` — UTF-8/wide-column `StatusBarState`/`StatusBarRenderer` and lazy `Osc2Controller` (`TUI-OSC-001`).
  - `src/tui/session.zig` — live session loop, `ExitTail`, `resolveLocalSbxenvPath`, `DialogHost` (env/manager/exit metadata), `DialogProvider` (incl. `notice` & `tick`), `OverlayState`, `runner()`, and `runnerWithProvider()`.
- `folders` (`src/folders/mod.zig`, links libc, imports `vaxis` and `yaml_c`/`libyaml`):
  - `src/folders/yaml_codec.zig` — hardened `libyaml` AST codec (`CommandSecret`, `hasSecret`, `removeSecret`, `listCommandSecrets`), `writableEnvFiles: false`, and template header comments (`FLD-STR-001`).
  - `src/folders/store.zig` — atomic temp/fsync/rename store with fault-injection `Hooks`, `canonicalizeRequestMounts`, and `envStore()` implementing `terminal.cli.EnvStore`.
  - `src/folders/templates.zig` & `src/folders/template_dialog.zig` — alphabetical template discovery/`materialize` (`FLD-TPL-001`) and `vaxis` startup picker implementing `terminal.cli.TemplatePicker`.
  - `src/folders/recreate.zig` — 6-step hot recreation state machine (`Step`, `Context`, `State`, `runOneStep`, `run`, `writeLocalMounts`, `FLD-REC-001`).
  - `src/folders/folders_dialog.zig` — `FoldersDialog` (`root`/`add_form`/`confirm_recreate`/`recreating`/`recovery_error`), `FoldersDialogRenderer`, and `SessionFoldersDialog` (`[f]`, `FLD-IN-001`).
- `network` (`src/network/mod.zig`, imports `vaxis`):
  - `src/network/approvals.zig` & `src/network/notifications.zig` — `ApprovalStore`/`ApprovalItem` (`NET-APR-001`) and deduplicating `NotificationFeed` (`NET-NTF-001`).
  - `src/network/notifs_dialog.zig` & `src/network/policy.zig` — `NotifsDialog`/`NotifsDialogRenderer` and `RuleScope`/outer-deny shadowing/rule actions (`NET-POL-001`).
  - `src/network/network_dialog.zig` — `NetworkDialog` (`[a]`/`[n]`), `NetworkDialogRenderer`, and `SessionDialogs` implementing `tui.session.DialogProvider`.
- `secrets` (`src/secrets/mod.zig`, imports `vaxis`):
  - `src/secrets/manager.zig` — `Manager` sandbox-scoped static/command secret CRUD, refresh/command safety checks, and local `sbxenv.yaml` persistence (`CRT-MGT-001`).
  - `src/secrets/dialog.zig` — `SecretsDialog` (`root`/`add_form`/`confirm_delete`/`confirm_overwrite`, zeroing `AddForm`), `SecretsDialogRenderer`, and `SessionSecretsDialog` (`[s]`, `CRT-IN-001`).

## Composition Root & Integration Tests

- `src/main.zig` is the sole composition root wiring all 8 domain modules into `perithek`; `main(init: std.process.Init) u8` dispatches CLI (`TRM-IN-001`, `TRM-IN-002`) via `terminal.cli.runFromInitWithHooks` with `folders.store.envStore()`, `folders.template_dialog.picker()`, and `tui.session.runnerWithProvider(&provider)` backed by `CompositeDialogProvider` routing `[a]`/`[n]` (`network.network_dialog.SessionDialogs`, `NET-IN-001`), `[s]` (`secrets.dialog.SessionSecretsDialog`, `CRT-IN-001`), and `[f]` (`folders.folders_dialog.SessionFoldersDialog`, `FLD-IN-001`).
- `build.zig` and `build.zig.zon` pin `ghostty` (`vt-1.1.0`, `ghostty-vt` + `uucode`), `vaxis` (`v0.6.0` sharing Ghostty's `uucode`), and `libyaml` (`0.2.5`, `TDR-0003`) compiled via `buildLibyaml` + `b.addTranslateC` (`yaml_c`, no C stubs) and attached to `folders`.
- `tests/integration.zig` wires cross-domain E2E tests across all 7 `tropis` ingress points (config/CLI, live events/network, secrets containment & hot recreation, non-host origin rejection).
- `testdata/sbx/help/`, `testdata/sbx/json/` (including `sbx v0.54.1` `events.json` and `real_v054_{policy_ls,policy_log,approval_ls,secret_ls}.json`), and `testdata/sbxenv/` (`minimal.yaml`, `full.yaml`, `malformed.yaml`) back `ADR-0002`, `SBX-BCK-001`, `SBX-EVT-001`, `FLD-STR-001`, `NET-APR-001`, and `CRT-MGT-001`.

## Shared Test Primitives (Test-Only)

- `src/testutil/prop.zig` is wired as the `testutil` module exclusively on `b.addTest` targets in `build.zig` (never linked into `perithek`) and provides `forAll` (deterministic `-Dprop-iters=<N>` PRNG) and `randomAdversarialString`.

## Non-Obvious Gotchas

- Never invoke `/bin/sh` or `sh -c` from `src/` (`ADR-0002`, `SEC-INP-001`); the only allowed `"/bin/sh"` reference is the VM shell fallback argument inside `src/terminal/` (`TRM-PTY-002`).
- Every unit test must allocate with `std.testing.allocator` (`TDR-0004`, `SEC-MEM-001`); `scripts/lint-zig.sh` rejects `page_allocator`, `c_allocator`, and `GeneralPurposeAllocator` inside `test` blocks.
- Release builds must use `.ReleaseSafe` only (`zig build release`); `ReleaseFast` and `ReleaseSmall` are rejected at build time.
