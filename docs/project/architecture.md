---
watches:
  - "src/**"
  - "tests/**"
ignore:
  - "**/testdata/**"
hash_mode: surface
code_hash: sha256:a6ac36a07c1131ec32335fa156c4e8a8e420323d01f39ab755acb5b75e9b3c6f
---

# Perithek — Domain Architecture & Module Wiring

Perithek organizes production code into 8 domain modules under `src/` whose import boundaries are enforced mechanically at compile time by `build.zig`.

## Domain Modules

| Module | Root File | Allowed Internal Imports | Spec Domain |
| --- | --- | --- | --- |
| `security` | `src/security/mod.zig` | none | `SEC-INP-001`, `SEC-DSP-001`, `SEC-MEM-001`, `SEC-AUT-001` |
| `config` | `src/config/mod.zig` | `security` | `CFG-HST-001` |
| `sandbox` | `src/sandbox/mod.zig` | `security`, `config` | `SBX-NAM-001`, `SBX-BCK-001`, `SBX-EVT-001`, `SBX-IN-001` |
| `terminal` | `src/terminal/mod.zig` | `security`, `config`, `sandbox` (+ `ghostty-vt`, `vaxis`, libc) | `TRM-PTY-001..002`, `TRM-RND-001`, `TRM-CLI-001..004` |
| `tui` | `src/tui/mod.zig` | `security`, `config`, `sandbox`, `terminal` (+ `vaxis`) | `TUI-NAV-001..002`, `TUI-IN-001`, `TUI-BAR-001`, `TUI-OSC-001`, `TUI-THM-001` |
| `skills` | `src/skills/mod.zig` | `security`, `sandbox`, `tui` (+ `vaxis`) | `SKL-MGT-001`, `SKL-IN-001` |
| `folders` | `src/folders/mod.zig` | `security`, `config`, `sandbox`, `terminal`, `tui`, `skills` (+ `vaxis`, `libyaml`, libc) | `FLD-STR-001`, `FLD-TPL-001`, `FLD-POL-001`, `FLD-REC-001`, `FLD-EDT-001` |
| `network` | `src/network/mod.zig` | `security`, `config`, `sandbox`, `tui` (+ `vaxis`) | `NET-APR-001`, `NET-NTF-001`, `NET-POL-001` |
| `secrets` | `src/secrets/mod.zig` | `security`, `sandbox`, `folders`, `tui` (+ `vaxis`) | `CRT-MGT-001` |

## Implemented Module Files

- `security` (`src/security/mod.zig`):
  - `src/security/input.zig` & `src/security/display.zig` — direct-argv/path/ID validators (rejecting shells), UI/title sanitization, OSC 2 builder, and raw VT passthrough marker.
  - `src/security/secret_buf.zig`, `src/security/authz.zig` & `src/security/log.zig` — fixed-capacity zeroing `SecretBuffer`, safe-optimize/redaction helpers, origin authz, CLI privilege checks, ingest & modal focus state, and sanitized non-fatal error logging.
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
  - `src/terminal/pty.zig` — `PtyHandle` POSIX PTY spawn/resize/reap/terminate, fake handles, output queue, dynamically sized reply buffer with backpressure-aware reply writes, and sanitized child fd/signal setup.
  - `src/terminal/manager.zig` — `Manager` agent/VM/split PTY lifecycle, FIFO `pending_split_events`, layout-aware split visibility/geometry rollback, `agentHasOutput`/`vmHasOutput`/`splitHasOutput`, initial `TIOCSWINSZ` resize on every lazy VM and split spawn, `Spawner`/`HostTerminal`/`Hooks`, recreation helpers (`closeVmForRecreation`, `detachAndReapAgentForRecreation`, `relaunchAgentForRecreation`, `shutdownForExit`), and `buildRecreationAgentArgv`.
  - `src/terminal/vt.zig`, `src/terminal/viewport.zig` & `src/terminal/splash.zig` — `VtState` (`ghostty-vt`) with dynamically sized pending replies and serialized allocation-safe state mutex, `Viewport` with floating VM (`FloatingVmRect`, `translateVmMouse`, `drawFloatingVmFrame`/`drawFloatingVmFrameWithSplash`), and `SplashRenderer` (`draw`/`drawVm`).
  - `src/terminal/shell_init.zig`, `src/terminal/cli.zig`, `src/terminal/cli_parse.zig`, `src/terminal/cli_env.zig`, `src/terminal/cli_runtime.zig` & `src/terminal/upgrade.zig` — `bash`/`zsh`/`fish` wrappers (`TRM-CLI-002`), `perithek run`/`upgrade` (`TRM-CLI-001`, `TRM-CLI-003`), bare-agent `-a` hint, SGR mouse (`?1000h`/`?1006h`) in `TerminalSession`, `0o600` overlay YAML, `EnvStore`/`TemplatePicker`/`SessionRunner`/`Fetcher`/`PureHttpFetcher`, `SignalGuard`, `runFromInitWithHooks`, and `runCli`; CLI tests live in `cli_parse_tests.zig`/`cli_runtime_tests.zig` with `cli_test_support.zig`.
- `tui` (`src/tui/mod.zig`, imports `vaxis`):
  - `src/tui/tokens.zig`, `src/tui/focus.zig` & `src/tui/menu.zig` — 24-bit `Rgb` tokens (`agent`/`vm`/`split`/`menu`/`dialog` badge tokens across all 10 themes), `FocusMachine` (`agent`/`vm`/`split`/`menu`/`dialog`, `toggleSplit`, directional `focusDirection` for `bottom`/`top`/`left`/`right`, `.agent`/`.vm`/`.split` overlay return targets), `which-key`-style `MenuModel` (`init`/`deinit`, `Context`/`setContext`, `menuRows`, grapheme `Cell`, 8-item 4×2 `[a]`/`[n]`/`[s]`/`[f]`/`[e]`/`[k]`/`[t]`/`[c]` Settings grid), and `computeChromeLayout`.
  - `src/tui/router.zig`, `src/tui/router_types.zig` & `src/tui/selection.zig` — bounded streaming `Router` (`TUI-IN-001`), `TerminalPort`/`OverlaySink` (incl. `hostHitTest` click-to-approvals dispatch, `toggleSplit`/`splitVisible`), arrow-chord `matchChord`, live `updateSettings` shortcut/split-edge updates, host/guest/split/directional focus interception with Settings shortcut-recording passthrough, Shift+Tab (`CSI Z`/`vaxis` Tab+Shift) modal forwarding, 64 KiB partial-sequence cap, and mouse-drag text selection state (`TextSelection`, reverse-video highlight, rendered-screen text extraction with OSC 52 clipboard copy in the session loop, with host mouse modes `1000`/`1002`/`1003`/`1006`); tests live in `router_tests*.zig` with `router_test_support.zig`.
  - `src/tui/status_bar.zig`, `src/tui/toast.zig`, `src/tui/osc2.zig` & `src/tui/loader.zig` — `StatusBarRenderer` (`ColSpan`/`Hitboxes`, `hitTestApprovalsOrUnread`, green `✓ 0` counters, `SPLIT` badge, documented responsive drop order and dynamic `host menu · guest vm/agent · split` hints), bounded 3-card `ToastStack` (TTL, hitboxes, full-identity dedup with expiry-first insertion), lazy `Osc2Controller` (`TUI-OSC-001`, retryable pending title clear), and animated braille spinner + UTF-8-safe thread-safe `Progress`/`Display` loader primitives.
  - `src/tui/settings_dialog.zig` — interactive `[c] Settings` modal (`j`/`k`/arrows/`Tab`/`Shift+Tab`/`PageUp`/`PageDown`, split edge/size adjustment, chord recording with 7-way duplicate/syntax validation, live apply, atomic `config.saveSettings`, zero-write Esc revert, `.host_user_key` authz, active `Theme` rendering).
  - `src/tui/session.zig` — live session loop, `ExitTail`, `resolveLocalSbxenvPath`, `DialogHost` (`async_jobs`, `now_ms`, `dialog_busy`, `needs_redraw`), `DialogProvider` (`notice`/`tick`/`shutdown`), `OverlayState` (`toast_stack`, `bar_renderer`, `hostHitTest`, `recreation_base_generation`, built-in `theme_dialog` and `settings_dialog` with live Router/Manager/status-bar sync and Esc revert), layered `Viewport` split+floating rendering, selection highlight + OSC 52 clipboard flush, `VmStatsPoller` non-blocking periodic VM stats polling, and `runner()`/`runnerWithProvider()`.
- `folders` (`src/folders/mod.zig`, links libc, imports `vaxis` and `yaml_c`/`libyaml`):
  - `src/folders/yaml_codec.zig` — hardened `libyaml` AST codec (`CommandSecret`, `hasSecret`, `removeSecret`, `listCommandSecrets`), strict mount-key and template-filename validation, `SandboxOptions` incl. `gpu`/`display`, `writableEnvFiles: false`, and template header comments (`FLD-STR-001`).
  - `src/folders/store.zig` — atomic temp/fsync/rename store with fault-injection `Hooks`, `canonicalizeRequestMounts`/`canonicalizeRequestMountsForLocal` (relative mounts resolved against the local sbxenv directory), and `envStore()` implementing `terminal.cli.EnvStore`.
  - `src/folders/templates.zig` & `src/folders/template_dialog.zig` — alphabetical template discovery/`materialize` (`FLD-TPL-001`), startup picker implementing `terminal.cli.TemplatePicker` (CSI `Z`/Shift+Tab mode toggle), and `e` shortcut into the WYSIWYG editor.
  - `src/folders/recreate.zig` — 6-step hot recreation state machine (`Step`, `Context`, `State`, `runOneStep`, `run`, `writeLocalMounts`, `FLD-REC-001`).
  - `src/folders/folders_dialog.zig` — `FoldersDialog` (`root`/`add_form`/`confirm_recreate`/`recreating`/`recovery_error`, forward/retreat mount form fields), `FoldersDialogRenderer`, and `SessionFoldersDialog` (`[f]`, `FLD-IN-001`).
  - `src/folders/editor_model.zig` & `src/folders/editor_dialog.zig` — pure `EditorModel` live YAML preview + four-section WYSIWYG state machine (`FLD-EDT-001`), profile picker backed by `sbx policy profile ls` with manual-entry/unset fallback, read-only effective sbx network rule rows (`sbx: default|kit|global|org|sandbox`) merged after declarative/inherited policies, Tab/Shift+Tab section and sub-form cycling with directional selector cycling, Runtime sub-tabs via Left/Right/`h`/`l`/`[`/`]` with footer hint, native `vaxis` side-by-side renderer with template initialization view, unsaved guard, skills overlay, standalone `perithek edit [path]` (`runStandaloneEditor`, `envEditor()`), and `SessionEditorDialog` (`[e]`) routing creation changes through the confirmed `FLD-REC-001` recreation prompt (with `s` save-only for next launch) and sidecar-only edits through `FLD-POL-001` live policy sync.
- `network` (`src/network/mod.zig`, imports `vaxis`):
  - `src/network/approvals.zig` & `src/network/notifications.zig` — `ApprovalStore`/`ApprovalItem` (`NET-APR-001`, multi-select checklist, `approveBatch`/`dismissBatch`/`BatchOutcome`, `success()` feedback) and deduplicating `NotificationFeed` (`NET-NTF-001`).
  - `src/network/notifs_dialog.zig` & `src/network/policy.zig` — `NotifsDialog`/`NotifsDialogRenderer` (`Key.space`), `RuleScope`, `ruleBelongsToSandbox`/`ruleMatchesHost`/`isImplicitFallbackDeny`, outer-deny shadowing, and rule actions (`NET-POL-001`).
  - `src/network/network_dialog.zig`, `network_dialog_state.zig`, `network_dialog_renderer.zig` & `network_dialog_session.zig` — tabbed `NetworkDialog` state machine (`connections`/`rules`/`approvals` with forward/reverse Tab cycling, `Key.space` multi-select host checklist, live blocked-event connection upsert, `success()` feedback, `loading` display), `NetworkDialogRenderer` (`BadgeMatch`), and `SessionDialogs` (`[a]`/`[n]` with async background jobs, live loader, and worker epoch/generation synchronization so open dialogs refresh approvals and connection logs without reopening); tests live in `network_dialog_*_tests.zig` with `network_dialog_test_support.zig`.
- `secrets` (`src/secrets/mod.zig`, imports `vaxis`):
  - `src/secrets/manager.zig` — `Manager` sandbox-scoped static/command secret CRUD, refresh/command safety checks, local `sbxenv.yaml` persistence, sidecar/legacy effective-template resolution, and cached template+local command-declaration lookup used to classify real `sbx secret ls` entries that omit command metadata (`CRT-MGT-001`).
  - `src/secrets/dialog.zig` — `SecretsDialog` (`root`/`add_form`/`confirm_delete`/`confirm_overwrite`, zeroing `AddForm` with overflow-gated fields, forward/reverse field and explicit mode cycling, prefilled `e`/`Enter` edit form with locked service name, sanitized `success()`/`loading`), `SecretsDialogRenderer`, and `SessionSecretsDialog` (`[s]`, `CRT-IN-001`, async background jobs + live loader).
- `skills` (`src/skills/mod.zig`, imports `vaxis`):
  - `src/skills/manager.zig` — shared skills store mode, block/flow YAML mode/template parsing, validation, line-preserving bounded previews, and `SbxBackend` management facade (`SKL-MGT-001`).
  - `src/skills/dialog.zig` — `SkillsDialog` with forward/reverse Add-from-Git form cycling, overflow-gated inputs, refresh-error reporting, `SkillsDialogRenderer`, and `SessionSkillsDialog` (`[k]`, `SKL-IN-001`, async loader).

## Composition Root & Integration Tests

- `src/main.zig` is the sole composition root wiring all 8 domain modules into `perithek` with lazy host config loading (deferred until CLI dispatch needs it); `main(init: std.process.Init) u8` dispatches CLI (`TRM-IN-001`, `TRM-IN-002`, `TRM-IN-004`) via `terminal.cli.runFromInitWithHooks` with `folders.store.envStore()`, `folders.template_dialog.picker()`, `folders.editor_dialog.envEditor()`, a fresh-sandbox `PolicySyncer` backed by `folders.sidecar`, and `tui.session.runnerWithProvider(&provider)` backed by `CompositeDialogProvider` routing `[a]`/`[n]` (`network.network_dialog.SessionDialogs`, `NET-IN-001`), `[s]` (`secrets.dialog.SessionSecretsDialog`, `CRT-IN-001`), `[f]` (`folders.folders_dialog.SessionFoldersDialog`, `FLD-IN-001`), `[e]` (`folders.editor_dialog.SessionEditorDialog`, `FLD-EDT-001`), and `[k]` (`skills.dialog.SessionSkillsDialog`, `SKL-IN-001`), with `[t]` handled by the built-in `tui.theme_dialog` (`TUI-THM-001`).
- `build.zig` and `build.zig.zon` pin `ghostty` (`vt-1.1.0`, `ghostty-vt` + `uucode`), `vaxis` (`v0.6.0` sharing Ghostty's `uucode`), and `libyaml` (`0.2.5`, `TDR-0003`) compiled via `buildLibyaml` + `b.addTranslateC` (`yaml_c`, no C stubs) and attached to `folders`.
- `tests/integration.zig` wires cross-domain E2E tests across all 7 `tropis` ingress points (config/CLI, live events/network, secrets containment & hot recreation, non-host origin rejection, standalone editor, fresh policy sync, and `[e]`/`[k]`/`[t]`/`[c]` menu flows, `Alt+M`/`Alt+I`/`Alt+H` split/VM consoles, directional focus across all four split edges, and Settings live apply/atomic save/Esc revert).
- `testdata/sbx/help/`, `testdata/sbx/json/` (including `sbx v0.54.1` `events.json` and `real_v054_{policy_ls,policy_log,approval_ls,secret_ls}.json`), and `testdata/sbxenv/` (`minimal.yaml`, `full.yaml`, `malformed.yaml`) back `ADR-0002`, `SBX-BCK-001`, `SBX-EVT-001`, `FLD-STR-001`, `NET-APR-001`, and `CRT-MGT-001`.

## Shared Test Primitives (Test-Only)

- `src/testutil/prop.zig` is wired as the `testutil` module exclusively on `b.addTest` targets in `build.zig` (never linked into `perithek`) and provides `forAll` (deterministic `-Dprop-iters=<N>` PRNG) and `randomAdversarialString`.

## Non-Obvious Gotchas

- Never invoke `/bin/sh` or `sh -c` from `src/` (`ADR-0002`, `SEC-INP-001`); the only allowed `"/bin/sh"` reference is the VM shell fallback argument inside `src/terminal/` (`TRM-PTY-002`).
- Every unit test must allocate with `std.testing.allocator` (`TDR-0004`, `SEC-MEM-001`); `scripts/lint-zig.sh` rejects `page_allocator`, `c_allocator`, and `GeneralPurposeAllocator` inside `test` blocks.
- Release builds must use `.ReleaseSafe` only (`zig build release`); `ReleaseFast` and `ReleaseSmall` are rejected at build time.
