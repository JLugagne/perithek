# Host Action Menu and Modal Dialogs

## 0. Startup Template Selection Dialog (`FLD-TPL-001`)
Displayed only when no `./sbxenv.yaml` exists in the project directory at launch (skipped automatically on subsequent launches):
- **Left list**:
  - Regular `*.yaml` and `*.yml` files (and symlinks to regular files) in `$XDG_CONFIG_HOME/perithek/templates/` (configurable via `templates_dir`), sorted alphabetically.
  - `~/.sbxenv.yaml` (when present on host; copy mode only).
  - `Minimal blank` (standalone creation only).
- **Right pane**: read-only YAML preview of the highlighted item.
- **Modes**:
  - **Override (inherit — default for templates directory files)**: writes clean `./sbxenv.yaml` atomically (`schemaVersion: "1"`, `name` from `--name` or derived `<agent>-<workdir_basename>`, `agent`, `workspace: .`, `sandboxOptions.writableEnvFiles: false`) and stores `template: "<filename>"` in `./.perithek.yaml` (while keeping read-only compatibility for legacy `# perithek-template:` headers); passes `<templates_dir>/<filename> ./sbxenv.yaml` to every `sbx env` command (native deep-merge, skips `~/.sbxenv.yaml`).
  - **Copy (standalone)**: copies the template (or `~/.sbxenv.yaml`) directly into `./sbxenv.yaml` with `schemaVersion: "1"`, `name` (from `--name` or derived `<agent>-<workdir_basename>`), `agent`, `workspace: .`, and `sandboxOptions.writableEnvFiles: false`, omitting `template` from `./.perithek.yaml`.
- **Keys**: `Up`/`Down` or `j`/`k` navigate, `Tab` toggles override/copy (when applicable), `a` edits or cycles the agent name (any valid identifier such as `claude`, `opencode`, `vibe`, `pi`) when `perithek run` omitted `-a`/`--agent` and the highlighted source omits `agent:`, `e` opens the highlighted template in the WYSIWYG `sbxenv.yaml` editor (`sbxenv-editor.md`) before launch, `Enter` writes `./sbxenv.yaml` and launches, `Esc` exits cleanly with code `0` and zero disk writes.

## 1. Host Action Menu (`TUI-NAV-001`)
Compact bottom dock above the status bar opened by the configured `host shortcut` (default `Alt+M`):
- `[a] Approvals & Notifs` (open approvals + unread badge)
- `[n] Network` (blocked host count badge)
- `[s] Secrets` (sandbox secret count badge)
- `[f] Folders (sbxenv.yaml)` (workspace mount count badge)
- `[e] Edit sbxenv.yaml` (opens side-by-side WYSIWYG editor; see `sbxenv-editor.md`)
- `[k] Skills Store` (installed skills count badge; see `sbxenv-editor.md`)
- `[t] Theme` (active color theme badge, live preview & atomic save; `TUI-THM-001`)
- `[Esc] Close`

**Universal fast scrolling & reverse Tab (`TUI-NAV-001.I7`, `I8`)**: every scrollable modal dialog (`a`, `n`, `s`, `f`, `e`, `k`, `t`, `c`, and Startup Template Picker) handles `PageUp` and `PageDown` to jump selection and scroll offset by one visible page (`max(1, visible_rows - 1)`), and every `Tab` interaction (tabs, sections, modes, and multi-field forms) cycles in reverse on **`Shift+Tab`** (both CSI `Z` backtab and `vaxis` `Tab` + `Shift`).

## 2. Notifications and Approvals Dialog (`a`, `NET-NTF-001`, `NET-APR-001`)
- `Tab` switches focus between the pinned approvals list (top) and the notification feed (bottom).
- **Pinned approvals section (top)**: open requests and offered options from `sbx policy approval ls --no-input --json`, outside ring-buffer eviction, with multi-select checklist markers (`[x]` / `[ ]`). While the dialog stays open, pinned approvals update live from the background event worker snapshot whenever the worker approval epoch changes (new approvals, external resolutions, and blocked-event approval refreshes) without reopening the dialog.
  - Keys: `j`/`k` or `Up`/`Down` select, `Space` toggles `[x]`/`[ ]` on the selected approval, `Shift+A` (`A`) toggles all open approvals, `Left`/`Right` cycle offered grant options when multiple grant options exist, `y` or `Enter` approves all checked approvals (or the selected approval when none are checked) with their selected grant options, `x` dismisses all checked approvals (or the selected approval) via `sbx policy approval respond --no-input <id> --option <option_id>` and displays a batch summary (`✓ Approved N/M`).
- **Deduplicated notification feed (bottom)**: fixed 256-entry ring buffer; repeat blocks for any host in the buffer increment `x<N>`, refresh the timestamp, and move the entry to the head; non-host diagnostic notifications render as sanitized single-line messages.
  - Keys: `j`/`k` or `Up`/`Down` select, `d` acknowledges selected entry, `D` clears all entries, `a` triggers sandbox allow for selected blocked host via `NET-POL-001` (including conflict confirmation; no-op on non-host entries).
- Opening this dialog resets `unread_count` to `0` and updates `OSC 2`.

## 3. Network Dialog (`n`, `NET-POL-001`)
- Tabbed rounded-border modal displaying `Connections` (`sbx policy log <sandbox> --no-input --json` with live `[ALLOWED]`/`[DENIED]` badges and multi-select `[x]`/`[ ]` checklist markers), `Active Rules` (`sbx policy ls <sandbox> --no-input --json`, labeled by scope `sandbox` / `global` / `org` / `kit` with a warning if a `global`, `org`, or `kit` deny rule shadows a sandbox allow), and `Approvals` (open approval requests with multi-select `[x]`/`[ ]` checklist markers).
- While the Network dialog stays open, `Connections` and `Approvals` update live: a `network.blocked` / `policy.network` blocked event appends or increments the matching host row in `Connections` immediately, EventWorker approval-epoch changes replace the `Approvals` list, and EventWorker whole-snapshot resyncs replace the connection log and approvals without closing the dialog. `Active Rules` refreshes on entry and after every policy mutation (`sbx policy ls`).
- **Connections row coloring (`NET-POL-001.I9`)**:
  - When live policy **allows** a host: render the **host URL in green** and **`[ALLOWED]` in green**; if the host had historical blocked attempts, render **`(blocked x<N>)` in red parentheses** between the green host URL and green `[ALLOWED]` badge (e.g. `[ ] api.github.com:443 (blocked x2) [ALLOWED]`).
  - When live policy **denies/blocks** a host: render host URL, block count, and `[DENIED]` in red.
- **Keys**: `Tab` cycles tabs (`Connections` / `Active Rules` / `Approvals`), `f` cycles connection filters (`All` / `Blocked` / `Allowed`), `j`/`k` or `Up`/`Down` select rows, `PageUp`/`PageDown` jumps one visible page. In `Connections`, `Space` toggles `[x]`/`[ ]` on the selected host, `Shift+A` (`A`) toggles all filtered connections, `a` allows all checked hosts (or selected host, one validated `sbx policy allow` call per host), `b` denies all checked hosts (or selected host), and `m` opens manual host allow/deny entry. In `Active Rules`, `r` prompts to confirm removal of a selected sandbox-scoped local network rule (refusing removal of `global`/`org`/`kit` or non-network rules). In `Approvals`, `Space` toggles `[x]`/`[ ]`, `Shift+A` (`A`) toggles all, `Left`/`Right` cycle offered grant options, `y`/`Enter` approves checked (or selected), and `x` dismisses checked (or selected) (`NET-APR-001`).
- Actions (strictly `--sandbox <sandbox>`, zero automatic grants):
  - Allow host: `sbx policy allow network --no-input --sandbox <sandbox> <host>`.
  - Deny host: `sbx policy deny network --no-input --sandbox <sandbox> <host>`.
  - Remove rule: `sbx policy rm network --no-input --force --sandbox <sandbox> --id <rule_id>`.
  - Conflict flow: if one or more opposite sandbox-scoped local network rules exist (excluding HTTP method/path and filesystem rules), prompt for explicit confirmation before removing all conflicting opposite-decision sandbox-scoped network rules via `sbx policy rm network --no-input --force --sandbox <sandbox> --id <rule_id>` (falling back to `--resource <host>` only if no rule ID is present) and retrying.

## 4. Secrets Dialog (`s`, `CRT-MGT-001`)
- Lists sandbox-scoped secrets via `sbx secret ls --no-input --sandbox <sandbox> --json` (manages sandbox-scoped service secrets; displays any non-service sandbox entries such as custom or registry credentials as read-only metadata; never displays raw secret values).
- Distinguishes static secrets (`static (stdin)`) from command secrets (`cmd · refresh <policy> · sbxenv.yaml`) using both `sbx secret ls` metadata and local command declarations in `./sbxenv.yaml` (because `sbx secret ls --json` does not expose command metadata).
- **Keys**: `j`/`k` or `Up`/`Down` select rows, `a` opens the Add form (`Tab`/`Shift+Tab` cycle mode focus and fields without mutating the mode, `Space`/`Left`/`Right` or `s`/`c` on the Mode field switch static/command, `Enter` submits, `Esc` cancels and wipes buffer), `e` or `Enter` opens the Edit form prefilled for the selected service secret (service name fixed; mode can switch; masked static value always starts empty; overwrite confirmation required), `d` prompts deletion of a selected service secret (no-op on read-only entries).
- **Add form (two modes)** (prompts for explicit overwrite confirmation before passing `--force` if the service already exists in sandbox scope):
  - **Command mode (`--command`)**: `service`, `host command` (must pass `SEC-INP-001.I5`, have zero leading whitespace, contain zero shell metacharacters `; | & $ \` < > ( )` or newlines, start with an absolute executable path whose `realpath` is an executable regular file outside all declared and `realpath`-resolved writable host sandbox mounts), and `refresh` policy (`55m` default, `on-demand`, or `^[1-9][0-9]*[smh]$`). Runs `sbx secret set --no-input` and never passes `--show-error`. Displays host-execution security warning. Persists declaration into `./sbxenv.yaml` (clearing any mutually exclusive `ref:` key).
  - **Static mode (`stdin`)**: `service` and fixed-capacity masked value input (`••••••`). Sends bytes exclusively over `stdin` to `sbx secret set --no-input`, wipes buffer with `std.crypto.secureZero`, and never writes the value into `./sbxenv.yaml` (if overwriting a service that had a local `secrets.<service>` entry in `./sbxenv.yaml`, removes that stale local entry atomically and warns if an inherited template still declares it).
- **Delete**: requires explicit confirmation, runs `sbx secret rm --no-input <service> --sandbox <sandbox> --force`, removes any related entry from `./sbxenv.yaml`, and warns if an inherited template still declares that secret.

## 5. Folders Dialog and Hot Recreation (`f`, `FLD-STR-001`, `FLD-REC-001`)
- Supports **multiple workspace folders**: displays `workspace` (primary, non-removable and non-toggleable; supports both string and object form such as `workspace.clone`) and unlimited `additionalWorkspaces` (parses both mapping form and string shorthand; serializes local entries in order as YAML mappings `{ path, target?, readOnly? }`; inherited template mounts display as inherited and cannot be removed, edited, or toggled from local `./sbxenv.yaml` alone) with `RW` / `RO (:ro)` badges.
- **Keys**: `j`/`k`, `Up`/`Down`, and `PageUp`/`PageDown` navigate mount rows, `a` opens the Add form (`Tab` switches fields, `Space` toggles `:ro`, `Enter` submits, `Esc` cancels), `e` edits the selected local extra mount (path, target, `:ro`) in place, `r` toggles `RO`/`RW` on the selected extra local mount, `d` removes the selected extra local mount. Multiple staged local folder changes can commit through a single recreation confirmation. Rejects duplicate mounts, primary/inherited mutations, and writable (`RW`) mounts enclosing a declared command secret executable (`FLD-REC-001.E1`).
- **Add form**:
  - `Host path` input (validated via `SEC-INP-001.I5` + `realpath` check; persists canonical `realpath`).
  - **`read only (:ro)` checkbox** (checked by default; no dropdown).
  - Optional container target path (validated via `SEC-INP-001.I6`).
- **Destructive confirmation modal** (border `#f87171`; `Enter`/`y` confirms, `Esc`/`n` cancels) lists explicitly:
  - **Lost**: ephemeral container state, current agent session, any open VM console PTY, and static sandbox-scoped secrets (deleted by `sbx env rm`).
  - **Preserved**: host files, `# perithek-template` header, other `./sbxenv.yaml` sections, and command secrets declared in `./sbxenv.yaml`.
- **Hot recreation sequence** (non-dismissible progress modal with `Esc` and shortcuts disabled; runs without exiting `perithek`):
  1. Close any open VM console PTY.
  2. Signal reader thread shutdown via self-pipe, terminate (`SIGTERM` + 1500 ms wait + `SIGKILL` fallback), reap (`waitpid`), join the agent reader thread, and close the master fd.
  3. Run `sbx env rm --no-input --force <env_paths...>` (with `--name <resolved_name>` when overridden on CLI or omitted in merged `sbxenv.yaml`).
  4. Write `./sbxenv.yaml` atomically (`tmp` + `fsync` + `rename`, `writableEnvFiles: false`); on failure enter the recovery error modal (where `Esc` is disabled and only `Retry` (`r`) — resuming idempotently from the failed step — or `Exit` (`q`) — stopping the event worker, restoring terminal/title, and exiting non-zero — is accepted).
  5. Launch fresh agent PTY via `sbx env run <env_paths...>` (without `--force` so `sbx` preserves host-command approval, with `--name <resolved_name>` when overridden or omitted in merged `sbxenv.yaml`, and without replaying initial CLI `-- <agent_args...>`).
  6. Trigger resynchronization (`sbx ls`, `sbx policy approval ls`, `sbx policy log`) with reset per-host log baselines and cleared stale approvals, and return focus to `AGENT`.
