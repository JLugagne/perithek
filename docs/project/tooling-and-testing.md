---
watches:
  - "build.zig"
  - "build.zig.zon"
  - ".zig-version"
  - "Makefile"
  - "install.sh"
  - "docker/**"
  - "scripts/**"
  - ".githooks/**"
  - ".github/workflows/**"
hash_mode: raw
code_hash: sha256:6841d2a797896dba1b066cceaefe11dc54321467017fc0de5db7b6b9cacb8aa9
---

# Perithek — Tooling, Docker, Shared Cache, CI & Hooks

Build, test, lint, coverage, release, and hook checks share one persistent Zig cache across host runs, Docker containers, CI, and git worktrees.

## Pinned Toolchain & Docker

- `.zig-version` pins the Zig release (verified against `build.zig.zon` by `scripts/lint-zig.sh`).
- `build.zig.zon` pins `ghostty` (`vt-1.1.0`), `libvaxis` (`v0.6.0`), and `libyaml` (`0.2.5`, `TDR-0003`); `build.zig` sets `.external_uucode = true` on `vaxis` to share Ghostty's singleton `uucode` module, and compiles `libyaml` statically via `buildLibyaml` + `b.addTranslateC` (`yaml_c`, no C stubs) in both default and `ReleaseSafe` graphs. `terminal` sets `link_libc = true` and imports `ghostty-vt` + `vaxis`; `tui`, `network`, and `secrets` import `vaxis` (including test and `ReleaseSafe` targets); `folders` sets `link_libc = true`, imports `vaxis`, and attaches `libyaml`/`yaml_c` via `attachLibyaml`.
- `docker/Dockerfile` defines `toolchain` (pinned Zig + libc), `test` (`git`, `jq`, `python3`, `shellcheck`, `util-linux`), and `coverage` (`kcov`).
- `docker/compose.yaml` exposes `test`, `test-fresh`, `check`, `fmt-check`, `release`, `coverage`, and `shell` services running as host UID:GID (`HOST_UID`/`HOST_GID`).
- `scripts/zig-run.sh` uses native `zig` when matching `.zig-version`, or auto-builds and runs `perithek-zig-test:<version>` otherwise.

## Shared Zig Cache & Zero-Rebuild Testing

- Host cache root: `${PERITHEK_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/perithek}` (`zig-global/`, `zig-local/`, `kcov/`).
- Every run (main repo and every `.worktrees/<S-NN>-<SL-NN>` worktree) mounts `$PWD` to canonical `/workspace` and mounts `zig-global` / `zig-local` to `/cache/zig-global` and `/cache/zig-local`.
- `build.zig` defines isolated per-domain test steps (`test-testutil`, `test-security` .. `test-secrets`, `test-integration`) with `has_side_effects = false`, skipping unchanged compilation and test runs; `sandbox` declares `testdata/sbx/help/` and `testdata/sbx/json/` (incl. `real_v054_secret_ls.json`), `folders` declares `testdata/sbxenv/{minimal,full,malformed}.yaml`, `network` declares `testdata/sbx/json/real_v054_{policy_ls,policy_log,approval_ls}.json`, `secrets` declares `testdata/sbx/json/{real_v054_secret_ls,secret_ls}.json`, and `integration` imports `vaxis` with `testdata/sbx/json/{events,real_v054_policy_ls,real_v054_policy_log,real_v054_approval_ls,real_v054_secret_ls}.json` as `fixture_inputs`. Use `scripts/test.sh --fresh` (`-Dforce-test=true`) for uncached close-out runs.

## CI, Releases & One-Line Install

- `.github/workflows/ci.yml`: restores `zig-global` and `zig-local` via `actions/cache@v6`, verifies `install.sh`, runs `scripts/lint-zig.sh`, `scripts/test.sh`, and `scripts/test.sh --release-check`; supports `workflow_dispatch` for bot-created dependency PRs.
- `.github/workflows/release.yml`: on `v*` tags, runs uncached tests, cross-compiles `ReleaseSafe` binaries (`-Dversion=<tag>`) for Linux (`x86_64`/`aarch64` musl) and macOS (`x86_64`/`aarch64`), attaches GitHub build provenance attestations (`actions/attest-build-provenance`), generates `SHA256SUMS`, and publishes a GitHub Release.
- `.github/workflows/zig-deps-update.yml` & `dependabot-automerge.yml`: match published advisories against the pinned semver range before allowing a major jump or security label; prefer the optional `ZIG_DEPS_TOKEN` for PR creation and otherwise dispatch CI auto-merge via `workflow_dispatch`.
- `install.sh`: POSIX `sh` installer (`curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | sh`) with SHA-256 verification and atomic binary replacement.

## Scripts, Hooks & Quality Gates

- `Makefile`: front-end over `scripts/` (`test`, `test-fresh`, `test-mod`, `check`, `lint`, `release`, `coverage`, `install-hooks`, `bolis-check`, `sbx-worker-init`, `cache-info`).
- `scripts/opencode-sbx.sh`: **mandatory** sandboxed runner for unattended `opencode run --auto` implementers (default model "opencode-go/deepseek-v4.1-flash#high", overridable via `--model` or `PERITHEK_OPENCODE_MODEL` for alternate models such as `kimi-k3.2-flash`). Never execute `opencode run --auto` directly on the host; `scripts/opencode-sbx.sh` runs `opencode` inside Docker Sandbox `opencode-perithek` mounting only the repository root, writable shared Zig caches (`/cache/perithek/zig-{global,local}`), and read-only Zig/spec toolchains (`/cache/perithek/{toolchain,tools}:ro`).
- `scripts/lint-zig.sh`: checks `.zig-version` parity, `install.sh` syntax, forbids shell wrappers and `ReleaseFast`/`ReleaseSmall`, enforces `std.testing.allocator`, runs `zig build fmt-check`, `shellcheck`, `tropis check && tropis sync --check`, and `bolis check`.
- `scripts/coverage.sh`, `scripts/sbx-capture-fixtures.sh`, `scripts/status.sh`, `scripts/worktree.sh`, `scripts/ack-check.sh`, `scripts/test-scripts.sh`.
- `.githooks/pre-push` (installed via `scripts/install-hooks.sh` -> `git config core.hooksPath .githooks`): blocks `git push` when `bolis check` or `tropis check`/`sync --check` fails.
