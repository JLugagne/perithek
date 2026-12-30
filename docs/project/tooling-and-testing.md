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
code_hash: sha256:b77ab13ec46e455e20363b3b74a11e39af80625b401dcd9dbedc035ae2cecdd7
---

# Perithek — Tooling, Docker, Shared Cache, CI & Hooks

Build, test, lint, coverage, release, and hook checks share one persistent Zig cache across host runs, Docker containers, CI, and git worktrees.

## Pinned Toolchain & Docker

- `.zig-version` pins the Zig release (verified against `build.zig.zon` by `scripts/lint-zig.sh`).
- `docker/Dockerfile` defines `toolchain` (pinned Zig + libc), `test` (`git`, `jq`, `python3`, `shellcheck`, `util-linux`), and `coverage` (`kcov`).
- `docker/compose.yaml` exposes `test`, `test-fresh`, `check`, `fmt-check`, `release`, `coverage`, and `shell` services running as host UID:GID (`HOST_UID`/`HOST_GID`).
- `scripts/zig-run.sh` uses native `zig` when matching `.zig-version`, or auto-builds and runs `perithek-zig-test:<version>` otherwise.

## Shared Zig Cache & Zero-Rebuild Testing

- Host cache root: `${PERITHEK_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/perithek}` (`zig-global/`, `zig-local/`, `kcov/`).
- Every run (main repo and every `.worktrees/S-NN-SL-NN` worktree) mounts `$PWD` to canonical `/workspace` and mounts `zig-global` / `zig-local` to `/cache/zig-global` and `/cache/zig-local`.
- `build.zig` defines isolated per-domain test steps (`test-testutil`, `test-security` .. `test-secrets`, `test-integration`) with `has_side_effects = false`, skipping unchanged compilation and test runs. Use `scripts/test.sh --fresh` (`-Dforce-test=true`) for uncached close-out runs.

## CI, Releases & One-Line Install

- `.github/workflows/ci.yml`: restores `zig-global` and `zig-local` via `actions/cache@v4`, verifies `install.sh`, runs `scripts/lint-zig.sh`, `scripts/test.sh`, and `scripts/test.sh --release-check`.
- `.github/workflows/release.yml`: on `v*` tags, runs uncached tests, cross-compiles `ReleaseSafe` binaries (`-Dversion=<tag>`) for Linux (`x86_64`/`aarch64` musl) and macOS (`x86_64`/`aarch64`), generates `SHA256SUMS`, and publishes a GitHub Release.
- `install.sh`: POSIX `sh` installer (`curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | sh`) with SHA-256 verification and atomic binary replacement.

## Scripts, Hooks & Quality Gates

- `Makefile`: front-end over `scripts/` (`test`, `test-fresh`, `test-mod`, `check`, `lint`, `release`, `coverage`, `install-hooks`, `bolis-check`, `cache-info`).
- `scripts/lint-zig.sh`: checks `.zig-version` parity, `install.sh` syntax, forbids shell wrappers and `ReleaseFast`/`ReleaseSmall`, enforces `std.testing.allocator`, runs `zig build fmt-check`, `shellcheck`, `tropis check && tropis sync --check`, and `bolis check`.
- `scripts/coverage.sh`, `scripts/sbx-capture-fixtures.sh`, `scripts/status.sh`, `scripts/worktree.sh`, `scripts/ack-check.sh`, `scripts/test-scripts.sh`.
- `.githooks/pre-push` (installed via `scripts/install-hooks.sh` -> `git config core.hooksPath .githooks`): blocks `git push` when `bolis check` or `tropis check`/`sync --check` fails.
