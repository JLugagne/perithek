---
watches:
  - "src/**"
  - "tests/**"
  - "docker/**"
  - "scripts/**"
  - ".githooks/**"
  - ".github/workflows/**"
  - "install.sh"
  - "build.zig"
  - "build.zig.zon"
  - "Makefile"
hash_mode: paths
code_hash: sha256:593a7242edc775f0c998d598e707764c29814db9ca90cec28c01f8800bfb4b1e
---

# Perithek — Project Index

Native Zig host terminal wrapper around Docker Sandboxes (`sbx`) with `libghostty-vt` VT emulation, `libvaxis` TUI, and `libyaml` `sbxenv.yaml` codec (`docs/specs/`, `docs/ui-specs/`).

## Routing Table

| Working on… | Read first |
| --- | --- |
| Zig modules, domain boundaries, test helpers | `docs/project/architecture.md` |
| Docker toolchain, shared Zig cache, CI/Release, hooks | `docs/project/tooling-and-testing.md` |
| Normative business rules, invariants, ADRs/TDRs | `docs/specs/` (via `tropis describe <ID>`) |
| Visual layout, color tokens, modal keymaps | `docs/ui-specs/README.md` |

## Main Entrypoints

- Binary entrypoint: `src/main.zig`
- Build & modular test DAG: `build.zig`, `build.zig.zon`
- Pinned Zig version: `.zig-version`
- Integration suite: `tests/integration.zig`
- Installer & workflows: `install.sh`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`
- Git hooks: `.githooks/pre-push` (installed via `scripts/install-hooks.sh`)

## Core Commands

- `make test` — cached modular Zig tests via shared cache (`scripts/test.sh`)
- `make test-mod MOD=security` — single-domain cached test run
- `make test-fresh` — uncached full test run (`-Dforce-test=true`) for sprint close-out
- `make check` — fast semantic compile check (`zig build check`)
- `make lint` — Zig fmt + static rules + `tropis check` + `bolis check` (`scripts/lint-zig.sh`)
- `make release` — `ReleaseSafe` production build (`TDR-0004`)
- `make install-hooks` — enable tracked `.githooks/pre-push` (`bolis check`)
- `scripts/opencode-sbx.sh` — mandatory `sbx` sandbox runner for unattended `opencode run --auto`
