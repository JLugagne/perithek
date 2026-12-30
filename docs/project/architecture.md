---
watches:
  - "src/**"
  - "tests/**"
ignore:
  - "**/testdata/**"
hash_mode: surface
code_hash: sha256:8761765894b02640badb0f50c1c018eee4a94626296c1e12a45e4de2d3d1be1b
---

# Perithek — Domain Architecture & Module Wiring

Perithek organizes production code into 8 domain modules under `src/` whose import boundaries are enforced mechanically at compile time by `build.zig`.

## Domain Modules

| Module | Root File | Allowed Internal Imports | Spec Domain |
| --- | --- | --- | --- |
| `security` | `src/security/mod.zig` | none | `SEC-INP-001`, `SEC-DSP-001`, `SEC-MEM-001`, `SEC-AUT-001` |
| `config` | `src/config/mod.zig` | `security` | `CFG-HST-001` |
| `sandbox` | `src/sandbox/mod.zig` | `security`, `config` | `SBX-NAM-001`, `SBX-BCK-001`, `SBX-EVT-001` |
| `terminal` | `src/terminal/mod.zig` | `security`, `config`, `sandbox` | `TRM-PTY-001..002`, `TRM-RND-001`, `TRM-CLI-001..002` |
| `tui` | `src/tui/mod.zig` | `security`, `config`, `sandbox`, `terminal` | `TUI-NAV-001..002`, `TUI-BAR-001`, `TUI-OSC-001` |
| `folders` | `src/folders/mod.zig` | `security`, `config`, `sandbox`, `terminal`, `tui` | `FLD-STR-001`, `FLD-TPL-001`, `FLD-REC-001` |
| `network` | `src/network/mod.zig` | `security`, `config`, `sandbox`, `tui` | `NET-APR-001`, `NET-NTF-001`, `NET-POL-001` |
| `secrets` | `src/secrets/mod.zig` | `security`, `sandbox`, `folders`, `tui` | `CRT-MGT-001` |

## Composition Root & Integration Tests

- `src/main.zig` is the sole composition root wiring all 8 domain modules into the `perithek` executable.
- `tests/integration.zig` wires cross-domain integration tests across all 7 `tropis` ingress points.
- `testdata/sbx/help/` stores read-only captured `sbx` CLI help fixtures backing `ADR-0002` and `SBX-BCK-001`.

## Shared Test Primitives (Test-Only)

- `src/testutil/prop.zig` is wired as the `testutil` module exclusively on `b.addTest` targets in `build.zig` and is never linked into `perithek`.
- Provides `forAll` (deterministic seeded `std.Random.DefaultPrng` driven by `-Dprop-iters=<N>`, leak-checked via `std.testing.allocator`) and `randomAdversarialString` (CSI/OSC escapes, control chars, Unicode bidi overrides, leading-hyphen flags, shell metachars, path traversal).

## Non-Obvious Gotchas

- Never invoke `/bin/sh` or `sh -c` from `src/` (`ADR-0002`, `SEC-INP-001`); the only allowed `"/bin/sh"` reference is the VM shell fallback argument inside `src/terminal/` (`TRM-PTY-002`).
- Every unit test must allocate with `std.testing.allocator` (`TDR-0004`, `SEC-MEM-001`); `scripts/lint-zig.sh` rejects `page_allocator`, `c_allocator`, and `GeneralPurposeAllocator` inside `test` blocks.
- Release builds must use `.ReleaseSafe` only (`zig build release`); `ReleaseFast` and `ReleaseSmall` are rejected at build time.
