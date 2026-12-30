#!/usr/bin/env bash
# Deterministic static quality & spec-compliance linter for perithek (Zig).
# Enforces TDR-0001, TDR-0004, ADR-0002, SEC-INP-001, SEC-MEM-001, and tropis hygiene.
#
# Usage: scripts/lint-zig.sh [--skip-zig-fmt]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

SKIP_ZIG_FMT=0
if [[ "${1:-}" == "--skip-zig-fmt" ]]; then
  SKIP_ZIG_FMT=1
fi

fail=0
err() { echo "LINT FAIL: $*" >&2; fail=1; }
ok()  { echo "LINT OK:   $*"; }

# 1. Verify .zig-version matches build.zig.zon minimum_zig_version
zig_ver="$(tr -d '[:space:]' < .zig-version)"
zon_ver="$(sed -nE 's/^[[:space:]]*\.minimum_zig_version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' build.zig.zon)"
if [[ "${zig_ver}" != "${zon_ver}" ]]; then
  err ".zig-version (${zig_ver}) != build.zig.zon minimum_zig_version (${zon_ver})"
else
  ok "Zig version pinned consistently (${zig_ver})"
fi

# 2. Forbid shell execution wrappers in production src/ (ADR-0002, SEC-INP-001)
#    Exception: src/terminal/ may reference "/bin/sh" ONLY as fallback VM shell arg for TRM-PTY-002.
shell_hits="$(grep -rnE '"/bin/(ba)?sh"|"-c"[[:space:]]*,|/usr/bin/env.*sh' src/ \
  --exclude-dir=testutil \
  | grep -vE '^src/terminal/.*"/bin/sh"' \
  || true)"
if [[ -n "${shell_hits}" ]]; then
  err "Forbidden shell wrapper invocation in src/ (ADR-0002 / SEC-INP-001):"$'\n'"${shell_hits}"
else
  ok "No forbidden shell wrappers in src/"
fi

# 3. Forbid ReleaseFast / ReleaseSmall in Dockerfiles, workflows, scripts, or Makefile (TDR-0004, SEC-MEM-001)
unsafe_opt="$(grep -rnE --exclude='lint-zig.sh' --exclude='test-scripts.sh' -- '-Doptimize=(Release(Fast|Small)|fast|small)|\.Release(Fast|Small)' docker/ Makefile scripts/ .github/ || true)"
if [[ -n "${unsafe_opt}" ]]; then
  err "Forbidden ReleaseFast/ReleaseSmall found (TDR-0004 requires ReleaseSafe):"$'\n'"${unsafe_opt}"
else
  ok "ReleaseSafe profile enforced across build, workflows & scripts"
fi

# 3b. Verify install.sh POSIX shell syntax
if [[ -f install.sh ]]; then
  if sh -n install.sh; then
    ok "install.sh POSIX sh -n passed"
  else
    err "install.sh failed sh -n syntax check"
  fi
fi

# 4. Detect non-leak-checked allocators inside Zig test blocks (TDR-0004, SEC-MEM-001)
python3 - <<'PY' || fail=1
import glob, re, sys

bad = []
files = sorted(glob.glob("src/**/*.zig", recursive=True) + glob.glob("tests/**/*.zig", recursive=True))
for path in files:
    text = open(path, encoding="utf-8").read()
    # Scan from each `test "..." {` block onward heuristically by brace depth
    for m in re.finditer(r'(?m)^test\b[^{]*\{', text):
        start = m.end()
        depth = 1
        i = start
        while i < len(text) and depth > 0:
            ch = text[i]
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
            i += 1
        block = text[start:i]
        for forbidden in ("std.heap.page_allocator", "std.heap.c_allocator", "std.heap.GeneralPurposeAllocator"):
            if forbidden in block:
                line_no = text[:m.start()].count("\n") + 1
                bad.append(f"{path}:{line_no}: test block uses {forbidden} instead of std.testing.allocator")

if bad:
    sys.stderr.write("LINT FAIL: non-leak-checked allocator in test block (TDR-0004 / SEC-MEM-001):\n")
    for b in bad:
        sys.stderr.write("  " + b + "\n")
    sys.exit(1)
print("LINT OK:   All Zig test blocks avoid non-leak-checked allocators")
PY

# 5. Zig formatting check (via scripts/zig-run.sh unless explicitly skipped for offline host check)
if [[ "${SKIP_ZIG_FMT}" -eq 0 ]]; then
  if "${SCRIPT_DIR}/zig-run.sh" build fmt-check; then
    ok "zig fmt --check passed"
  else
    err "zig fmt --check failed"
  fi
else
  echo "LINT SKIP: zig fmt --check (--skip-zig-fmt)"
fi

# 6. Shellcheck on scripts/*.sh when available
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -x -S warning scripts/*.sh; then
    ok "shellcheck scripts/*.sh passed"
  else
    err "shellcheck found warnings/errors"
  fi
else
  echo "LINT SKIP: shellcheck not installed on host (available in Docker test image)"
fi

# 7. tropis spec integrity & sync check
if command -v tropis >/dev/null 2>&1; then
  if tropis check >/dev/null && tropis sync --check >/dev/null; then
    ok "tropis check && tropis sync --check passed"
  else
    err "tropis check or tropis sync --check failed"
  fi
else
  echo "LINT SKIP: tropis not found in PATH"
fi

# 8. bolis topology docs freshness check
BOLIS_BIN="$(command -v bolis || true)"
if [[ -z "${BOLIS_BIN}" && -x "${HOME}/.local/bin/bolis" ]]; then
  BOLIS_BIN="${HOME}/.local/bin/bolis"
fi
if [[ -n "${BOLIS_BIN}" ]]; then
  if "${BOLIS_BIN}" check >/dev/null; then
    ok "bolis check passed (docs/project/ synchronized)"
  else
    err "bolis check failed — run 'bolis diff <doc>' and 'bolis stamp docs/project/*.md'"
  fi
else
  echo "LINT SKIP: bolis not found in PATH"
fi

exit "${fail}"
