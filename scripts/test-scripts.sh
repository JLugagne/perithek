#!/usr/bin/env bash
# Fast (< 15s) self-test suite for all Sprint 0 shell scripts, installer, hooks,
# and local sprint frontmatter (when docs/sprints/ is present).
# Complies with long-project-v2 Test Pyramid rule #3.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

start_ts=$(date +%s)
pass=0
fail=0

assert_ok() {
  local label="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "PASS: ${label}"
    pass=$((pass + 1))
  else
    echo "FAIL: ${label}" >&2
    fail=$((fail + 1))
  fi
}

# 1. Syntax & executable checks on scripts, hooks, and POSIX installer
for s in scripts/*.sh .githooks/*; do
  assert_ok "bash -n ${s}" bash -n "${s}"
  assert_ok "executable bit on ${s}" test -x "${s}"
done
assert_ok "sh -n install.sh" sh -n install.sh
assert_ok "executable bit on install.sh" test -x install.sh

# 2. Verify pre-push hook (when core.hooksPath is configured on dev workstation)
if [[ "$(git config --get core.hooksPath || true)" == ".githooks" ]]; then
  assert_ok ".githooks/pre-push passes (bolis + tropis)" .githooks/pre-push
fi

# 3. Verify local sprint frontmatter when docs/sprints/ exists (gitignored in CI)
if [[ -d docs/sprints ]]; then
  for sdir in docs/sprints/S-*; do
    [[ -d "${sdir}" ]] || continue
    sname="$(basename "${sdir}")"
    assert_ok "scripts/status.sh ${sname}" scripts/status.sh "${sname}"
  done
fi

# 4. Verify scripts/lint-zig.sh static checks pass (offline without Docker)
assert_ok "scripts/lint-zig.sh --skip-zig-fmt" scripts/lint-zig.sh --skip-zig-fmt

# 5. Verify scripts/ack-check.sh runs cleanly on HEAD
assert_ok "scripts/ack-check.sh HEAD~1 HEAD" scripts/ack-check.sh HEAD~1 HEAD

# 6. Verify scripts/zig-run.sh rejects invalid mode cleanly
if PERITHEK_ZIG_MODE=bogus scripts/zig-run.sh version >/dev/null 2>&1; then
  echo "FAIL: zig-run.sh accepted invalid mode" >&2
  fail=$((fail + 1))
else
  echo "PASS: zig-run.sh rejects invalid PERITHEK_ZIG_MODE"
  pass=$((pass + 1))
fi

# 7. Verify testdata/sbx/help fixtures exist
assert_ok "testdata/sbx/help/version.txt present" test -s testdata/sbx/help/version.txt

elapsed=$(( $(date +%s) - start_ts ))
echo ""
echo "Script self-tests: ${pass} passed, ${fail} failed (${elapsed}s)"
if [[ "${elapsed}" -ge 15 ]]; then
  echo "ERROR: script self-tests exceeded 15s budget (${elapsed}s)" >&2
  exit 1
fi
exit $(( fail > 0 ? 1 : 0 ))
