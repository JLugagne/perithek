#!/usr/bin/env bash
# Capture read-only ground-truth `sbx` CLI help outputs for all commands used by
# perithek (ADR-0002, SBX-BCK-001) into testdata/sbx/help/.
# Safe to run without a live sandboxd daemon or network.
#
# Usage: scripts/sbx-capture-fixtures.sh
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/testdata/sbx/help"

if ! command -v sbx >/dev/null 2>&1; then
  echo "error: 'sbx' CLI not found in PATH" >&2
  exit 2
fi

mkdir -p "${OUT_DIR}"

sbx --version > "${OUT_DIR}/version.txt" 2>&1

commands=(
  "ls"
  "env"
  "env run"
  "env exec"
  "env rm"
  "policy"
  "policy ls"
  "policy log"
  "policy allow"
  "policy allow network"
  "policy deny"
  "policy deny network"
  "policy rm"
  "policy rm network"
  "policy approval"
  "policy approval ls"
  "policy approval respond"
  "policy profile"
  "policy profile ls"
  "secret"
  "secret ls"
  "secret set"
  "secret rm"
  "skills"
  "skills ls"
  "skills add"
  "skills import"
  "skills update"
  "skills rm"
  "inspect"
  "events"
)

for cmd in "${commands[@]}"; do
  slug="${cmd// /-}"
  # shellcheck disable=SC2086
  if ! sbx ${cmd} --help > "${OUT_DIR}/${slug}.txt" 2>&1; then
    echo "[sbx-fixtures] note: 'sbx ${cmd} --help' exited non-zero (captured output in ${slug}.txt)"
  fi
done

echo "[sbx-fixtures] Captured $(find "${OUT_DIR}" -maxdepth 1 -name '*.txt' | wc -l) fixture files in testdata/sbx/help/"
