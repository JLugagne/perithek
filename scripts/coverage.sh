#!/usr/bin/env bash
# Generate kcov line coverage across all modular Zig test binaries.
# Uses the shared cache folder (${PERITHEK_CACHE_DIR:-$HOME/.cache/perithek})
# and runs inside the `coverage` Docker stage when kcov is not present locally.
#
# Usage: scripts/coverage.sh [module_name]
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

MODULE="${1:-}"
CACHE_ROOT="${PERITHEK_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/perithek}"
KCOV_OUT="${CACHE_ROOT}/kcov"
mkdir -p "${KCOV_OUT}"

# If kcov isn't available locally, re-exec inside the coverage Docker image.
if ! command -v kcov >/dev/null 2>&1; then
  ZIG_VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/.zig-version")"
  IMAGE="perithek-zig-coverage:${ZIG_VERSION}"
  if ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
    echo "[coverage] Building ${IMAGE}..." >&2
    docker build --target coverage --build-arg "ZIG_VERSION=${ZIG_VERSION}" \
      -t "${IMAGE}" -f "${REPO_ROOT}/docker/Dockerfile" "${REPO_ROOT}"
  fi
  mkdir -p "${CACHE_ROOT}/zig-global" "${CACHE_ROOT}/zig-local"
  exec docker run --rm \
    --security-opt seccomp=unconfined \
    --user "$(id -u):$(id -g)" \
    -w /workspace \
    -v "${REPO_ROOT}:/workspace" \
    -v "${CACHE_ROOT}/zig-global:/cache/zig-global" \
    -v "${CACHE_ROOT}/zig-local:/cache/zig-local" \
    -v "${KCOV_OUT}:/cache/kcov" \
    -e "ZIG_GLOBAL_CACHE_DIR=/cache/zig-global" \
    -e "ZIG_LOCAL_CACHE_DIR=/cache/zig-local" \
    -e "PERITHEK_CACHE_DIR=/cache" \
    --entrypoint /bin/bash \
    "${IMAGE}" scripts/coverage.sh "${MODULE}"
fi

# Inside coverage container (or host with kcov + zig): compile & install test binaries using shared cache.
ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-${CACHE_ROOT}/zig-global}" \
  zig build install-tests \
  --cache-dir "${ZIG_LOCAL_CACHE_DIR:-${CACHE_ROOT}/zig-local}"

shopt -s nullglob
if [[ -n "${MODULE}" ]]; then
  bins=("zig-out/tests/test-${MODULE}")
else
  bins=(zig-out/tests/test-*)
fi

if [[ ${#bins[@]} -eq 0 ]]; then
  echo "error: no test binaries found in zig-out/tests/" >&2
  exit 1
fi

for bin in "${bins[@]}"; do
  name="$(basename "${bin}")"
  out_dir="${KCOV_OUT}/${name}"
  mkdir -p "${out_dir}"
  echo "[coverage] Running kcov on ${name}..."
  kcov --include-pattern="${REPO_ROOT}/src/" --exclude-pattern="testutil" "${out_dir}" "${bin}"
done

echo "[coverage] Reports written under ${KCOV_OUT}"
