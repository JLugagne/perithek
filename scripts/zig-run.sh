#!/usr/bin/env bash
# Unified Zig execution wrapper with a shared host cache across native runs,
# Docker runs, and all git worktrees.
#
# Usage:
#   scripts/zig-run.sh build test
#   scripts/zig-run.sh build test-security -Dfilter=flag
#   scripts/zig-run.sh fmt --check src tests build.zig
#   PERITHEK_ZIG_MODE=docker scripts/zig-run.sh version
#
# Environment variables:
#   PERITHEK_CACHE_DIR     Shared cache root (default: ${XDG_CACHE_HOME:-$HOME/.cache}/perithek)
#   PERITHEK_ZIG_MODE      auto | docker | local (default: auto)
#   PERITHEK_DOCKER_TARGET test | coverage (default: test)
#   PERITHEK_DOCKER_NET    Docker network mode for build/fetch (default: none; set host/bridge for zig fetch)
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
WORKDIR="$(pwd)"

if [[ ! -f "${REPO_ROOT}/.zig-version" ]]; then
  echo "error: missing ${REPO_ROOT}/.zig-version" >&2
  exit 2
fi
ZIG_VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/.zig-version")"

CACHE_ROOT="${PERITHEK_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/perithek}"
ZIG_GLOBAL_CACHE="${CACHE_ROOT}/zig-global"
ZIG_LOCAL_CACHE="${CACHE_ROOT}/zig-local"
KCOV_CACHE="${CACHE_ROOT}/kcov"

mkdir -p "${ZIG_GLOBAL_CACHE}" "${ZIG_LOCAL_CACHE}"

MODE="${PERITHEK_ZIG_MODE:-auto}"
TARGET="${PERITHEK_DOCKER_TARGET:-test}"
IMAGE="perithek-zig-${TARGET}:${ZIG_VERSION}"

use_local=0
ZIG_BIN="zig"
CACHED_ZIG="${CACHE_ROOT}/toolchain/zig-${ZIG_VERSION}/zig"

if [[ "${MODE}" == "local" ]]; then
  if command -v zig >/dev/null 2>&1; then
    ZIG_BIN="$(command -v zig)"
    use_local=1
  elif [[ -x "${CACHED_ZIG}" ]]; then
    ZIG_BIN="${CACHED_ZIG}"
    use_local=1
  else
    echo "error: PERITHEK_ZIG_MODE=local requested but neither 'zig' in PATH nor '${CACHED_ZIG}' exists" >&2
    exit 2
  fi
elif [[ "${MODE}" == "auto" ]]; then
  if command -v zig >/dev/null 2>&1; then
    local_ver="$(zig version 2>/dev/null || true)"
    if [[ "${local_ver}" == "${ZIG_VERSION}" ]]; then
      ZIG_BIN="$(command -v zig)"
      use_local=1
    fi
  fi
elif [[ "${MODE}" != "docker" ]]; then
  echo "error: invalid PERITHEK_ZIG_MODE=${MODE} (expected auto|docker|local)" >&2
  exit 2
fi

if [[ $# -eq 0 ]]; then
  echo "usage: $0 <zig-args...>" >&2
  exit 2
fi

# Inject explicit shared cache flags for `zig build` when not already specified.
has_cache_flag() {
  local flag="$1"; shift
  for arg in "$@"; do
    case "$arg" in
      "${flag}"|"${flag}="*) return 0 ;;
    esac
  done
  return 1
}

if [[ "${use_local}" -eq 1 ]]; then
  export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE}"
  export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE}"
  args=("$@")
  if [[ "$1" == "build" ]]; then
    if ! has_cache_flag --cache-dir "${args[@]}"; then
      args+=(--cache-dir "${ZIG_LOCAL_CACHE}")
    fi
  fi
  exec "${ZIG_BIN}" "${args[@]}"
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "error: neither matching zig (${ZIG_VERSION}) nor docker is available" >&2
  exit 2
fi

if ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  echo "[zig-run] Building ${IMAGE} (one-time per Zig version)..." >&2
  docker build \
    --target "${TARGET}" \
    --build-arg "ZIG_VERSION=${ZIG_VERSION}" \
    -t "${IMAGE}" \
    -f "${REPO_ROOT}/docker/Dockerfile" \
    "${REPO_ROOT}"
fi

mkdir -p "${KCOV_CACHE}"
# Mount current working directory (main repo OR any git worktree) at the canonical
# /workspace path so Zig's path-keyed cache artifacts hit across all worktrees.
docker_args=(
  run --rm
  --user "$(id -u):$(id -g)"
  -w /workspace
  -v "${WORKDIR}:/workspace"
  -v "${ZIG_GLOBAL_CACHE}:/cache/zig-global"
  -v "${ZIG_LOCAL_CACHE}:/cache/zig-local"
  -v "${KCOV_CACHE}:/cache/kcov"
  -e "ZIG_GLOBAL_CACHE_DIR=/cache/zig-global"
  -e "ZIG_LOCAL_CACHE_DIR=/cache/zig-local"
  -e "HOME=/tmp/perithek-home"
  -e "XDG_CACHE_HOME=/cache"
)

if [[ -n "${PERITHEK_PROP_SEED:-}" ]]; then
  docker_args+=(-e "PERITHEK_PROP_SEED=${PERITHEK_PROP_SEED}")
fi
if [[ -n "${PERITHEK_DOCKER_NET:-}" ]]; then
  docker_args+=(--network "${PERITHEK_DOCKER_NET}")
fi

zig_args=("$@")
if [[ "$1" == "build" ]]; then
  if ! has_cache_flag --cache-dir "${zig_args[@]}"; then
    zig_args+=(--cache-dir /cache/zig-local)
  fi
fi

exec docker "${docker_args[@]}" "${IMAGE}" "${zig_args[@]}"
