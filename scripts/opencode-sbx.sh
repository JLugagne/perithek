#!/usr/bin/env bash
# Mandatory sandboxed runner for unattended `opencode run --auto` implementers.
# NEVER run `opencode run --auto` directly on the host — always invoke it via
# this script so execution is isolated inside a Docker Sandbox (`sbx`).
#
# Usage:
#   scripts/opencode-sbx.sh init
#   scripts/opencode-sbx.sh status
#   scripts/opencode-sbx.sh rm
#   scripts/opencode-sbx.sh run [--workdir <path>] [--model <id>] [--prompt-file <file>] [-- <prompt>]
#   scripts/opencode-sbx.sh exec [--workdir <path>] -- <command...>
#
# Environment variables:
#   PERITHEK_SBX_NAME        Sandbox name (default: opencode-perithek)
#   PERITHEK_OPENCODE_MODEL  Model spec (default: openrouter/deepseek/deepseek-v4.1-flash#high)
#   PERITHEK_CACHE_DIR       Shared host cache root (default: ${XDG_CACHE_HOME:-$HOME/.cache}/perithek)
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
ZIG_VERSION="$(tr -d '[:space:]' < "${REPO_ROOT}/.zig-version")"

SBX_NAME="${PERITHEK_SBX_NAME:-opencode-perithek}"
MODEL="${PERITHEK_OPENCODE_MODEL:-openrouter/deepseek/deepseek-v4.1-flash#high}"
CACHE_ROOT="${PERITHEK_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/perithek}"
TOOLCHAIN_DIR="${CACHE_ROOT}/toolchain/zig-${ZIG_VERSION}"
TOOLS_DIR="${CACHE_ROOT}/tools"

need_sbx() {
  if ! command -v sbx >/dev/null 2>&1; then
    echo "error: 'sbx' CLI not found in PATH — cannot run sandboxed opencode" >&2
    exit 2
  fi
}

ensure_toolchain_and_tools() {
  mkdir -p "${CACHE_ROOT}/zig-global" "${CACHE_ROOT}/zig-local" "${CACHE_ROOT}/kcov" "${CACHE_ROOT}/toolchain" "${TOOLS_DIR}"

  if [[ ! -x "${TOOLCHAIN_DIR}/zig" ]]; then
    local image="perithek-zig-test:${ZIG_VERSION}"
    if ! docker image inspect "${image}" >/dev/null 2>&1; then
      echo "[opencode-sbx] Building ${image} to populate shared Zig ${ZIG_VERSION} toolchain..." >&2
      docker build --target test --build-arg "ZIG_VERSION=${ZIG_VERSION}" \
        -t "${image}" -f "${REPO_ROOT}/docker/Dockerfile" "${REPO_ROOT}"
    fi
    echo "[opencode-sbx] Extracting Zig ${ZIG_VERSION} into ${TOOLCHAIN_DIR}..." >&2
    mkdir -p "${TOOLCHAIN_DIR}"
    local cid
    cid="$(docker create "${image}")"
    docker cp "${cid}:/opt/zig/." "${TOOLCHAIN_DIR}/"
    docker rm -f "${cid}" >/dev/null
  fi

  # Stage host spec/doc helper binaries read-only into ${TOOLS_DIR} for the sandbox.
  for tool in tropis fmpath bolis; do
    local bin=""
    bin="$(command -v "${tool}" || true)"
    if [[ -z "${bin}" && -x "${HOME}/.local/bin/${tool}" ]]; then
      bin="${HOME}/.local/bin/${tool}"
    fi
    if [[ -z "${bin}" && -x "${HOME}/dev/Go/bin/${tool}" ]]; then
      bin="${HOME}/dev/Go/bin/${tool}"
    fi
    if [[ -n "${bin}" ]]; then
      cp -f "${bin}" "${TOOLS_DIR}/${tool}"
      chmod 0755 "${TOOLS_DIR}/${tool}"
    fi
  done
}

sandbox_exists() {
  sbx ls --no-input --json 2>/dev/null | python3 -c '
import json, sys
name = sys.argv[1]
data = json.load(sys.stdin)
items = data if isinstance(data, list) else data.get("sandboxes", data.get("vms", []))
sys.exit(0 if any(isinstance(x, dict) and x.get("name") == name for x in items) else 1)
' "${SBX_NAME}"
}

cmd_init() {
  need_sbx
  ensure_toolchain_and_tools

  if sandbox_exists; then
    echo "[opencode-sbx] Sandbox '${SBX_NAME}' already exists."
    return 0
  fi

  echo "[opencode-sbx] Creating isolated sandbox '${SBX_NAME}'..."
  sbx create --no-input \
    --name "${SBX_NAME}" \
    opencode \
    "${REPO_ROOT}" \
    "${CACHE_ROOT}/zig-global:/cache/perithek/zig-global" \
    "${CACHE_ROOT}/zig-local:/cache/perithek/zig-local" \
    "${CACHE_ROOT}/toolchain:/cache/perithek/toolchain:ro" \
    "${TOOLS_DIR}:/cache/perithek/tools:ro"
}

resolve_workdir() {
  local raw="${1:-${REPO_ROOT}}"
  local abs
  if [[ "${raw}" = /* ]]; then
    abs="$(cd -- "${raw}" && pwd)"
  else
    abs="$(cd -- "${REPO_ROOT}/${raw}" && pwd)"
  fi
  case "${abs}" in
    "${REPO_ROOT}"|"${REPO_ROOT}"/*) printf '%s' "${abs}" ;;
    *)
      echo "error: workdir '${raw}' escapes repository root '${REPO_ROOT}'" >&2
      exit 2
      ;;
  esac
}

cmd_run() {
  need_sbx
  local workdir="${REPO_ROOT}"
  local model="${MODEL}"
  local prompt_file=""
  local title=""
  local prompt=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --workdir|-w)
        workdir="${2:-}"
        shift 2
        ;;
      --model|-m)
        model="${2:-}"
        shift 2
        ;;
      --prompt-file|-f)
        prompt_file="${2:-}"
        shift 2
        ;;
      --title|-t)
        title="${2:-}"
        shift 2
        ;;
      --)
        shift
        prompt="$*"
        break
        ;;
      *)
        prompt="${prompt:+${prompt} }$1"
        shift
        ;;
    esac
  done

  if [[ -n "${prompt_file}" ]]; then
    [[ -f "${prompt_file}" ]] || { echo "error: prompt file not found: ${prompt_file}" >&2; exit 2; }
    prompt="$(cat "${prompt_file}")"
  fi
  if [[ -z "${prompt}" ]]; then
    echo "error: prompt is required (via --prompt-file or positional args)" >&2
    exit 2
  fi

  local abs_workdir
  abs_workdir="$(resolve_workdir "${workdir}")"
  cmd_init >/dev/null

  local oc_args=(opencode run --auto --archived -m "${model}")
  if [[ -n "${title}" ]]; then
    oc_args+=(--title "${title}")
  fi
  oc_args+=("${prompt}")

  # Preserve sandbox's existing PATH while prepending read-only Zig + spec tools.
  exec sbx exec --no-input \
    -w "${abs_workdir}" \
    -e "PERITHEK_CACHE_DIR=/cache/perithek" \
    -e "PERITHEK_ZIG_MODE=local" \
    -e "ZIG_GLOBAL_CACHE_DIR=/cache/perithek/zig-global" \
    -e "ZIG_LOCAL_CACHE_DIR=/cache/perithek/zig-local" \
    "${SBX_NAME}" \
    env "PATH=/cache/perithek/toolchain/zig-${ZIG_VERSION}:/cache/perithek/tools:/home/agent/.opencode/bin:/home/agent/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    "${oc_args[@]}"
}

cmd_exec() {
  need_sbx
  local workdir="${REPO_ROOT}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --workdir|-w)
        workdir="${2:-}"
        shift 2
        ;;
      --)
        shift
        break
        ;;
      *)
        break
        ;;
    esac
  done
  [[ $# -gt 0 ]] || { echo "usage: $0 exec [--workdir <path>] -- <command...>" >&2; exit 2; }
  local abs_workdir
  abs_workdir="$(resolve_workdir "${workdir}")"
  cmd_init >/dev/null

  exec sbx exec --no-input \
    -w "${abs_workdir}" \
    -e "PERITHEK_CACHE_DIR=/cache/perithek" \
    -e "PERITHEK_ZIG_MODE=local" \
    -e "ZIG_GLOBAL_CACHE_DIR=/cache/perithek/zig-global" \
    -e "ZIG_LOCAL_CACHE_DIR=/cache/perithek/zig-local" \
    "${SBX_NAME}" \
    env "PATH=/cache/perithek/toolchain/zig-${ZIG_VERSION}:/cache/perithek/tools:/home/agent/.opencode/bin:/home/agent/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    "$@"
}

cmd_status() {
  need_sbx
  sbx inspect --no-input "${SBX_NAME}"
}

cmd_rm() {
  need_sbx
  sbx rm --no-input --force "${SBX_NAME}"
}

CMD="${1:-}"
shift || true

case "${CMD}" in
  init)   cmd_init "$@" ;;
  run)    cmd_run "$@" ;;
  exec)   cmd_exec "$@" ;;
  status) cmd_status "$@" ;;
  rm)     cmd_rm "$@" ;;
  --help|-h|"")
    sed -n '2,18p' "$0"
    exit 0
    ;;
  *)
    echo "error: unknown subcommand '${CMD}' (expected init|run|exec|status|rm)" >&2
    exit 2
    ;;
esac
