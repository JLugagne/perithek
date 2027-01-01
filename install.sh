#!/bin/sh
# Install perithek from GitHub Releases with SHA256 checksum verification.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | PERITHEK_VERSION=v0.1.0 sh
#
# Environment variables:
#   PERITHEK_REPO         GitHub repository (default: JLugagne/perithek)
#   PERITHEK_VERSION      Release tag to install, e.g. v0.1.0 or latest (default: latest)
#   PERITHEK_INSTALL_DIR  Destination directory (default: $HOME/.local/bin)
set -eu

REPO="${PERITHEK_REPO:-JLugagne/perithek}"
VERSION="${PERITHEK_VERSION:-latest}"
INSTALL_DIR="${PERITHEK_INSTALL_DIR:-${HOME}/.local/bin}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'perithek install error: required command not found: %s\n' "$1" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd mktemp

detect_os() {
  case "$(uname -s)" in
    Linux)  printf 'linux' ;;
    Darwin) printf 'macos' ;;
    *)
      printf 'perithek install error: unsupported OS: %s\n' "$(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  printf 'x86_64' ;;
    aarch64|arm64) printf 'aarch64' ;;
    *)
      printf 'perithek install error: unsupported architecture: %s\n' "$(uname -m)" >&2
      exit 1
      ;;
  esac
}

resolve_version() {
  if [ "$VERSION" != "latest" ]; then
    case "$VERSION" in
      v*) printf '%s' "$VERSION" ;;
      *)  printf 'v%s' "$VERSION" ;;
    esac
    return 0
  fi

  # Follow /releases/latest redirect (avoids GitHub REST API unauthenticated rate limits).
  effective_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  tag="${effective_url##*/}"
  if [ -z "$tag" ] || [ "$tag" = "latest" ] || [ "$tag" = "releases" ]; then
    printf 'perithek install error: could not resolve latest release tag for %s\n' "$REPO" >&2
    exit 1
  fi
  printf '%s' "$tag"
}

verify_sha256() {
  file="$1"
  expected="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    printf 'perithek install error: neither sha256sum nor shasum is available\n' >&2
    exit 1
  fi
  if [ "$actual" != "$expected" ]; then
    printf 'perithek install error: checksum mismatch for %s\n  expected: %s\n  actual:   %s\n' "$file" "$expected" "$actual" >&2
    exit 1
  fi
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
TAG="$(resolve_version)"

ARCHIVE="perithek-${TAG}-${ARCH}-${OS}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

printf 'Installing perithek %s (%s-%s)...\n' "$TAG" "$ARCH" "$OS"
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED_SHA" ]; then
  printf 'perithek install error: %s not listed in SHA256SUMS\n' "$ARCHIVE" >&2
  exit 1
fi

verify_sha256 "${TMP_DIR}/${ARCHIVE}" "$EXPECTED_SHA"

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
if [ ! -f "${TMP_DIR}/perithek" ]; then
  printf 'perithek install error: archive did not contain perithek binary\n' >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
STAGE_BIN="${INSTALL_DIR}/.perithek.tmp.$$"
cp "${TMP_DIR}/perithek" "${STAGE_BIN}"
chmod 0755 "${STAGE_BIN}"
mv -f "${STAGE_BIN}" "${INSTALL_DIR}/perithek"

printf 'Installed perithek %s to %s/perithek\n' "$TAG" "$INSTALL_DIR"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf 'Note: add %s to your PATH:\n  export PATH="%s:%s"\n' "$INSTALL_DIR" "$INSTALL_DIR" "\$PATH"
    ;;
esac
