#!/usr/bin/env bash
# Configure this git clone (and all its worktrees) to use tracked .githooks/.
# Usage: scripts/install-hooks.sh
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

chmod +x "${REPO_ROOT}/.githooks/"*
git -C "${REPO_ROOT}" config core.hooksPath .githooks

echo "[hooks] Configured git core.hooksPath=.githooks"
echo "[hooks] Active hooks: $(ls -1 "${REPO_ROOT}/.githooks" | tr '\n' ' ')"
