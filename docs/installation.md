# Installation Guide

This guide covers installing **Perithek**, setting up shell integration, building from source, and upgrading.

## Prerequisites

- **Supported platforms:**
  - Linux (`x86_64`, `aarch64`) — statically linked musl binaries
  - macOS (`x86_64`, `aarch64`)
- **Docker Sandboxes (`sbx`):** Installed and available on your `PATH` (tested with `sbx v0.54.1`).
- **Terminal emulator:** A POSIX terminal supporting 24-bit truecolor and alternate screen (for example Ghostty, Alacritty, Kitty, WezTerm, or iTerm2).
- **Installer tools:** `curl`, `tar`, `mktemp`, and `sha256sum` or `shasum` (for the one-line installer).

---

## Quick Install (Recommended)

Run the POSIX installer script from GitHub Releases. It detects your OS and architecture, verifies the archive's SHA-256 checksum against `SHA256SUMS`, and installs the binary atomically:

```sh
curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | sh
```

By default, `perithek` is installed to `$HOME/.local/bin/perithek`.

### Installer Options

You can customize the installation using environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `PERITHEK_VERSION` | `latest` | Specific release tag to install (e.g. `v0.1.0` or `0.1.0`). |
| `PERITHEK_INSTALL_DIR` | `$HOME/.local/bin` | Destination directory for the `perithek` binary. |
| `PERITHEK_REPO` | `JLugagne/perithek` | GitHub repository (`owner/repo`) to download from. |

Example — install a pinned version into `/usr/local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | \
  PERITHEK_VERSION=v0.1.0 PERITHEK_INSTALL_DIR=/usr/local/bin sh
```

### Adding `~/.local/bin` to `PATH`

If `$HOME/.local/bin` is not yet in your `PATH`, add it to your shell profile:

```sh
# bash (~/.bashrc) or zsh (~/.zshrc)
export PATH="$HOME/.local/bin:$PATH"
```

```fish
# fish (~/.config/fish/config.fish)
fish_add_path "$HOME/.local/bin"
```

---

## Manual Install from GitHub Releases

1. Download the tarball matching your platform and `SHA256SUMS` from the [Releases page](https://github.com/JLugagne/perithek/releases):
   - `perithek-<TAG>-x86_64-linux.tar.gz`
   - `perithek-<TAG>-aarch64-linux.tar.gz`
   - `perithek-<TAG>-x86_64-macos.tar.gz`
   - `perithek-<TAG>-aarch64-macos.tar.gz`
2. Verify the checksum:
   ```sh
   # Linux
   sha256sum -c --ignore-missing SHA256SUMS

   # macOS
   shasum -a 256 -c --ignore-missing SHA256SUMS
   ```
   `SHA256SUMS` comes from the same release as the archive, so it detects
   corruption but does not prove release origin. If you have the GitHub CLI,
   verify the GitHub build provenance attestation as well:
   ```sh
   gh attestation verify perithek-<TAG>-<ARCH>-<OS>.tar.gz --repo JLugagne/perithek
   ```
3. Extract and place the binary on your `PATH`:
   ```sh
   tar -xzf perithek-<TAG>-<ARCH>-<OS>.tar.gz
   install -m 0755 perithek "$HOME/.local/bin/perithek"
   ```

---

## Building from Source

Perithek targets **Zig `0.17.1`** (pinned in `.zig-version` and `build.zig.zon`) and enforces `ReleaseSafe` for release binaries.

### Option A: Native Zig `0.17.1`

```sh
git clone https://github.com/JLugagne/perithek.git
cd perithek
zig build release
```

The compiled binary is written to `zig-out/bin/perithek`. Copy it to a directory in your `PATH`:

```sh
install -m 0755 zig-out/bin/perithek "$HOME/.local/bin/perithek"
```

### Option B: Docker Toolchain (no local Zig required)

If you have Docker installed, `make release` automatically builds and runs the pinned Zig `0.17.1` toolchain image via `scripts/zig-run.sh`:

```sh
git clone https://github.com/JLugagne/perithek.git
cd perithek
make release
install -m 0755 zig-out/bin/perithek "$HOME/.local/bin/perithek"
```

---

## Verify Installation

```sh
perithek --version
perithek --help
```

---

## Shell Integration & Tab Completions

Perithek generates shell initialization scripts and tab completions for **bash**, **zsh**, and **fish**.

### Full Setup (Agent Wrappers + Completions)

By default, `perithek init <shell>` defines shell functions for 15 popular coding agents (`claude`, `opencode`, `codex`, `gemini`, `copilot`, `cursor-agent`, `vibe`, `pi`, `aider`, `amp`, `cline`, `goose`, `crush`, `droid`, `qwen`) that forward directly to `perithek run --agent <agent> -- "$@"`, along with tab completion for `perithek`:

**Bash** — add to `~/.bashrc`:
```bash
eval "$(perithek init bash)"
```

**Zsh** — add to `~/.zshrc`:
```zsh
eval "$(perithek init zsh)"
```

**Fish** — add to `~/.config/fish/config.fish`:
```fish
perithek init fish | source
```

> **Tip:** To customize which agent wrapper functions `perithek init` generates, set the `"agents"` list in `~/.config/perithek/config.json` (see [Host Configuration](usage.md#host-configuration-configjson)).
>
> **Bypassing a wrapper:** Run `command claude ...` (or `command opencode ...`) to invoke the underlying host binary directly.

### Completions Only (No Agent Wrappers)

If you only want tab completions for `perithek` without defining agent wrapper functions:

```bash
# bash (~/.bashrc)
eval "$(perithek init bash --no-wrappers)"
# or: eval "$(perithek completion bash)"

# zsh (~/.zshrc)
eval "$(perithek init zsh --no-wrappers)"
# or: eval "$(perithek completion zsh)"

# fish (~/.config/fish/config.fish)
perithek init fish --no-wrappers | source
# or: perithek completion fish | source
```

---

## Upgrading & Uninstalling

### Upgrade

Re-run the installer script to atomically replace your installed binary with the latest release:

```sh
curl -fsSL https://raw.githubusercontent.com/JLugagne/perithek/main/install.sh | sh
```

### Uninstall

Remove the binary (and optionally your host configuration and templates):

```sh
rm -f "${PERITHEK_INSTALL_DIR:-$HOME/.local/bin}/perithek"

# Optional: remove host config and templates
rm -rf "${XDG_CONFIG_HOME:-$HOME/.config}/perithek"
```

Remember to remove the `perithek init` / `perithek completion` line from your shell profile if you added one.
