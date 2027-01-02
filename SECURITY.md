# Security Policy

## Supported Versions

Security fixes (including CVE patches for dependencies, CI actions, and base container images) are applied to the latest release on `main` and shipped immediately via automated patch releases.

| Version | Supported |
| --- | --- |
| Latest `v0.x` release (`main`) | :white_check_mark: |
| Older `v0.x` releases | :x: (run `perithek upgrade`) |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately using [GitHub Security Advisories](https://github.com/JLugagne/perithek/security/advisories/new).

Please include:
- A clear description of the vulnerability and affected component (e.g., input validation, PTY handling, secret memory zeroization, YAML/sidecar parsing, or release verification).
- Minimal reproduction steps or proof-of-concept input.
- Affected `perithek` version (`perithek --version`), `sbx` version (`sbx version`), OS, and architecture.

### Response & Disclosure Timeline

- **Acknowledgment**: within **48 hours**.
- **Triage & severity assessment**: within **5 business days**.
- **CVE remediation**: Critical and High dependency/runtime CVEs are patched and tagged immediately via automated security updates and `ReleaseSafe` builds.
- **Coordinated disclosure**: We will credit reporters in the GitHub Security Advisory and release notes unless anonymity is requested.

## Security Architecture

Perithek is designed with defense-in-depth between the host terminal and isolated Docker Sandboxes (`sbx`):

- **Direct `argv` execution**: Zero `/bin/sh -c` wrappers on the host (`SEC-INP-001`, `ADR-0002`).
- **Strict input & display hygiene**: All untrusted daemon events, hostnames, paths, and identifiers are validated against flag/path injection and sanitized against ANSI/OSC/C1/bidi escape injection (`SEC-INP-001`, `SEC-DSP-001`).
- **Secret memory zeroization**: Static secrets are piped strictly over `stdin`, never written to `sbxenv.yaml`, and wiped with `std.crypto.secureZero` (`SEC-MEM-001`).
- **Host-only configuration protection**: `sandboxOptions.writableEnvFiles: false` is enforced on every `sbxenv.yaml` write, and `.perithek.yaml` sidecar settings are validated strictly on the host before any `sbx` invocation.
- **Explicit host-user authorization**: Background daemon events and guest output can never trigger host mutations or grant network access (`SEC-AUT-001`). Perithek validates command-secret executable containment and never passes `--force`, `--no-input`, or `--skip-host-commands` to interactive `sbx env run`, so `sbx` retains its environment-plan approval prompt for host commands declared by an untrusted `sbxenv.yaml`.
- **Hardened releases**: Official binaries are compiled with Zig `ReleaseSafe` (`TDR-0004`) and verified against `SHA256SUMS` during install and `perithek upgrade`. Release archives also receive GitHub build provenance attestations so users can verify origin independently of the release checksum file (`gh attestation verify <tarball> --repo JLugagne/perithek`).

## Automated CVE & Dependency Updates

- **Immediate CVE fixes**: Dependabot Security Updates and daily advisory checks open immediate pull requests for vulnerable dependencies, auto-merge once CI passes, and automatically tag & publish a new patch release. Advisory checks match published vulnerable version ranges against the pinned version before labeling a security fix or allowing a major-version jump.
- **Weekly maintenance**: Dependabot (GitHub Actions & Docker) and the Zig `build.zig.zon` dependency workflow run every Monday at 06:00 UTC, auto-merging passing patch/minor updates and tagging a fresh release.
