# syntax=docker/dockerfile:1.7

ARG ZIG_VERSION=0.17.1

# -----------------------------------------------------------------------------
# Stage 1: Minimal pinned Zig toolchain (multi-arch: amd64 / arm64)
# -----------------------------------------------------------------------------
FROM debian:bookworm-slim AS toolchain

ARG ZIG_VERSION
ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        xz-utils \
        pkg-config \
        libc6-dev \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    case "${TARGETARCH}" in \
        amd64) ZIG_ARCH="x86_64" ;; \
        arm64) ZIG_ARCH="aarch64" ;; \
        *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    TARBALL="zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz"; \
    curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/${TARBALL}" -o "/tmp/${TARBALL}"; \
    mkdir -p /opt/zig; \
    tar -xJf "/tmp/${TARBALL}" -C /opt/zig --strip-components=1; \
    rm -f "/tmp/${TARBALL}"; \
    ln -s /opt/zig/zig /usr/local/bin/zig; \
    zig version

# Shared cache directories writable by any non-root --user UID:GID
RUN mkdir -p /cache/zig-global /cache/zig-local /cache/kcov /tmp/perithek-home /workspace \
    && chmod 1777 /cache /cache/zig-global /cache/zig-local /cache/kcov /tmp/perithek-home

ENV ZIG_GLOBAL_CACHE_DIR=/cache/zig-global \
    ZIG_LOCAL_CACHE_DIR=/cache/zig-local \
    XDG_CACHE_HOME=/cache \
    XDG_CONFIG_HOME=/tmp/perithek-home/.config \
    HOME=/tmp/perithek-home

WORKDIR /workspace

# -----------------------------------------------------------------------------
# Stage 2: Default dev & test image (Zig + POSIX PTY tools + linters)
# -----------------------------------------------------------------------------
FROM toolchain AS test

RUN apt-get update && apt-get install -y --no-install-recommends \
        git \
        jq \
        python3 \
        shellcheck \
        util-linux \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["zig"]
CMD ["build", "test"]

# -----------------------------------------------------------------------------
# Stage 3: Coverage image (adds kcov for Zig test binary coverage reports)
# -----------------------------------------------------------------------------
FROM test AS coverage

RUN apt-get update && apt-get install -y --no-install-recommends \
        kcov \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["/bin/bash", "-c"]
CMD ["scripts/coverage.sh"]
