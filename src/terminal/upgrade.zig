const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");

/// Maximum compressed release archive size accepted from the network (`TRM-CLI-003.I4`).
pub const max_archive_bytes: usize = 64 * 1024 * 1024;
/// Maximum `SHA256SUMS` response size accepted from the network.
pub const max_checksums_bytes: usize = 256 * 1024;
/// Maximum decompressed tar stream size accepted during extraction.
pub const max_tar_bytes: usize = 64 * 1024 * 1024;
/// Maximum `perithek` binary size accepted during extraction.
pub const max_binary_bytes: usize = 64 * 1024 * 1024;

/// Canonical GitHub Releases latest endpoint (`TRM-CLI-003.I2`).
pub const latest_release_url = "https://github.com/JLugagne/perithek/releases/latest";
/// Canonical GitHub Releases download base (`TRM-CLI-003.I2`, `I3`).
pub const release_download_base = "https://github.com/JLugagne/perithek/releases/download";

/// Usage text printed to stderr on upgrade argument errors (`TRM-CLI-003.E2`).
pub const usage_text =
    \\Usage: perithek upgrade [--check] [--version <tag>]
    \\
    \\Flags:
    \\  --check           Report current and latest versions without modifying the binary
    \\  --version <tag>   Upgrade to a specific release tag (vX.Y.Z)
    \\
    \\Release tags match ^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$.
    \\
;

/// Explicit error set for upgrade arguments (`TRM-CLI-003.E2`).
pub const ParseError = error{
    OutOfMemory,
    MissingVersionValue,
    InvalidVersion,
    UnsupportedFlag,
    UnexpectedArgument,
    DuplicateFlag,
    HelpRequested,
};

/// Parsed `perithek upgrade` options (`TRM-CLI-003.I1`).
pub const Options = struct {
    check: bool = false,
    version: ?[]const u8 = null,
};

/// Explicit domain error set for the self-upgrade subsystem.
pub const Error = error{
    OutOfMemory,
    InvalidTag,
    UnsupportedPlatform,
    InsecureUrl,
    DownloadTooLarge,
    BadHttpStatus,
    NetworkError,
    InvalidResponse,
    ChecksumEntryMissing,
    ChecksumMismatch,
    InvalidArchive,
    ArchiveTooLarge,
    PathTraversal,
    MissingBinary,
    WriteFailed,
    FsyncFailed,
    RenameFailed,
};

/// Runtime port for resolving the latest release tag and downloading release
/// assets over HTTPS only (`TRM-CLI-003.I2`, `I4`, `I7`).
pub const Fetcher = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        resolveLatestTag: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) Error![]u8,
        downloadBytes: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, url: []const u8, max_bytes: usize) Error![]u8,
    };

    pub fn resolveLatestTag(self: Fetcher, allocator: std.mem.Allocator) Error![]u8 {
        return self.vtable.resolveLatestTag(self.ctx, allocator);
    }

    pub fn downloadBytes(self: Fetcher, allocator: std.mem.Allocator, url: []const u8, max_bytes: usize) Error![]u8 {
        try validateHttpsUrl(url);
        if (max_bytes == 0) return error.DownloadTooLarge;
        return self.vtable.downloadBytes(self.ctx, allocator, url, max_bytes);
    }
};

/// Fault-injection hooks for atomic install testing (`TRM-CLI-003.E3`).
pub const Fault = enum { none, temp_create, write, chmod, fsync, rename };

/// Test hooks for install failure simulation.
pub const Hooks = struct {
    fault: Fault = .none,
};

/// Host platform descriptor used for release asset selection (`TRM-CLI-003.I3`).
pub const Platform = struct {
    os: []const u8,
    arch: []const u8,
};

/// Limits bounding tar extraction.
pub const ExtractLimits = struct {
    max_tar_bytes: usize = max_tar_bytes,
    max_binary_bytes: usize = max_binary_bytes,
};

/// Output sink port used for sanitized stdout/stderr writes (`SEC-DSP-001`).
pub const Output = struct {
    ctx: *anyopaque,
    write_out: *const fn (ctx: *anyopaque, bytes: []const u8) void,
    write_err: *const fn (ctx: *anyopaque, bytes: []const u8) void,

    pub fn out(self: Output, bytes: []const u8) void {
        self.write_out(self.ctx, bytes);
    }

    pub fn err(self: Output, bytes: []const u8) void {
        self.write_err(self.ctx, bytes);
    }
};

/// Options for `execute`.
pub const ExecuteOptions = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    fetcher: Fetcher,
    options: Options,
    current_version: []const u8,
    exe_path: []const u8,
    platform: ?Platform = null,
    hooks: Hooks = .{},
    output: Output,
};

/// Deterministic offline fetcher test double (`TRM-CLI-003.I2`, `I4`, `I7`).
pub const FakeFetcher = struct {
    latest_tag: []const u8 = "v0.2.0",
    resolve_error: ?Error = null,
    checksums: []const u8 = "",
    checksums_error: ?Error = null,
    archive: []const u8 = "",
    archive_error: ?Error = null,
    resolve_calls: usize = 0,
    download_calls: usize = 0,
    url_count: usize = 0,
    urls: [8][512]u8 = undefined,
    url_lens: [8]usize = @splat(0),

    pub fn fetcher(self: *FakeFetcher) Fetcher {
        return .{ .ctx = self, .vtable = &vtable };
    }

    pub fn urlAt(self: *const FakeFetcher, index: usize) []const u8 {
        return self.urls[index][0..self.url_lens[index]];
    }

    fn recordUrl(self: *FakeFetcher, url: []const u8) void {
        if (self.url_count >= self.urls.len) return;
        const n = @min(url.len, self.urls[self.url_count].len);
        @memcpy(self.urls[self.url_count][0..n], url[0..n]);
        self.url_lens[self.url_count] = n;
        self.url_count += 1;
    }

    fn resolveLatestTag(ctx: *anyopaque, allocator: std.mem.Allocator) Error![]u8 {
        const self: *FakeFetcher = @ptrCast(@alignCast(ctx));
        self.resolve_calls += 1;
        if (self.resolve_error) |e| return e;
        return allocator.dupe(u8, self.latest_tag) catch return error.OutOfMemory;
    }

    fn downloadBytes(ctx: *anyopaque, allocator: std.mem.Allocator, url: []const u8, max_bytes: usize) Error![]u8 {
        const self: *FakeFetcher = @ptrCast(@alignCast(ctx));
        self.download_calls += 1;
        self.recordUrl(url);
        const is_sums = std.mem.endsWith(u8, url, "/SHA256SUMS");
        if (is_sums) {
            if (self.checksums_error) |e| return e;
            if (self.checksums.len > max_bytes) return error.DownloadTooLarge;
            return allocator.dupe(u8, self.checksums) catch return error.OutOfMemory;
        }
        if (self.archive_error) |e| return e;
        if (self.archive.len > max_bytes) return error.DownloadTooLarge;
        return allocator.dupe(u8, self.archive) catch return error.OutOfMemory;
    }

    const vtable = Fetcher.VTable{
        .resolveLatestTag = resolveLatestTag,
        .downloadBytes = downloadBytes,
    };
};

/// Production pure-Zig HTTPS fetcher backed by `std.http.Client`
/// (`TRM-CLI-003.I2`, `I7`). Invokes zero command shells and zero `sbx`
/// processes; runs without a TTY.
pub const PureHttpFetcher = struct {
    io: std.Io,

    pub fn init(io: std.Io) PureHttpFetcher {
        return .{ .io = io };
    }

    pub fn fetcher(self: *PureHttpFetcher) Fetcher {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable = Fetcher.VTable{
        .resolveLatestTag = resolveLatestTag,
        .downloadBytes = downloadBytes,
    };

    fn resolveLatestTag(ctx: *anyopaque, allocator: std.mem.Allocator) Error![]u8 {
        const self: *PureHttpFetcher = @ptrCast(@alignCast(ctx));
        var client: std.http.Client = .{ .allocator = allocator, .io = self.io };
        defer client.deinit();
        const uri = std.Uri.parse(latest_release_url) catch return error.InvalidResponse;
        var req = client.request(.GET, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .headers = .{ .accept_encoding = .omit },
        }) catch return error.NetworkError;
        defer req.deinit();
        req.sendBodiless() catch return error.NetworkError;
        var redirect_buffer: [8192]u8 = undefined;
        const response = req.receiveHead(&redirect_buffer) catch return error.NetworkError;
        if (!isFollowableRedirect(response.head.status)) return error.BadHttpStatus;
        if (response.head.content_encoding != .identity) return error.InvalidResponse;
        const location = response.head.location orelse return error.InvalidResponse;
        const tag = try extractLatestTag(location);
        if (!validateTag(tag)) return error.InvalidTag;
        return allocator.dupe(u8, tag) catch return error.OutOfMemory;
    }

    fn downloadBytes(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
        max_bytes: usize,
    ) Error![]u8 {
        try validateHttpsUrl(url);
        if (max_bytes == 0) return error.DownloadTooLarge;
        const self: *PureHttpFetcher = @ptrCast(@alignCast(ctx));
        var client: std.http.Client = .{ .allocator = allocator, .io = self.io };
        defer client.deinit();

        var current = allocator.dupe(u8, url) catch return error.OutOfMemory;
        defer allocator.free(current);
        var redirects: usize = 0;

        while (true) {
            const uri = std.Uri.parse(current) catch return error.InvalidResponse;
            var req = client.request(.GET, uri, .{
                .redirect_behavior = .unhandled,
                .keep_alive = false,
                .headers = .{ .accept_encoding = .omit },
            }) catch return error.NetworkError;
            defer req.deinit();
            req.sendBodiless() catch return error.NetworkError;
            var redirect_buffer: [8192]u8 = undefined;
            var response = req.receiveHead(&redirect_buffer) catch return error.NetworkError;
            const status = response.head.status;

            if (isFollowableRedirect(status)) {
                redirects += 1;
                if (redirects > 5) return error.NetworkError;
                const location = response.head.location orelse return error.InvalidResponse;
                const next = try resolveRedirectUrl(allocator, current, location);
                allocator.free(current);
                current = next;
                continue;
            }
            if (status.class() != .success) return error.BadHttpStatus;
            if (response.head.content_encoding != .identity) return error.InvalidResponse;
            if (response.head.content_length) |len| {
                if (len > max_bytes) return error.DownloadTooLarge;
            }

            var transfer_buffer: [64]u8 = undefined;
            const reader = response.reader(&transfer_buffer);
            var result: std.ArrayList(u8) = .empty;
            errdefer result.deinit(allocator);
            var chunk: [8192]u8 = undefined;
            while (true) {
                const n = reader.readSliceShort(&chunk) catch return error.NetworkError;
                if (n == 0) break;
                if (n > max_bytes - result.items.len) return error.DownloadTooLarge;
                result.appendSlice(allocator, chunk[0..n]) catch return error.OutOfMemory;
            }
            return result.toOwnedSlice(allocator) catch return error.OutOfMemory;
        }
    }
};

fn isFollowableRedirect(status: std.http.Status) bool {
    return switch (status) {
        .moved_permanently, .found, .see_other, .temporary_redirect, .permanent_redirect => true,
        else => false,
    };
}

fn extractLatestTag(location: []const u8) Error![]const u8 {
    if (std.mem.startsWith(u8, location, "http://")) return error.InsecureUrl;
    if (!std.mem.startsWith(u8, location, "https://") and std.mem.indexOf(u8, location, "://") != null) {
        return error.InsecureUrl;
    }
    const rel_prefix = "/JLugagne/perithek/releases/tag/";
    const abs_prefix = "https://github.com/JLugagne/perithek/releases/tag/";
    if (std.mem.startsWith(u8, location, rel_prefix)) return location[rel_prefix.len..];
    if (std.mem.startsWith(u8, location, abs_prefix)) return location[abs_prefix.len..];
    return error.InvalidResponse;
}

fn resolveRedirectUrl(
    allocator: std.mem.Allocator,
    current: []const u8,
    location: []const u8,
) Error![]u8 {
    if (location.len == 0) return error.InvalidResponse;
    if (std.mem.startsWith(u8, location, "//")) return error.InsecureUrl;
    var next: []u8 = undefined;
    if (std.mem.startsWith(u8, location, "https://")) {
        next = allocator.dupe(u8, location) catch return error.OutOfMemory;
    } else if (std.mem.startsWith(u8, location, "http://") or
        std.mem.indexOf(u8, location, "://") != null)
    {
        return error.InsecureUrl;
    } else if (location[0] == '/') {
        const scheme_end = std.mem.indexOf(u8, current, "://") orelse return error.InvalidResponse;
        const host_start = scheme_end + 3;
        var origin_end = current.len;
        for (current[host_start..], host_start..) |c, idx| {
            if (c == '/' or c == '?' or c == '#') {
                origin_end = idx;
                break;
            }
        }
        if (origin_end <= host_start) return error.InvalidResponse;
        const origin = current[0..origin_end];
        next = std.fmt.allocPrint(allocator, "{s}{s}", .{ origin, location }) catch return error.OutOfMemory;
    } else {
        return error.InvalidResponse;
    }
    errdefer allocator.free(next);
    try validateHttpsUrl(next);
    return next;
}

/// Parses `perithek upgrade` flags without performing any I/O or network calls.
/// @implements(TRM-CLI-003.I1#e3949e54)
/// @implements(TRM-CLI-003.E2#bd6603d9)
pub fn parseUpgradeArgs(allocator: std.mem.Allocator, args: []const []const u8) ParseError!Options {
    _ = allocator;
    var options = Options{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const tok = args[i];
        if (std.mem.eql(u8, tok, "--check")) {
            if (options.check) return error.DuplicateFlag;
            options.check = true;
            continue;
        }
        if (std.mem.eql(u8, tok, "--help") or std.mem.eql(u8, tok, "-h")) {
            return error.HelpRequested;
        }
        if (std.mem.eql(u8, tok, "--version")) {
            if (options.version != null) return error.DuplicateFlag;
            if (i + 1 >= args.len) return error.MissingVersionValue;
            const value = args[i + 1];
            if (value.len == 0 or value[0] == '-') return error.InvalidVersion;
            if (!validateTag(value)) return error.InvalidVersion;
            options.version = value;
            i += 1;
            continue;
        }
        if (tok.len > 0 and tok[0] == '-') return error.UnsupportedFlag;
        return error.UnexpectedArgument;
    }
    return options;
}

/// Validates a release tag against `^v[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$`.
/// @implements(TRM-CLI-003.I1#e3949e54)
pub fn validateTag(tag: []const u8) bool {
    if (tag.len < 6 or tag[0] != 'v') return false;
    var i: usize = 1;
    for (0..3) |component| {
        const start = i;
        while (i < tag.len and std.ascii.isDigit(tag[i])) : (i += 1) {}
        if (i == start) return false;
        if (component < 2) {
            if (i >= tag.len or tag[i] != '.') return false;
            i += 1;
        }
    }
    if (i == tag.len) return true;
    if (tag[i] != '-' and tag[i] != '.') return false;
    i += 1;
    if (i >= tag.len) return false;
    while (i < tag.len) : (i += 1) {
        const c = tag[i];
        if (!(std.ascii.isAlphanumeric(c) or c == '.')) return false;
    }
    return true;
}

/// Enforces strict lowercase `https://` URL syntax (`TRM-CLI-003.I2`).
/// @implements(TRM-CLI-003.I2#eb60e797)
pub fn validateHttpsUrl(url: []const u8) Error!void {
    const prefix = "https://";
    if (!std.mem.startsWith(u8, url, prefix) or url.len <= prefix.len) return error.InsecureUrl;
    for (url) |b| {
        if (b <= 0x20 or b >= 0x7f) return error.InsecureUrl;
    }
    const uri = std.Uri.parse(url) catch return error.InsecureUrl;
    if (!std.mem.eql(u8, uri.scheme, "https")) return error.InsecureUrl;
    if (uri.host == null) return error.InsecureUrl;
}

/// Selects the release asset name `perithek-<tag>-<arch>-<os>.tar.gz`.
/// @implements(TRM-CLI-003.I3#5bfbc4e1)
pub fn selectAssetName(
    allocator: std.mem.Allocator,
    tag: []const u8,
    os_tag: []const u8,
    arch_tag: []const u8,
) Error![]u8 {
    if (!validateTag(tag)) return error.InvalidTag;
    const os_ok = std.mem.eql(u8, os_tag, "linux") or std.mem.eql(u8, os_tag, "macos");
    if (!os_ok) return error.UnsupportedPlatform;
    const arch_ok = std.mem.eql(u8, arch_tag, "x86_64") or std.mem.eql(u8, arch_tag, "aarch64");
    if (!arch_ok) return error.UnsupportedPlatform;
    return std.fmt.allocPrint(allocator, "perithek-{s}-{s}-{s}.tar.gz", .{ tag, arch_tag, os_tag }) catch error.OutOfMemory;
}

/// Returns the current host's release OS/architecture tags.
/// @implements(TRM-CLI-003.I3#5bfbc4e1)
pub fn hostPlatform() Error!Platform {
    const os_tag: []const u8 = switch (builtin.os.tag) {
        .linux => "linux",
        .macos => "macos",
        else => return error.UnsupportedPlatform,
    };
    const arch_tag: []const u8 = switch (builtin.cpu.arch) {
        .x86_64 => "x86_64",
        .aarch64 => "aarch64",
        else => return error.UnsupportedPlatform,
    };
    return .{ .os = os_tag, .arch = arch_tag };
}

fn constantTimeEqual(a: [32]u8, b: [32]u8) bool {
    var diff: u8 = 0;
    for (0..32) |i| diff |= a[i] ^ b[i];
    return diff == 0;
}

fn lowerHexValue(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    return null;
}

/// Finds the lowercase-hex SHA-256 digest for `asset_name` in `SHA256SUMS`.
/// @implements(TRM-CLI-003.I4#43dab7ee)
pub fn findAssetChecksum(
    allocator: std.mem.Allocator,
    checksums: []const u8,
    asset_name: []const u8,
) Error!?[32]u8 {
    _ = allocator;
    if (asset_name.len == 0) return null;
    var found: ?[32]u8 = null;
    var lines = std.mem.splitScalar(u8, checksums, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (line.len < 66) continue;
        const hash_text = line[0..64];
        const separator = line[64..66];
        if (!std.mem.eql(u8, separator, "  ") and !std.mem.eql(u8, separator, " *")) continue;
        const name_text = line[66..];
        if (!std.mem.eql(u8, name_text, asset_name)) continue;

        var digest: [32]u8 = undefined;
        for (0..32) |i| {
            const hi = lowerHexValue(hash_text[i * 2]) orelse return null;
            const lo = lowerHexValue(hash_text[i * 2 + 1]) orelse return null;
            digest[i] = (hi << 4) | lo;
        }
        if (found) |existing| {
            if (!constantTimeEqual(existing, digest)) return null;
        } else {
            found = digest;
        }
    }
    return found;
}

fn decompressGzipBounded(
    allocator: std.mem.Allocator,
    archive: []const u8,
    max_output_bytes: usize,
) Error![]u8 {
    if (archive.len == 0) return error.InvalidArchive;
    var input: std.Io.Reader = .fixed(archive);
    var window_buffer: [std.compress.flate.max_window_len]u8 = undefined;
    var decompress = std.compress.flate.Decompress.init(&input, .gzip, &window_buffer);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [16384]u8 = undefined;
    while (true) {
        const n = decompress.reader.readSliceShort(&chunk) catch return error.InvalidArchive;
        if (n == 0) break;
        if (n > max_output_bytes - out.items.len) return error.ArchiveTooLarge;
        out.appendSlice(allocator, chunk[0..n]) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn isSafeMemberName(name: []const u8) bool {
    if (name.len == 0 or name[0] == '/') return false;
    for (name) |b| {
        if (b < 0x20 or b == 0x7f) return false;
    }
    var segments = std.mem.splitScalar(u8, name, '/');
    while (segments.next()) |segment| {
        if (std.mem.eql(u8, segment, "..")) return false;
    }
    return true;
}

/// Extracts the `perithek` binary (named `perithek` or `./perithek`) from a
/// pure-Zig `.tar.gz` stream, rejecting traversal, symlinks and oversized members.
/// @implements(TRM-CLI-003.I6#f3fd8a0b)
pub fn extractBinaryFromTarGz(
    allocator: std.mem.Allocator,
    archive: []const u8,
    limits: ExtractLimits,
) Error![]u8 {
    const tar_bytes = try decompressGzipBounded(allocator, archive, limits.max_tar_bytes);
    defer allocator.free(tar_bytes);

    var tar_reader: std.Io.Reader = .fixed(tar_bytes);
    var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var iterator = std.tar.Iterator.init(&tar_reader, .{
        .file_name_buffer = &name_buffer,
        .link_name_buffer = &link_buffer,
    });
    var result: ?[]u8 = null;
    errdefer if (result) |bytes| allocator.free(bytes);

    while (true) {
        const maybe_file = iterator.next() catch return error.InvalidArchive;
        const file = maybe_file orelse break;
        if (!isSafeMemberName(file.name)) return error.PathTraversal;
        switch (file.kind) {
            .directory => continue,
            .sym_link => return error.InvalidArchive,
            .file => {},
        }
        const is_perithek = std.mem.eql(u8, file.name, "perithek") or
            std.mem.eql(u8, file.name, "./perithek");
        if (!is_perithek) continue;
        if (file.size > limits.max_binary_bytes) return error.ArchiveTooLarge;
        if (result != null) return error.InvalidArchive;
        if (file.size == 0) return error.InvalidArchive;

        const size = std.math.cast(usize, file.size) orelse return error.ArchiveTooLarge;
        if (size > limits.max_binary_bytes) return error.ArchiveTooLarge;
        const buffer = allocator.alloc(u8, size) catch return error.OutOfMemory;
        errdefer allocator.free(buffer);
        var fixed_writer = std.Io.Writer.fixed(buffer);
        iterator.streamRemaining(file, &fixed_writer) catch return error.InvalidArchive;
        result = buffer;
    }
    return result orelse error.MissingBinary;
}

fn syncDirectoryBestEffort(io: std.Io, dirname: []const u8) void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;
    const dir = if (std.fs.path.isAbsolute(dirname))
        std.Io.Dir.openDirAbsolute(io, dirname, .{}) catch return
    else
        std.Io.Dir.cwd().openDir(io, dirname, .{}) catch return;
    defer dir.close(io);
    _ = std.c.fsync(dir.handle);
}

/// Atomically installs `bytes` at `exe_path` via a CSPRNG temp file in the
/// target directory, mode 0755, fsync and rename (`TRM-CLI-003.I6`, `E3`).
/// @implements(TRM-CLI-003.I6#f3fd8a0b)
/// @implements(TRM-CLI-003.E3#e5656a9d)
pub fn installBinary(
    io: std.Io,
    allocator: std.mem.Allocator,
    exe_path: []const u8,
    bytes: []const u8,
    hooks: Hooks,
) Error!void {
    if (exe_path.len == 0) return error.WriteFailed;
    security.input.validateHostPath(exe_path) catch return error.WriteFailed;
    const basename = std.fs.path.basename(exe_path);
    if (basename.len == 0 or std.mem.eql(u8, basename, ".") or std.mem.eql(u8, basename, "..")) {
        return error.WriteFailed;
    }
    const dirname_raw = std.fs.path.dirname(exe_path) orelse ".";
    const dirname = if (dirname_raw.len == 0) "." else dirname_raw;

    var attempt: usize = 0;
    while (attempt < 8) : (attempt += 1) {
        var random_bytes: [8]u8 = undefined;
        io.random(&random_bytes);
        const hex = std.fmt.bytesToHex(random_bytes, .lower);
        const temp_name = std.fmt.allocPrint(allocator, ".{s}.upgrade-{d}-{s}.tmp", .{
            basename,
            std.c.getpid(),
            hex[0..],
        }) catch return error.OutOfMemory;
        defer allocator.free(temp_name);
        const temp_path = if (std.mem.eql(u8, dirname, "."))
            allocator.dupe(u8, temp_name) catch return error.OutOfMemory
        else
            std.fs.path.join(allocator, &.{ dirname, temp_name }) catch return error.OutOfMemory;
        defer allocator.free(temp_path);
        security.input.validateHostPath(temp_path) catch return error.WriteFailed;

        if (hooks.fault == .temp_create) return error.WriteFailed;
        var file = std.Io.Dir.cwd().createFile(io, temp_path, .{
            .exclusive = true,
            .truncate = true,
            .permissions = .fromMode(0o600),
        }) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return error.WriteFailed,
        };
        var file_open = true;
        var temp_exists = true;
        errdefer {
            if (file_open) file.close(io);
            if (temp_exists) std.Io.Dir.cwd().deleteFile(io, temp_path) catch |log_err| security.log.warn("failed to remove upgrade temp file", log_err);
        }

        if (hooks.fault == .write) return error.WriteFailed;
        file.writeStreamingAll(io, bytes) catch return error.WriteFailed;
        if (hooks.fault == .chmod) return error.WriteFailed;
        file.setPermissions(io, .fromMode(0o755)) catch return error.WriteFailed;
        if (hooks.fault == .fsync) return error.FsyncFailed;
        file.sync(io) catch return error.FsyncFailed;

        file.close(io);
        file_open = false;
        if (hooks.fault == .rename) return error.RenameFailed;
        std.Io.Dir.cwd().rename(temp_path, std.Io.Dir.cwd(), exe_path, io) catch return error.RenameFailed;
        temp_exists = false;
        syncDirectoryBestEffort(io, dirname);
        return;
    }
    return error.WriteFailed;
}

fn stripLeadingV(version: []const u8) []const u8 {
    if (version.len > 0 and version[0] == 'v') return version[1..];
    return version;
}

/// Compares versions ignoring an optional leading `v` (`TRM-CLI-003.I5`).
/// @implements(TRM-CLI-003.I5#f8be22ba)
pub fn versionsEqual(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, stripLeadingV(a), stripLeadingV(b));
}

fn emitSanitizedField(
    allocator: std.mem.Allocator,
    output: Output,
    is_err: bool,
    prefix: []const u8,
    raw: []const u8,
    suffix: []const u8,
) void {
    const event = struct {
        fn write(out: Output, err: bool, bytes: []const u8) void {
            if (err) out.err(bytes) else out.out(bytes);
        }
    }.write;
    event(output, is_err, prefix);
    const clean = security.display.sanitizeUiText(allocator, raw) catch {
        event(output, is_err, "<unprintable>");
        event(output, is_err, suffix);
        return;
    };
    defer allocator.free(clean);
    event(output, is_err, clean);
    event(output, is_err, suffix);
}

fn emitErrorName(output: Output, err: Error) void {
    output.err("perithek: upgrade failed: ");
    output.err(@errorName(err));
    output.err("\n");
}

/// Executes `perithek upgrade [--check] [--version <tag>]` with zero command
/// shells, zero `sbx` invocations, and no TTY requirement.
/// @implements(TRM-CLI-003#6ac968c4)
/// @implements(TRM-CLI-003.I1#e3949e54)
/// @implements(TRM-CLI-003.I2#eb60e797)
/// @implements(TRM-CLI-003.I3#5bfbc4e1)
/// @implements(TRM-CLI-003.I4#43dab7ee)
/// @implements(TRM-CLI-003.I5#f8be22ba)
/// @implements(TRM-CLI-003.I6#f3fd8a0b)
/// @implements(TRM-CLI-003.I7#d0993f51)
/// @implements(TRM-CLI-003.S1#3ac0d7db)
/// @implements(TRM-CLI-003.S2#240e9da0)
/// @implements(TRM-CLI-003.S3#b9b843f9)
/// @implements(TRM-CLI-003.E1#ed9d831e)
/// @implements(TRM-CLI-003.E2#bd6603d9)
/// @implements(TRM-CLI-003.E3#e5656a9d)
pub fn execute(opts: ExecuteOptions) u8 {
    const allocator = opts.allocator;
    const output = opts.output;

    var target_owned: ?[]u8 = null;
    defer if (target_owned) |tag| allocator.free(tag);
    const target_tag: []const u8 = blk: {
        if (opts.options.version) |version| {
            if (!validateTag(version)) {
                output.err(usage_text);
                return 2;
            }
            break :blk version;
        }
        const resolved = opts.fetcher.resolveLatestTag(allocator) catch |err| {
            emitErrorName(output, err);
            return 1;
        };
        if (!validateTag(resolved)) {
            allocator.free(resolved);
            output.err("perithek: upgrade failed: invalid release tag\n");
            return 1;
        }
        target_owned = resolved;
        break :blk resolved;
    };

    if (opts.options.check) {
        output.out("current: ");
        emitSanitizedField(allocator, output, false, "", opts.current_version, "\nlatest: ");
        emitSanitizedField(allocator, output, false, "", target_tag, "\n");
        return 0;
    }

    if (versionsEqual(opts.current_version, target_tag)) {
        emitSanitizedField(allocator, output, false, "perithek is already up to date (", opts.current_version, ")\n");
        return 0;
    }

    const platform = opts.platform orelse hostPlatform() catch |err| {
        emitErrorName(output, err);
        return 1;
    };
    const asset = selectAssetName(allocator, target_tag, platform.os, platform.arch) catch |err| {
        emitErrorName(output, err);
        return 1;
    };
    defer allocator.free(asset);

    const sums_url = std.fmt.allocPrint(allocator, "{s}/{s}/SHA256SUMS", .{ release_download_base, target_tag }) catch {
        output.err("perithek: upgrade failed: OutOfMemory\n");
        return 1;
    };
    defer allocator.free(sums_url);
    const sums_bytes = opts.fetcher.downloadBytes(allocator, sums_url, max_checksums_bytes) catch |err| {
        emitErrorName(output, err);
        return 1;
    };
    defer allocator.free(sums_bytes);

    const expected_digest = findAssetChecksum(allocator, sums_bytes, asset) catch |err| {
        emitErrorName(output, err);
        return 1;
    } orelse {
        emitSanitizedField(allocator, output, true, "perithek: checksum verification failed for ", asset, "\n");
        return 1;
    };

    const asset_url = std.fmt.allocPrint(allocator, "{s}/{s}/{s}", .{
        release_download_base,
        target_tag,
        asset,
    }) catch {
        output.err("perithek: upgrade failed: OutOfMemory\n");
        return 1;
    };
    defer allocator.free(asset_url);
    const archive_bytes = opts.fetcher.downloadBytes(allocator, asset_url, max_archive_bytes) catch |err| {
        emitErrorName(output, err);
        return 1;
    };
    defer allocator.free(archive_bytes);

    var actual_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(archive_bytes, &actual_digest, .{});
    if (!constantTimeEqual(expected_digest, actual_digest)) {
        emitSanitizedField(allocator, output, true, "perithek: checksum verification failed for ", asset, "\n");
        return 1;
    }

    const binary = extractBinaryFromTarGz(allocator, archive_bytes, .{}) catch |err| {
        emitErrorName(output, err);
        return 1;
    };
    defer allocator.free(binary);

    installBinary(opts.io, allocator, opts.exe_path, binary, opts.hooks) catch |err| {
        const name = @errorName(err);
        emitSanitizedField(allocator, output, true, "perithek: failed to install upgrade at ", opts.exe_path, ": ");
        output.err(name);
        output.err("\n");
        return 1;
    };

    emitSanitizedField(allocator, output, false, "perithek upgraded to ", target_tag, "\n");
    return 0;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const TestCapture = struct {
    out: std.ArrayList(u8) = .empty,
    err: std.ArrayList(u8) = .empty,

    fn deinit(self: *TestCapture, allocator: std.mem.Allocator) void {
        self.out.deinit(allocator);
        self.err.deinit(allocator);
    }

    fn output(self: *TestCapture) Output {
        return .{ .ctx = self, .write_out = writeOut, .write_err = writeErr };
    }

    fn writeOut(ctx: *anyopaque, bytes: []const u8) void {
        const self: *TestCapture = @ptrCast(@alignCast(ctx));
        self.out.appendSlice(std.testing.allocator, bytes) catch |err| security.log.warn("test capture append failed", err);
    }

    fn writeErr(ctx: *anyopaque, bytes: []const u8) void {
        const self: *TestCapture = @ptrCast(@alignCast(ctx));
        self.err.appendSlice(std.testing.allocator, bytes) catch |err| security.log.warn("test capture append failed", err);
    }
};

const TarFixtureMember = struct {
    name: []const u8,
    content: []const u8 = "",
    kind: enum { file, symlink } = .file,
    link_name: []const u8 = "",
};

fn buildTarGz(allocator: std.mem.Allocator, members: []const TarFixtureMember) ![]u8 {
    var flate_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var out = try std.Io.Writer.Allocating.initCapacity(allocator, 256);
    errdefer out.deinit();
    var compress = try std.compress.flate.Compress.init(&out.writer, &flate_buf, .gzip, .fastest);
    var tw: std.tar.Writer = .{ .underlying_writer = &compress.writer };
    for (members) |member| {
        switch (member.kind) {
            .file => try tw.writeFileBytes(member.name, member.content, .{ .mode = 0o755 }),
            .symlink => try tw.writeLink(member.name, member.link_name, .{}),
        }
    }
    try compress.finish();
    return out.toOwnedSlice();
}

fn sha256Hex(bytes: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

fn buildSums(allocator: std.mem.Allocator, asset_name: []const u8, archive: []const u8) ![]u8 {
    const hex = sha256Hex(archive);
    return std.fmt.allocPrint(allocator, "{s}  {s}\n", .{ hex[0..], asset_name });
}

fn tempAbsPath(allocator: std.mem.Allocator, dir: std.Io.Dir, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try dir.realPath(std.testing.io, &buf);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

fn countDirEntries(dir: std.Io.Dir) !usize {
    var iterable = try dir.openDir(std.testing.io, ".", .{ .iterate = true });
    defer iterable.close(std.testing.io);
    var it = iterable.iterate();
    var count: usize = 0;
    while (try it.next(std.testing.io)) |_| count += 1;
    return count;
}

test "TRM-CLI-003.I1 parses --check and --version and rejects malformed usage" {
    // @test(TRM-CLI-003.I1#e3949e54)
    // @test(TRM-CLI-003.E2#bd6603d9)
    const allocator = std.testing.allocator;

    const bare = try parseUpgradeArgs(allocator, &.{});
    try std.testing.expect(!bare.check);
    try std.testing.expect(bare.version == null);

    const check = try parseUpgradeArgs(allocator, &.{"--check"});
    try std.testing.expect(check.check);
    try std.testing.expect(check.version == null);

    const pinned = try parseUpgradeArgs(allocator, &.{ "--version", "v1.2.3" });
    try std.testing.expect(!pinned.check);
    try std.testing.expectEqualStrings("v1.2.3", pinned.version.?);

    const combo = try parseUpgradeArgs(allocator, &.{ "--check", "--version", "v0.2.0-rc.1" });
    try std.testing.expect(combo.check);
    try std.testing.expectEqualStrings("v0.2.0-rc.1", combo.version.?);

    try std.testing.expectError(error.MissingVersionValue, parseUpgradeArgs(allocator, &.{"--version"}));
    try std.testing.expectError(error.InvalidVersion, parseUpgradeArgs(allocator, &.{ "--version", "--check" }));
    try std.testing.expectError(error.InvalidVersion, parseUpgradeArgs(allocator, &.{ "--version", "-v1.2.3" }));
    try std.testing.expectError(error.InvalidVersion, parseUpgradeArgs(allocator, &.{ "--version", "1.2.3" }));
    try std.testing.expectError(error.UnsupportedFlag, parseUpgradeArgs(allocator, &.{"--force"}));
    try std.testing.expectError(error.UnexpectedArgument, parseUpgradeArgs(allocator, &.{"extra"}));
}

test "TRM-CLI-003.I1 rejects duplicate flags and only treats positional help as help" {
    // @test(TRM-CLI-003.I1#e3949e54)
    // @test(TRM-CLI-003.E2#bd6603d9)
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.DuplicateFlag, parseUpgradeArgs(allocator, &.{ "--check", "--check" }));
    try std.testing.expectError(error.DuplicateFlag, parseUpgradeArgs(allocator, &.{ "--version", "v0.1.0", "--version", "v0.2.0" }));
    try std.testing.expectError(error.DuplicateFlag, parseUpgradeArgs(allocator, &.{ "--version", "v0.1.0", "--version", "v0.1.0" }));

    try std.testing.expectError(error.HelpRequested, parseUpgradeArgs(allocator, &.{"--help"}));
    try std.testing.expectError(error.HelpRequested, parseUpgradeArgs(allocator, &.{"-h"}));
    try std.testing.expectError(error.HelpRequested, parseUpgradeArgs(allocator, &.{ "--check", "--help" }));

    // Help tokens in value position or after an invalid flag are errors, never help.
    try std.testing.expectError(error.InvalidVersion, parseUpgradeArgs(allocator, &.{ "--version", "-h" }));
    try std.testing.expectError(error.InvalidVersion, parseUpgradeArgs(allocator, &.{ "--version", "--help" }));
    try std.testing.expectError(error.UnsupportedFlag, parseUpgradeArgs(allocator, &.{ "--bogus", "--help" }));
}

test "TRM-CLI-003.I2 extractLatestTag and resolveRedirectUrl enforce HTTPS redirects" {
    // @test(TRM-CLI-003.I2#eb60e797)
    // @test(TRM-CLI-003.E3#e5656a9d)
    const allocator = std.testing.allocator;

    try std.testing.expectEqualStrings(
        "v0.2.0",
        try extractLatestTag("https://github.com/JLugagne/perithek/releases/tag/v0.2.0"),
    );
    try std.testing.expectEqualStrings(
        "v0.2.0",
        try extractLatestTag("/JLugagne/perithek/releases/tag/v0.2.0"),
    );
    try std.testing.expectError(
        error.InsecureUrl,
        extractLatestTag("http://github.com/JLugagne/perithek/releases/tag/v0.2.0"),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        extractLatestTag("https://evil.example/JLugagne/perithek/releases/tag/v0.2.0"),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        extractLatestTag("https://github.com/other/repo/releases/tag/v0.2.0"),
    );
    try std.testing.expectError(error.InvalidResponse, extractLatestTag(""));
    try std.testing.expectError(error.InvalidResponse, extractLatestTag("//github.com/JLugagne/perithek/releases/tag/v0.2.0"));

    const tag_url = try resolveRedirectUrl(
        allocator,
        latest_release_url,
        "https://github.com/JLugagne/perithek/releases/tag/v0.2.0",
    );
    defer allocator.free(tag_url);
    try std.testing.expectEqualStrings("https://github.com/JLugagne/perithek/releases/tag/v0.2.0", tag_url);

    const relative_tag = try resolveRedirectUrl(
        allocator,
        latest_release_url,
        "/JLugagne/perithek/releases/tag/v0.2.0",
    );
    defer allocator.free(relative_tag);
    try std.testing.expectEqualStrings("https://github.com/JLugagne/perithek/releases/tag/v0.2.0", relative_tag);

    const asset_redirect = try resolveRedirectUrl(
        allocator,
        "https://github.com/JLugagne/perithek/releases/download/v0.2.0/perithek-v0.2.0-x86_64-linux.tar.gz",
        "https://objects.githubusercontent.com/github-production-release-asset-2e65be/payload?sig=abc",
    );
    defer allocator.free(asset_redirect);
    try std.testing.expectEqualStrings(
        "https://objects.githubusercontent.com/github-production-release-asset-2e65be/payload?sig=abc",
        asset_redirect,
    );

    const relative_asset = try resolveRedirectUrl(
        allocator,
        "https://github.com/JLugagne/perithek/releases/download/v0.2.0/asset",
        "/download/file",
    );
    defer allocator.free(relative_asset);
    try std.testing.expectEqualStrings("https://github.com/download/file", relative_asset);

    const query_current = try resolveRedirectUrl(
        allocator,
        "https://github.com?next=/JLugagne/perithek/releases/tag/v0.2.0",
        "/download/file",
    );
    defer allocator.free(query_current);
    try std.testing.expectEqualStrings("https://github.com/download/file", query_current);

    const fragment_current = try resolveRedirectUrl(
        allocator,
        "https://github.com#frag",
        "/JLugagne/perithek/releases/tag/v0.2.0",
    );
    defer allocator.free(fragment_current);
    try std.testing.expectEqualStrings("https://github.com/JLugagne/perithek/releases/tag/v0.2.0", fragment_current);

    try std.testing.expectError(
        error.InsecureUrl,
        resolveRedirectUrl(allocator, latest_release_url, "http://github.com/JLugagne/perithek/releases/tag/v0.2.0"),
    );
    try std.testing.expectError(
        error.InsecureUrl,
        resolveRedirectUrl(allocator, latest_release_url, "//evil.example/payload"),
    );
    try std.testing.expectError(
        error.InsecureUrl,
        resolveRedirectUrl(allocator, latest_release_url, "ftp://github.com/payload"),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        resolveRedirectUrl(allocator, latest_release_url, ""),
    );
    try std.testing.expectError(
        error.InvalidResponse,
        resolveRedirectUrl(allocator, latest_release_url, "relative/path"),
    );
}

test "TRM-CLI-003.I1 validates strict release tag syntax" {
    // @test(TRM-CLI-003.I1#e3949e54)
    const valid = [_][]const u8{
        "v0.0.0",
        "v1.2.3",
        "v10.20.30",
        "v1.2.3-rc.1",
        "v1.2.3-beta2",
        "v1.2.3.4",
        "v1.2.3-alpha.beta.1",
    };
    for (valid) |tag| try std.testing.expect(validateTag(tag));

    const invalid = [_][]const u8{
        "",
        "1.2.3",
        "V1.2.3",
        "-v1.2.3",
        "v1",
        "v1.2",
        "v1.2.",
        "v.1.2.3",
        "v1..2",
        "v1.2.3-",
        "v1.2.3.",
        "v1.2.3-rc_1",
        "v1.2.3-rc-1",
        "v1.2.3/evil",
        "v1.2.3-rc.1\n",
        "v1.2.3 --check",
        "v1.2.3\x1b[31m",
        "v1.2.3\x00",
    };
    for (invalid) |tag| try std.testing.expect(!validateTag(tag));
}

test "TRM-CLI-003.I1 property: tag validation accepts generated grammar and rejects mutations" {
    // @property(TRM-CLI-003.I1#e3949e54)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const major = rng.uintLessThan(u32, 1000);
            const minor = rng.uintLessThan(u32, 1000);
            const patch = rng.uintLessThan(u32, 1000);
            var buf: [64]u8 = undefined;
            const suffix = rng.uintLessThan(u8, 3);
            const tag = switch (suffix) {
                0 => try std.fmt.bufPrint(&buf, "v{d}.{d}.{d}", .{ major, minor, patch }),
                1 => try std.fmt.bufPrint(&buf, "v{d}.{d}.{d}-rc.{d}", .{ major, minor, patch, rng.uintLessThan(u32, 20) }),
                else => try std.fmt.bufPrint(&buf, "v{d}.{d}.{d}.beta{d}", .{ major, minor, patch, rng.uintLessThan(u32, 20) }),
            };
            try std.testing.expect(validateTag(tag));

            // Mutate the leading 'v' to something invalid.
            var mutated: [64]u8 = undefined;
            @memcpy(mutated[0..tag.len], tag);
            mutated[0] = 'x';
            try std.testing.expect(!validateTag(mutated[0..tag.len]));

            // Inject a control/whitespace byte.
            if (tag.len + 2 <= mutated.len) {
                @memcpy(mutated[0..tag.len], tag);
                mutated[tag.len] = '\x1b';
                try std.testing.expect(!validateTag(mutated[0 .. tag.len + 1]));
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);

    const RunnerAdversarial = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const sample = try testutil.randomAdversarialString(allocator, rng, 5);
            defer allocator.free(sample);
            try std.testing.expect(!validateTag(sample));
        }
    };
    try testutil.forAll(testutil.default_seed ^ 0x1234, RunnerAdversarial.check);
}

test "TRM-CLI-003.I2 and I7 enforce HTTPS-only URLs and zero fetches on invalid scheme" {
    // @test(TRM-CLI-003.I2#eb60e797)
    // @test(TRM-CLI-003.I7#d0993f51)
    try validateHttpsUrl("https://github.com/JLugagne/perithek/releases/latest");
    try validateHttpsUrl("https://github.com/JLugagne/perithek/releases/download/v0.2.0/SHA256SUMS");
    try std.testing.expectError(error.InsecureUrl, validateHttpsUrl("http://github.com/JLugagne/perithek"));
    try std.testing.expectError(error.InsecureUrl, validateHttpsUrl("ftp://github.com/x"));
    try std.testing.expectError(error.InsecureUrl, validateHttpsUrl("https://"));
    try std.testing.expectError(error.InsecureUrl, validateHttpsUrl("https://github.com/bad\nurl"));
    try std.testing.expectError(error.InsecureUrl, validateHttpsUrl(""));

    var fake = FakeFetcher{};
    const fetcher = fake.fetcher();
    try std.testing.expectError(error.InsecureUrl, fetcher.downloadBytes(std.testing.allocator, "http://github.com/evil", 16));
    try std.testing.expectEqual(@as(usize, 0), fake.download_calls);
}

test "TRM-CLI-003.I3 selects release asset names for supported OS and architectures" {
    // @test(TRM-CLI-003.I3#5bfbc4e1)
    const allocator = std.testing.allocator;

    const cases = [_]struct { tag: []const u8, os: []const u8, arch: []const u8, expected: []const u8 }{
        .{ .tag = "v0.2.0", .os = "linux", .arch = "x86_64", .expected = "perithek-v0.2.0-x86_64-linux.tar.gz" },
        .{ .tag = "v0.2.0", .os = "linux", .arch = "aarch64", .expected = "perithek-v0.2.0-aarch64-linux.tar.gz" },
        .{ .tag = "v1.0.0-rc.1", .os = "macos", .arch = "x86_64", .expected = "perithek-v1.0.0-rc.1-x86_64-macos.tar.gz" },
        .{ .tag = "v1.0.0", .os = "macos", .arch = "aarch64", .expected = "perithek-v1.0.0-aarch64-macos.tar.gz" },
    };
    for (cases) |case| {
        const asset = try selectAssetName(allocator, case.tag, case.os, case.arch);
        defer allocator.free(asset);
        try std.testing.expectEqualStrings(case.expected, asset);
    }
    try std.testing.expectError(error.InvalidTag, selectAssetName(allocator, "0.2.0", "linux", "x86_64"));
    try std.testing.expectError(error.UnsupportedPlatform, selectAssetName(allocator, "v0.2.0", "windows", "x86_64"));
    try std.testing.expectError(error.UnsupportedPlatform, selectAssetName(allocator, "v0.2.0", "linux", "riscv64"));
    const platform = try hostPlatform();
    try std.testing.expect(platform.os.len > 0 and platform.arch.len > 0);
}

test "TRM-CLI-003.I4 parses SHA256SUMS entries and rejects uppercase or missing entries" {
    // @test(TRM-CLI-003.I4#43dab7ee)
    const allocator = std.testing.allocator;
    const archive_bytes = "archive-bytes";
    const hex = sha256Hex(archive_bytes);
    const asset = "perithek-v0.2.0-x86_64-linux.tar.gz";
    const sums = try std.fmt.allocPrint(
        allocator,
        "deadbeef  other-file.tar.gz\n{s}  {s}\n",
        .{ hex[0..], asset },
    );
    defer allocator.free(sums);

    const digest = (try findAssetChecksum(allocator, sums, asset)).?;
    var expected_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(archive_bytes, &expected_digest, .{});
    try std.testing.expectEqualSlices(u8, &digest, &expected_digest);

    try std.testing.expect((try findAssetChecksum(allocator, sums, "absent.tar.gz")) == null);

    var upper_buf: [64]u8 = undefined;
    for (hex[0..], 0..) |c, i| upper_buf[i] = std.ascii.toUpper(c);
    const upper = try std.fmt.allocPrint(allocator, "{s}  {s}\n", .{ upper_buf[0..], asset });
    defer allocator.free(upper);
    try std.testing.expect((try findAssetChecksum(allocator, upper, asset)) == null);

    // Binary-mode sha256sum separator (" *") is accepted.
    const binary_mode = try std.fmt.allocPrint(allocator, "{s} *{s}\n", .{ hex[0..], asset });
    defer allocator.free(binary_mode);
    const binary_digest = (try findAssetChecksum(allocator, binary_mode, asset)).?;
    try std.testing.expectEqualSlices(u8, &digest, &binary_digest);

    // Exact filename matching: a .sig sibling must not satisfy the archive name.
    const sig_only = try std.fmt.allocPrint(allocator, "{s}  {s}.sig\n", .{ hex[0..], asset });
    defer allocator.free(sig_only);
    try std.testing.expect((try findAssetChecksum(allocator, sig_only, asset)) == null);
    const sig_asset = "perithek-v0.2.0-x86_64-linux.tar.gz.sig";
    try std.testing.expect((try findAssetChecksum(allocator, sums, sig_asset)) == null);

    // Conflicting duplicate entries for the same asset must be rejected.
    var other_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("different-archive", &other_digest, .{});
    const other_hex = std.fmt.bytesToHex(other_digest, .lower);
    const conflicting = try std.fmt.allocPrint(
        allocator,
        "{s}  {s}\n{s}  {s}\n",
        .{ hex[0..], asset, other_hex[0..], asset },
    );
    defer allocator.free(conflicting);
    try std.testing.expect((try findAssetChecksum(allocator, conflicting, asset)) == null);

    // Empty asset names never match.
    try std.testing.expect((try findAssetChecksum(allocator, sums, "")) == null);
}

test "TRM-CLI-003.I6 extracts perithek from tar.gz and rejects traversal and oversized members" {
    // @test(TRM-CLI-003.I6#f3fd8a0b)
    const allocator = std.testing.allocator;

    const members = [_]TarFixtureMember{
        .{ .name = "perithek", .content = "NEW-BINARY" },
    };
    const archive = try buildTarGz(allocator, &members);
    defer allocator.free(archive);
    const extracted = try extractBinaryFromTarGz(allocator, archive, .{});
    defer allocator.free(extracted);
    try std.testing.expectEqualStrings("NEW-BINARY", extracted);

    const dot_members = [_]TarFixtureMember{
        .{ .name = "./perithek", .content = "DOT-BINARY" },
    };
    const dot_archive = try buildTarGz(allocator, &dot_members);
    defer allocator.free(dot_archive);
    const dot_extracted = try extractBinaryFromTarGz(allocator, dot_archive, .{});
    defer allocator.free(dot_extracted);
    try std.testing.expectEqualStrings("DOT-BINARY", dot_extracted);

    const traversal_members = [_]TarFixtureMember{
        .{ .name = "../evil", .content = "EVIL" },
        .{ .name = "perithek", .content = "OK" },
    };
    const traversal_archive = try buildTarGz(allocator, &traversal_members);
    defer allocator.free(traversal_archive);
    try std.testing.expectError(error.PathTraversal, extractBinaryFromTarGz(allocator, traversal_archive, .{}));

    const absolute_members = [_]TarFixtureMember{
        .{ .name = "/etc/passwd", .content = "EVIL" },
        .{ .name = "perithek", .content = "OK" },
    };
    const absolute_archive = try buildTarGz(allocator, &absolute_members);
    defer allocator.free(absolute_archive);
    try std.testing.expectError(error.PathTraversal, extractBinaryFromTarGz(allocator, absolute_archive, .{}));

    const oversized_members = [_]TarFixtureMember{
        .{ .name = "perithek", .content = "TOO-LONG-BINARY" },
    };
    const oversized_archive = try buildTarGz(allocator, &oversized_members);
    defer allocator.free(oversized_archive);
    try std.testing.expectError(error.ArchiveTooLarge, extractBinaryFromTarGz(allocator, oversized_archive, .{
        .max_tar_bytes = 1024 * 1024,
        .max_binary_bytes = 4,
    }));

    const symlink_members = [_]TarFixtureMember{
        .{ .name = "perithek", .kind = .symlink, .link_name = "/usr/bin/target" },
    };
    const symlink_archive = try buildTarGz(allocator, &symlink_members);
    defer allocator.free(symlink_archive);
    try std.testing.expectError(error.InvalidArchive, extractBinaryFromTarGz(allocator, symlink_archive, .{}));

    const missing_members = [_]TarFixtureMember{
        .{ .name = "other", .content = "OTHER" },
    };
    const missing_archive = try buildTarGz(allocator, &missing_members);
    defer allocator.free(missing_archive);
    try std.testing.expectError(error.MissingBinary, extractBinaryFromTarGz(allocator, missing_archive, .{}));

    try std.testing.expectError(error.InvalidArchive, extractBinaryFromTarGz(allocator, "not-gzip", .{}));

    // Highly compressible zero-filled archive exceeds max_tar_bytes after decompression.
    const bomb_content = try allocator.alloc(u8, 1024 * 1024);
    defer allocator.free(bomb_content);
    @memset(bomb_content, 0);
    const bomb_members = [_]TarFixtureMember{
        .{ .name = "perithek", .content = bomb_content },
    };
    const bomb_archive = try buildTarGz(allocator, &bomb_members);
    defer allocator.free(bomb_archive);
    try std.testing.expect(bomb_archive.len < 64 * 1024);
    try std.testing.expectError(error.ArchiveTooLarge, extractBinaryFromTarGz(allocator, bomb_archive, .{
        .max_tar_bytes = 4096,
        .max_binary_bytes = 2 * 1024 * 1024,
    }));

    // Duplicate perithek members (including ./perithek) are rejected.
    const duplicate_members = [_]TarFixtureMember{
        .{ .name = "perithek", .content = "FIRST" },
        .{ .name = "./perithek", .content = "SECOND" },
    };
    const duplicate_archive = try buildTarGz(allocator, &duplicate_members);
    defer allocator.free(duplicate_archive);
    try std.testing.expectError(error.InvalidArchive, extractBinaryFromTarGz(allocator, duplicate_archive, .{}));

    // A zero-byte perithek binary is rejected.
    const empty_members = [_]TarFixtureMember{
        .{ .name = "perithek", .content = "" },
    };
    const empty_archive = try buildTarGz(allocator, &empty_members);
    defer allocator.free(empty_archive);
    try std.testing.expectError(error.InvalidArchive, extractBinaryFromTarGz(allocator, empty_archive, .{}));
}

test "TRM-CLI-003.I6 installs atomically with 0755 and cleans temp on failures" {
    // @test(TRM-CLI-003.I6#f3fd8a0b)
    // @test(TRM-CLI-003.E3#e5656a9d)
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const exe_path = try tempAbsPath(allocator, tmp.dir, "perithek");
    defer allocator.free(exe_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "OLD", .flags = .{ .permissions = .fromMode(0o755) } });

    try installBinary(io, allocator, exe_path, "NEW-BINARY", .{});
    const installed = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
    defer allocator.free(installed);
    try std.testing.expectEqualStrings("NEW-BINARY", installed);
    const stat = try tmp.dir.statFile(io, "perithek", .{});
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o755), stat.permissions.toMode() & 0o777);
    try std.testing.expectEqual(@as(usize, 1), try countDirEntries(tmp.dir));

    const faults = [_]Fault{ .write, .chmod, .fsync, .rename };
    for (faults) |fault| {
        try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "ORIGINAL", .flags = .{ .permissions = .fromMode(0o755) } });
        const result = installBinary(io, allocator, exe_path, "SHOULD-NOT-REPLACE", .{ .fault = fault });
        try std.testing.expectError(switch (fault) {
            .fsync => error.FsyncFailed,
            .rename => error.RenameFailed,
            else => error.WriteFailed,
        }, result);
        const preserved = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
        defer allocator.free(preserved);
        try std.testing.expectEqualStrings("ORIGINAL", preserved);
        try std.testing.expectEqual(@as(usize, 1), try countDirEntries(tmp.dir));
    }

    // Unwritable/nonexistent target directory fails without creating anything.
    try std.testing.expectError(error.WriteFailed, installBinary(io, allocator, "/nonexistent-perithek-dir/perithek", "NEW", .{}));
    try tmp.dir.writeFile(io, .{ .sub_path = "not-a-dir", .data = "file" });
    const blocked_exe = try tempAbsPath(allocator, tmp.dir, "not-a-dir/perithek");
    defer allocator.free(blocked_exe);
    try std.testing.expectError(error.WriteFailed, installBinary(io, allocator, blocked_exe, "NEW", .{}));
}

test "TRM-CLI-003.I7 validates no shell or sbx invocations exist in upgrade implementation" {
    // @test(TRM-CLI-003.I7#d0993f51)
    const source = @embedFile("upgrade.zig");
    const sh_literal = "\"" ++ "/bin" ++ "/sh\"";
    const sbx_literal = "\"" ++ "sb" ++ "x\"";
    const child_ref = "std.process." ++ "Child";
    try std.testing.expect(std.mem.indexOf(u8, source, sh_literal) == null);
    try std.testing.expect(std.mem.indexOf(u8, source, child_ref) == null);
    try std.testing.expect(std.mem.indexOf(u8, source, sbx_literal) == null);
}

test "TRM-CLI-003.S1 TRM-CLI-003.S2 S3 executes full upgrade, check, and up-to-date short-circuit" {
    // @test(TRM-CLI-003.S1#3ac0d7db)
    // @test(TRM-CLI-003.S2#240e9da0)
    // @test(TRM-CLI-003.S3#b9b843f9)
    // @test(TRM-CLI-003.I5#f8be22ba)
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const exe_path = try tempAbsPath(allocator, tmp.dir, "perithek");
    defer allocator.free(exe_path);
    const platform = Platform{ .os = "linux", .arch = "x86_64" };
    const asset = try selectAssetName(allocator, "v0.2.0", platform.os, platform.arch);
    defer allocator.free(asset);

    const members = [_]TarFixtureMember{.{ .name = "perithek", .content = "NEW-V0.2.0-BINARY" }};
    const archive = try buildTarGz(allocator, &members);
    defer allocator.free(archive);
    const sums = try buildSums(allocator, asset, archive);
    defer allocator.free(sums);

    // S1: full upgrade.
    try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "OLD-V0.1.0-BINARY" });
    var fake1 = FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
    var cap1 = TestCapture{};
    defer cap1.deinit(allocator);
    const rc1 = execute(.{
        .io = io,
        .allocator = allocator,
        .fetcher = fake1.fetcher(),
        .options = .{},
        .current_version = "v0.1.0",
        .exe_path = exe_path,
        .platform = platform,
        .output = cap1.output(),
    });
    try std.testing.expectEqual(@as(u8, 0), rc1);
    try std.testing.expectEqual(@as(usize, 1), fake1.resolve_calls);
    try std.testing.expectEqual(@as(usize, 2), fake1.download_calls);
    try std.testing.expect(fake1.url_count == 2);
    try std.testing.expect(std.mem.startsWith(u8, fake1.urlAt(0), "https://github.com/JLugagne/perithek/releases/download/v0.2.0/"));
    try std.testing.expect(std.mem.endsWith(u8, fake1.urlAt(0), "/SHA256SUMS"));
    try std.testing.expect(std.mem.endsWith(u8, fake1.urlAt(1), asset));
    try std.testing.expect(std.mem.indexOf(u8, cap1.out.items, "v0.2.0") != null);
    try std.testing.expectEqual(@as(usize, 0), cap1.err.items.len);
    const upgraded = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
    defer allocator.free(upgraded);
    try std.testing.expectEqualStrings("NEW-V0.2.0-BINARY", upgraded);
    try std.testing.expectEqual(@as(usize, 1), try countDirEntries(tmp.dir));

    // S2: --check leaves binary untouched, downloads nothing.
    try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "OLD-V0.1.0-BINARY" });
    var fake2 = FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
    var cap2 = TestCapture{};
    defer cap2.deinit(allocator);
    const rc2 = execute(.{
        .io = io,
        .allocator = allocator,
        .fetcher = fake2.fetcher(),
        .options = .{ .check = true },
        .current_version = "v0.1.0",
        .exe_path = exe_path,
        .platform = platform,
        .output = cap2.output(),
    });
    try std.testing.expectEqual(@as(u8, 0), rc2);
    try std.testing.expectEqual(@as(usize, 0), fake2.download_calls);
    try std.testing.expect(std.mem.indexOf(u8, cap2.out.items, "v0.1.0") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap2.out.items, "v0.2.0") != null);
    try std.testing.expectEqual(@as(usize, 0), cap2.err.items.len);
    const unchanged = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
    defer allocator.free(unchanged);
    try std.testing.expectEqualStrings("OLD-V0.1.0-BINARY", unchanged);

    // S3: already up to date short-circuits with zero writes and zero downloads.
    const before_stat = try tmp.dir.statFile(io, "perithek", .{});
    var fake3 = FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
    var cap3 = TestCapture{};
    defer cap3.deinit(allocator);
    const rc3 = execute(.{
        .io = io,
        .allocator = allocator,
        .fetcher = fake3.fetcher(),
        .options = .{},
        .current_version = "0.2.0",
        .exe_path = exe_path,
        .platform = platform,
        .output = cap3.output(),
    });
    try std.testing.expectEqual(@as(u8, 0), rc3);
    try std.testing.expectEqual(@as(usize, 0), fake3.download_calls);
    try std.testing.expect(std.mem.indexOf(u8, cap3.out.items, "already up to date") != null);
    try std.testing.expectEqual(@as(usize, 0), cap3.err.items.len);
    const after_stat = try tmp.dir.statFile(io, "perithek", .{});
    try std.testing.expectEqual(before_stat.inode, after_stat.inode);
    try std.testing.expectEqual(before_stat.mtime.nanoseconds, after_stat.mtime.nanoseconds);
    try std.testing.expectEqual(@as(usize, 1), try countDirEntries(tmp.dir));

    // Explicit --version avoids resolving latest and sanitizes output.
    var fake4 = FakeFetcher{ .latest_tag = "v9.9.9", .checksums = sums, .archive = archive };
    var cap4 = TestCapture{};
    defer cap4.deinit(allocator);
    const rc4 = execute(.{
        .io = io,
        .allocator = allocator,
        .fetcher = fake4.fetcher(),
        .options = .{ .check = true, .version = "v0.2.0" },
        .current_version = "v0.1.0",
        .exe_path = exe_path,
        .platform = platform,
        .output = cap4.output(),
    });
    try std.testing.expectEqual(@as(u8, 0), rc4);
    try std.testing.expectEqual(@as(usize, 0), fake4.resolve_calls);
    try std.testing.expect(std.mem.indexOf(u8, cap4.out.items, "v0.2.0") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap4.out.items, "v9.9.9") == null);
}

test "TRM-CLI-003.E1 checksum mismatch or missing entry aborts with current binary untouched" {
    // @test(TRM-CLI-003.E1#ed9d831e)
    // @test(TRM-CLI-003.I4#43dab7ee)
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const exe_path = try tempAbsPath(allocator, tmp.dir, "perithek");
    defer allocator.free(exe_path);
    const platform = Platform{ .os = "linux", .arch = "x86_64" };
    const asset = try selectAssetName(allocator, "v0.2.0", platform.os, platform.arch);
    defer allocator.free(asset);

    const members = [_]TarFixtureMember{.{ .name = "perithek", .content = "NEW-BINARY" }};
    const archive = try buildTarGz(allocator, &members);
    defer allocator.free(archive);
    try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "ORIGINAL" });

    const zeros: [64]u8 = @splat('0');
    const bad_sums = try std.fmt.allocPrint(allocator, "{s}  {s}\n", .{ zeros[0..], asset });
    defer allocator.free(bad_sums);

    const mismatch_cases = [_][]const u8{ bad_sums, "0000  other.tar.gz\n" };
    for (mismatch_cases) |sums| {
        var fake = FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
        var cap = TestCapture{};
        defer cap.deinit(allocator);
        const rc = execute(.{
            .io = io,
            .allocator = allocator,
            .fetcher = fake.fetcher(),
            .options = .{},
            .current_version = "v0.1.0",
            .exe_path = exe_path,
            .platform = platform,
            .output = cap.output(),
        });
        try std.testing.expect(rc != 0);
        try std.testing.expect(cap.err.items.len > 0);
        try std.testing.expect(std.mem.indexOf(u8, cap.err.items, "checksum") != null);
        const preserved = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
        defer allocator.free(preserved);
        try std.testing.expectEqualStrings("ORIGINAL", preserved);
        try std.testing.expectEqual(@as(usize, 1), try countDirEntries(tmp.dir));
    }
}

test "TRM-CLI-003.E3 network and install failures preserve binary and sanitize output" {
    // @test(TRM-CLI-003.E3#e5656a9d)
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const exe_path = try tempAbsPath(allocator, tmp.dir, "perithek");
    defer allocator.free(exe_path);
    const platform = Platform{ .os = "linux", .arch = "x86_64" };
    const asset = try selectAssetName(allocator, "v0.2.0", platform.os, platform.arch);
    defer allocator.free(asset);

    const members = [_]TarFixtureMember{.{ .name = "perithek", .content = "NEW-BINARY" }};
    const archive = try buildTarGz(allocator, &members);
    defer allocator.free(archive);
    const sums = try buildSums(allocator, asset, archive);
    defer allocator.free(sums);
    try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "ORIGINAL" });

    // Unreachable endpoint via fetcher error.
    {
        var fake = FakeFetcher{ .resolve_error = error.NetworkError };
        var cap = TestCapture{};
        defer cap.deinit(allocator);
        const rc = execute(.{
            .io = io,
            .allocator = allocator,
            .fetcher = fake.fetcher(),
            .options = .{},
            .current_version = "v0.1.0",
            .exe_path = exe_path,
            .platform = platform,
            .output = cap.output(),
        });
        try std.testing.expect(rc != 0);
        try std.testing.expect(cap.err.items.len > 0);
    }

    // Malicious invalid tag from network must be rejected without raw control output.
    {
        var fake = FakeFetcher{ .latest_tag = "v0.2.0\x1b]0;INJECT\x07" };
        var cap = TestCapture{};
        defer cap.deinit(allocator);
        const rc = execute(.{
            .io = io,
            .allocator = allocator,
            .fetcher = fake.fetcher(),
            .options = .{},
            .current_version = "v0.1.0",
            .exe_path = exe_path,
            .platform = platform,
            .output = cap.output(),
        });
        try std.testing.expect(rc != 0);
        try std.testing.expect(std.mem.indexOfScalar(u8, cap.err.items, 0x1b) == null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err.items, "INJECT") == null);
    }

    // Archive download failure.
    {
        var fake = FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive_error = error.BadHttpStatus };
        var cap = TestCapture{};
        defer cap.deinit(allocator);
        const rc = execute(.{
            .io = io,
            .allocator = allocator,
            .fetcher = fake.fetcher(),
            .options = .{},
            .current_version = "v0.1.0",
            .exe_path = exe_path,
            .platform = platform,
            .output = cap.output(),
        });
        try std.testing.expect(rc != 0);
        try std.testing.expect(cap.err.items.len > 0);
    }

    // Atomic rename failure leaves original binary and no temp files.
    {
        var fake = FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
        var cap = TestCapture{};
        defer cap.deinit(allocator);
        const rc = execute(.{
            .io = io,
            .allocator = allocator,
            .fetcher = fake.fetcher(),
            .options = .{},
            .current_version = "v0.1.0",
            .exe_path = exe_path,
            .platform = platform,
            .hooks = .{ .fault = .rename },
            .output = cap.output(),
        });
        try std.testing.expect(rc != 0);
        try std.testing.expect(cap.err.items.len > 0);
        const preserved = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
        defer allocator.free(preserved);
        try std.testing.expectEqualStrings("ORIGINAL", preserved);
        try std.testing.expectEqual(@as(usize, 1), try countDirEntries(tmp.dir));
    }

    // Untrusted path bytes are sanitized per-field in stderr output.
    {
        const evil_path = try std.fmt.allocPrint(allocator, "{s}\x1b]0;INJECT\x07", .{exe_path});
        defer allocator.free(evil_path);
        var fake = FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
        var cap = TestCapture{};
        defer cap.deinit(allocator);
        const rc = execute(.{
            .io = io,
            .allocator = allocator,
            .fetcher = fake.fetcher(),
            .options = .{},
            .current_version = "v0.1.0",
            .exe_path = evil_path,
            .platform = platform,
            .output = cap.output(),
        });
        try std.testing.expect(rc != 0);
        try std.testing.expect(std.mem.indexOfScalar(u8, cap.err.items, 0x1b) == null);
        try std.testing.expect(std.mem.indexOfScalar(u8, cap.err.items, 0x07) == null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err.items, "INJECT") == null);
    }
}

test "TRM-CLI-003 allocating parsers, checksum verifier, extractor and installer are OOM-safe" {
    // @test(TRM-CLI-003.I4#43dab7ee)
    // @test(TRM-CLI-003.I6#f3fd8a0b)
    const allocator = std.testing.allocator;

    const ParserRunner = struct {
        fn run(a: std.mem.Allocator) !void {
            const opts = try parseUpgradeArgs(a, &.{ "--check", "--version", "v1.2.3-rc.1" });
            try std.testing.expect(opts.check);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, ParserRunner.run, .{});

    const members = [_]TarFixtureMember{.{ .name = "perithek", .content = "OOM-BINARY" }};
    const archive = try buildTarGz(allocator, &members);
    defer allocator.free(archive);
    const sums = try buildSums(allocator, "perithek-v0.2.0-x86_64-linux.tar.gz", archive);
    defer allocator.free(sums);

    const ExtractRunner = struct {
        fn run(a: std.mem.Allocator, bytes: []const u8) !void {
            const out = try extractBinaryFromTarGz(a, bytes, .{});
            defer a.free(out);
            try std.testing.expect(out.len > 0);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, ExtractRunner.run, .{archive});

    const ChecksumRunner = struct {
        fn run(a: std.mem.Allocator, text: []const u8) !void {
            const digest = try findAssetChecksum(a, text, "perithek-v0.2.0-x86_64-linux.tar.gz");
            try std.testing.expect(digest != null);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, ChecksumRunner.run, .{sums});

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const exe_path = try tempAbsPath(allocator, tmp.dir, "perithek");
    defer allocator.free(exe_path);

    const InstallRunner = struct {
        fn run(a: std.mem.Allocator, path: []const u8) !void {
            try installBinary(std.testing.io, a, path, "OOM-INSTALL", .{});
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, InstallRunner.run, .{exe_path});
}

test "REVIEW-BUG terminal extractBinaryFromTarGz applies binary size limit to unrelated members" {
    const allocator = std.testing.allocator;
    const members = [_]TarFixtureMember{
        .{ .name = "README", .content = "0123456789abcdef" },
        .{ .name = "perithek", .content = "OK" },
    };
    const archive = try buildTarGz(allocator, &members);
    defer allocator.free(archive);
    const extracted = try extractBinaryFromTarGz(allocator, archive, .{
        .max_tar_bytes = 1024 * 1024,
        .max_binary_bytes = 4,
    });
    defer allocator.free(extracted);
    try std.testing.expectEqualStrings("OK", extracted);
}
