const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const vaxis = @import("vaxis");
const pty = @import("pty.zig");
const manager = @import("manager.zig");
const viewport = @import("viewport.zig");
const shell_init = @import("shell_init.zig");
const upgrade = @import("upgrade.zig");

/// Supported shell type re-exported from `shell_init` (`bash`, `zsh`, `fish`).
pub const Shell = shell_init.Shell;

/// Validates an open-ended agent identifier for `perithek run`: 1 to 63 ASCII
/// bytes starting with an ASCII alphanumeric and continuing with ASCII
/// alphanumerics, periods, underscores, or hyphens.
/// @implements(TRM-CLI-001.I1#6a3c97dd)
pub fn validateAgentName(name: []const u8) bool {
    if (name.len == 0 or name.len > 63) return false;
    if (!std.ascii.isAlphanumeric(name[0])) return false;
    for (name[1..]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) return false;
    }
    return true;
}

/// Options for `perithek init <shell> [--no-wrappers]`.
pub const InitCommand = struct {
    shell: Shell,
    wrappers: bool = true,
};

/// Parsed interactive agent invocation parameters.
pub const RunCommand = struct {
    agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    folders: []const []const u8 = &.{},
    agent_args: []const []const u8 = &.{},
};

/// Parsed `perithek edit [path]` target path (`TRM-CLI-004.I1`).
pub const EditCommand = struct {
    path: []const u8 = "./sbxenv.yaml",
};

/// Top-level CLI command dispatch variant.
pub const Command = union(enum) {
    help,
    version,
    edit: EditCommand,
    init: InitCommand,
    completion: Shell,
    run: RunCommand,
    upgrade: upgrade.Options,
};

/// Explicit domain error set for CLI argument parsing.
pub const ParseError = error{
    OutOfMemory,
    MissingCommand,
    UnknownCommand,
    UnknownFlag,
    MissingNameValue,
    MissingAgentValue,
    InvalidAgentName,
    MissingShell,
    InvalidShell,
    UnsupportedShellFlag,
    ExtraShellArg,
    UpgradeUsage,
    EditUsage,
};

/// Result of parsing CLI arguments (`argv[1..]`). Owns `owned_folders` only.
pub const Parsed = struct {
    command: Command,
    owned_folders: []const []const u8 = &.{},

    pub fn deinit(self: *Parsed, allocator: std.mem.Allocator) void {
        if (self.owned_folders.len > 0) allocator.free(self.owned_folders);
        self.* = undefined;
    }
};

/// CLI help text printed to stdout for `--help` / `-h`.
pub const help_text =
    \\Usage: perithek run [-a|--agent <agent>] [--name <name>] [folder...] [-- <agent_args...>]
    \\       perithek edit [path]
    \\       perithek init <bash|zsh|fish> [--no-wrappers]
    \\       perithek completion <bash|zsh|fish>
    \\       perithek upgrade [--check] [--version <tag>]
    \\
    \\Flags:
    \\  -a, --agent <agent>  Agent to launch inside the sandbox environment
    \\  --name <name>        Override the sandbox name
    \\  -h, --help           Print this help and exit 0 (before "--")
    \\  --version            Print version and exit 0 (before "--")
    \\
    \\Edit:
    \\  perithek edit [path] Open the WYSIWYG editor for path (default ./sbxenv.yaml).
    \\
    \\Upgrade flags:
    \\  --check              Report current and latest versions without modifying the binary
    \\  --version <tag>      Upgrade to a specific release tag (vX.Y.Z)
    \\
    \\Agent names are 1-63 ASCII bytes matching [a-zA-Z0-9][a-zA-Z0-9._-]*.
    \\Folder mounts use HOST[:TARGET][:ro]; plain "." is the primary workspace.
    \\Arguments after "--" pass verbatim after "--" to sbx env run.
    \\
;

/// CLI usage text printed to stderr on E2 usage errors.
pub const usage_text =
    \\Usage: perithek run [-a|--agent <agent>] [--name <name>] [folder...] [-- <agent_args...>]
    \\       perithek edit [path]
    \\       perithek init <bash|zsh|fish> [--no-wrappers]
    \\       perithek completion <bash|zsh|fish>
    \\       perithek upgrade [--check] [--version <tag>]
    \\
    \\Supported shells: bash zsh fish
    \\
;

/// Parses CLI arguments excluding `argv[0]`.
/// @implements(TRM-CLI-001#a74776e1)
/// @implements(TRM-CLI-001.I1#6a3c97dd)
/// @implements(TRM-CLI-001.I5#83ec6157)
/// @implements(TRM-CLI-001.I6#da9e4326)
/// @implements(TRM-CLI-001.E2#9cf8712b)
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
/// @implements(TRM-IN-003#cbf71d0b)
pub fn parse(allocator: std.mem.Allocator, args: []const []const u8) ParseError!Parsed {
    if (args.len > 0 and std.mem.eql(u8, args[0], "upgrade")) {
        const upgrade_options = upgrade.parseUpgradeArgs(allocator, args[1..]) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.HelpRequested => return .{ .command = .help },
            else => return error.UpgradeUsage,
        };
        return .{ .command = .{ .upgrade = upgrade_options } };
    }

    // Flags --help/-h and --version only act before the first "--" separator.
    for (args) |tok| {
        if (std.mem.eql(u8, tok, "--")) break;
        if (std.mem.eql(u8, tok, "--help") or std.mem.eql(u8, tok, "-h")) return .{ .command = .help };
        if (std.mem.eql(u8, tok, "--version")) return .{ .command = .version };
    }

    if (args.len == 0) return error.MissingCommand;
    const first = args[0];

    if (std.mem.eql(u8, first, "init")) {
        const sub = args[1..];
        if (sub.len == 0) return error.MissingShell;
        const shell = shell_init.parseShell(sub[0]) orelse return error.InvalidShell;
        if (sub.len == 1) return .{ .command = .{ .init = .{ .shell = shell, .wrappers = true } } };
        if (sub.len == 2 and std.mem.eql(u8, sub[1], "--no-wrappers")) {
            return .{ .command = .{ .init = .{ .shell = shell, .wrappers = false } } };
        }
        if (std.mem.eql(u8, sub[1], "--no-wrappers")) return error.ExtraShellArg;
        if (sub[1].len > 0 and sub[1][0] == '-') return error.UnsupportedShellFlag;
        return error.ExtraShellArg;
    }

    if (std.mem.eql(u8, first, "completion")) {
        const sub = args[1..];
        if (sub.len == 0) return error.MissingShell;
        const shell = shell_init.parseShell(sub[0]) orelse return error.InvalidShell;
        if (sub.len == 1) return .{ .command = .{ .completion = shell } };
        if (sub[1].len > 0 and sub[1][0] == '-') return error.UnsupportedShellFlag;
        return error.ExtraShellArg;
    }

    if (std.mem.eql(u8, first, "edit")) {
        const sub = args[1..];
        if (sub.len == 0) return .{ .command = .{ .edit = .{ .path = "./sbxenv.yaml" } } };
        if (sub.len > 1) return error.EditUsage;
        const raw_path = sub[0];
        if (raw_path.len == 0 or raw_path[0] == '-') return error.EditUsage;
        security.input.validateHostPath(raw_path) catch return error.EditUsage;
        return .{ .command = .{ .edit = .{ .path = raw_path } } };
    }

    if (std.mem.eql(u8, first, "--")) return error.MissingCommand;
    if (first.len > 0 and first[0] == '-') return error.UnknownFlag;
    if (!std.mem.eql(u8, first, "run")) return error.UnknownCommand;

    var folders: std.ArrayList([]const u8) = .empty;
    errdefer folders.deinit(allocator);

    var cli_name: ?[]const u8 = null;
    var cli_agent: ?[]const u8 = null;
    var agent_args: []const []const u8 = &.{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const tok = args[i];
        if (std.mem.eql(u8, tok, "--")) {
            agent_args = args[i + 1 ..];
            break;
        }
        if (std.mem.eql(u8, tok, "--name")) {
            if (i + 1 >= args.len) return error.MissingNameValue;
            const val = args[i + 1];
            if (val.len == 0 or val[0] == '-') return error.MissingNameValue;
            cli_name = val;
            i += 1;
            continue;
        }
        if (std.mem.eql(u8, tok, "-a") or std.mem.eql(u8, tok, "--agent")) {
            if (i + 1 >= args.len) return error.MissingAgentValue;
            const val = args[i + 1];
            if (val.len == 0 or val[0] == '-') return error.MissingAgentValue;
            if (!validateAgentName(val)) return error.InvalidAgentName;
            cli_agent = val;
            i += 1;
            continue;
        }
        if (tok.len > 0 and tok[0] == '-') return error.UnknownFlag;
        try folders.append(allocator, tok);
    }

    if (folders.items.len == 0) {
        folders.deinit(allocator);
        return .{
            .command = .{ .run = .{
                .agent = cli_agent,
                .cli_name = cli_name,
                .folders = &.{},
                .agent_args = agent_args,
            } },
            .owned_folders = &.{},
        };
    }
    const owned = try folders.toOwnedSlice(allocator);
    return .{
        .command = .{ .run = .{
            .agent = cli_agent,
            .cli_name = cli_name,
            .folders = owned,
            .agent_args = agent_args,
        } },
        .owned_folders = owned,
    };
}

/// Canonical workspace mount persisted or compared in `additionalWorkspaces`.
/// Validated mount entry for `additionalWorkspaces` or folder comparisons.
pub const WorkspaceMount = struct {
    path: []const u8,
    target: ?[]const u8 = null,
    read_only: bool = false,
};

/// Raw `HOST[:TARGET][:ro]` mount syntax components.
pub const FolderSpec = struct {
    host: []const u8,
    target: ?[]const u8 = null,
    read_only: bool = false,
};

/// Explicit domain error set for folder mount syntax, validation, and realpath.
/// Typed folder mount validation/realpath error set (never leaks `anyerror`).
pub const FolderError = error{
    InvalidFolderSyntax,
    InvalidHostPath,
    InvalidTargetPath,
    FolderNotFound,
    OutOfMemory,
};

/// Parses `HOST[:TARGET][:ro]` syntax and validates SEC-INP-001 path rules.
/// @implements(TRM-CLI-001.I4#aead4a1d)
/// @implements(TRM-CLI-001.E4#0cd5fed0)
pub fn parseFolderSpec(raw: []const u8) FolderError!FolderSpec {
    if (raw.len == 0) return error.InvalidFolderSyntax;
    var colon_count: usize = 0;
    for (raw) |c| {
        if (c == ':') colon_count += 1;
    }
    if (colon_count > 2) return error.InvalidFolderSyntax;

    var host_part: []const u8 = raw;
    var target: ?[]const u8 = null;
    var read_only = false;

    if (colon_count == 1) {
        const p1 = std.mem.indexOfScalar(u8, raw, ':').?;
        host_part = raw[0..p1];
        const rest = raw[p1 + 1 ..];
        if (std.mem.eql(u8, rest, "ro")) {
            read_only = true;
        } else {
            target = rest;
        }
    } else if (colon_count == 2) {
        const p1 = std.mem.indexOfScalar(u8, raw, ':').?;
        const p2 = std.mem.indexOfScalarPos(u8, raw, p1 + 1, ':').?;
        host_part = raw[0..p1];
        target = raw[p1 + 1 .. p2];
        const suffix = raw[p2 + 1 ..];
        if (!std.mem.eql(u8, suffix, "ro")) return error.InvalidFolderSyntax;
        read_only = true;
    }

    if (host_part.len == 0) return error.InvalidFolderSyntax;
    security.input.validateCliFolderMountHostPath(host_part) catch return error.InvalidHostPath;
    if (target) |t| {
        security.input.validateContainerTargetPath(t) catch return error.InvalidTargetPath;
    }
    return .{ .host = host_part, .target = target, .read_only = read_only };
}

/// Owned slice of canonical, validated, deduplicated extra mounts.
pub const ResolvedMounts = struct {
    mounts: []WorkspaceMount = &.{},

    pub fn deinit(self: *ResolvedMounts, allocator: std.mem.Allocator) void {
        for (self.mounts) |m| {
            allocator.free(m.path);
            if (m.target) |t| allocator.free(t);
        }
        if (self.mounts.len > 0) allocator.free(self.mounts);
        self.* = .{};
    }
};

/// Resolves `FolderSpec` host paths via realpath against `base_dir` and filters
/// plain `.` or canonical primary-workspace mounts without target or `:ro`.
/// @implements(TRM-CLI-001.I4#aead4a1d)
/// @implements(TRM-CLI-001.E4#0cd5fed0)
pub fn resolveFolderMounts(
    allocator: std.mem.Allocator,
    io: std.Io,
    base_dir: std.Io.Dir,
    specs: []const FolderSpec,
    primary_cwd_real: []const u8,
    primary_workspace: ?[]const u8,
) FolderError!ResolvedMounts {
    var list: std.ArrayList(WorkspaceMount) = .empty;
    errdefer {
        for (list.items) |m| {
            allocator.free(m.path);
            if (m.target) |t| allocator.free(t);
        }
        list.deinit(allocator);
    }

    var alt_primary_buf: [std.fs.max_path_bytes]u8 = undefined;
    var alt_primary_real: ?[]const u8 = null;
    if (primary_workspace) |pw| {
        if (pw.len > 0) {
            if (base_dir.realPathFile(io, pw, &alt_primary_buf)) |n| {
                alt_primary_real = alt_primary_buf[0..n];
            } else |_| {}
        }
    }

    for (specs) |spec| {
        security.input.validateCliFolderMountHostPath(spec.host) catch return error.InvalidHostPath;
        if (spec.target) |t| {
            security.input.validateContainerTargetPath(t) catch return error.InvalidTargetPath;
        }

        var real_buf: [std.fs.max_path_bytes]u8 = undefined;
        const n = base_dir.realPathFile(io, spec.host, &real_buf) catch return error.FolderNotFound;
        const canonical = real_buf[0..n];
        security.input.validateCliFolderMountHostPath(canonical) catch return error.InvalidHostPath;

        const no_target_no_ro = spec.target == null and !spec.read_only;
        if (no_target_no_ro) {
            const is_dot = std.mem.eql(u8, spec.host, ".");
            const is_cwd = std.mem.eql(u8, canonical, primary_cwd_real);
            const is_alt = if (alt_primary_real) |alt| std.mem.eql(u8, canonical, alt) else false;
            if (is_dot or is_cwd or is_alt) continue;
        }

        const candidate_mount = WorkspaceMount{
            .path = canonical,
            .target = spec.target,
            .read_only = spec.read_only,
        };
        var duplicate = false;
        for (list.items) |existing| {
            if (mountsIdentical(existing, candidate_mount)) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;

        const path_copy = try allocator.dupe(u8, canonical);
        errdefer allocator.free(path_copy);
        const target_copy: ?[]u8 = if (spec.target) |t| try allocator.dupe(u8, t) else null;
        errdefer if (target_copy) |t| allocator.free(t);
        try list.append(allocator, .{
            .path = path_copy,
            .target = target_copy,
            .read_only = spec.read_only,
        });
    }

    if (list.items.len == 0) {
        list.deinit(allocator);
        return .{ .mounts = &.{} };
    }
    return .{ .mounts = try list.toOwnedSlice(allocator) };
}

fn mountsIdentical(a: WorkspaceMount, b: WorkspaceMount) bool {
    if (a.read_only != b.read_only) return false;
    if (!std.mem.eql(u8, a.path, b.path)) return false;
    const ta: ?[]const u8 = if (a.target) |t| (if (t.len > 0) t else null) else null;
    const tb: ?[]const u8 = if (b.target) |t| (if (t.len > 0) t else null) else null;
    if (ta == null or tb == null) return ta == null and tb == null;
    return std.mem.eql(u8, ta.?, tb.?);
}

/// Merged view of local and inherited `sbxenv.yaml` returned by `EnvStore`.
/// All slices are owned by the snapshot and released by `deinit`.
pub const EnvSnapshot = struct {
    local_exists: bool = false,
    agent: ?[]const u8 = null,
    name: ?[]const u8 = null,
    primary_workspace: ?[]const u8 = null,
    env_paths: []const []const u8 = &.{},
    additional_workspaces: []const WorkspaceMount = &.{},

    pub fn deinit(self: *EnvSnapshot, allocator: std.mem.Allocator) void {
        if (self.agent) |s| allocator.free(s);
        if (self.name) |s| allocator.free(s);
        if (self.primary_workspace) |s| allocator.free(s);
        for (self.env_paths) |p| allocator.free(p);
        if (self.env_paths.len > 0) allocator.free(self.env_paths);
        for (self.additional_workspaces) |m| {
            allocator.free(m.path);
            if (m.target) |t| allocator.free(t);
        }
        if (self.additional_workspaces.len > 0) allocator.free(self.additional_workspaces);
        self.* = .{};
    }
};

/// Request for the YAML store to atomically create/merge local `sbxenv.yaml`.
pub const WriteLocalRequest = struct {
    local_path: []const u8 = "./sbxenv.yaml",
    agent: []const u8,
    cli_name: ?[]const u8 = null,
    derived_name: []const u8,
    additional_workspaces: []const WorkspaceMount,
    create_if_missing: bool = true,
};

/// Typed storage port error set for `EnvStore` implementations.
pub const EnvStoreError = error{
    OutOfMemory,
    ReadFailed,
    MalformedEnvironment,
    WriteFailed,
    Unsupported,
};

/// Runtime vtable seam for local/inherited `sbxenv.yaml` reads and atomic writes.
/// S-04/SL-01 (`src/folders/store.zig`) plugs its YAML store into this interface
/// without duplicating YAML parsing in terminal code.
pub const EnvStore = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    pub const VTable = struct {
        readMerged: *const fn (
            ctx: ?*anyopaque,
            io: std.Io,
            allocator: std.mem.Allocator,
            local_path: []const u8,
            templates_dir: ?[]const u8,
        ) EnvStoreError!EnvSnapshot,
        writeLocal: *const fn (
            ctx: ?*anyopaque,
            io: std.Io,
            allocator: std.mem.Allocator,
            request: WriteLocalRequest,
        ) EnvStoreError!void,
    };

    pub fn readMerged(
        self: EnvStore,
        io: std.Io,
        allocator: std.mem.Allocator,
        local_path: []const u8,
        templates_dir: ?[]const u8,
    ) EnvStoreError!EnvSnapshot {
        return self.vtable.readMerged(self.ctx, io, allocator, local_path, templates_dir);
    }

    pub fn writeLocal(
        self: EnvStore,
        io: std.Io,
        allocator: std.mem.Allocator,
        request: WriteLocalRequest,
    ) EnvStoreError!void {
        return self.vtable.writeLocal(self.ctx, io, allocator, request);
    }
};

/// Pre-S-04 default `EnvStore`: checks local file existence and resolves launch
/// paths for existing local files; never hand-parses or hand-writes YAML.
pub fn defaultEnvStore() EnvStore {
    return .{ .vtable = &default_env_store_vtable };
}

fn defaultReadMerged(
    _: ?*anyopaque,
    io: std.Io,
    allocator: std.mem.Allocator,
    local_path: []const u8,
    _: ?[]const u8,
) EnvStoreError!EnvSnapshot {
    std.Io.Dir.cwd().access(io, local_path, .{}) catch |err| switch (err) {
        error.FileNotFound => return .{ .local_exists = false },
        else => return error.ReadFailed,
    };
    const paths = allocator.alloc([]const u8, 1) catch return error.OutOfMemory;
    errdefer allocator.free(paths);
    paths[0] = allocator.dupe(u8, local_path) catch return error.OutOfMemory;
    return .{
        .local_exists = true,
        .env_paths = paths,
    };
}

fn defaultWriteLocal(
    _: ?*anyopaque,
    _: std.Io,
    _: std.mem.Allocator,
    _: WriteLocalRequest,
) EnvStoreError!void {
    return error.Unsupported;
}

const default_env_store_vtable = EnvStore.VTable{
    .readMerged = defaultReadMerged,
    .writeLocal = defaultWriteLocal,
};

/// Explicit domain error set for environment preparation before sandbox launch.
/// Typed preparation error set covering folder, name, agent, store, and sandbox checks.
pub const PrepareError = error{
    OutOfMemory,
    InvalidFolderSyntax,
    InvalidHostPath,
    InvalidTargetPath,
    FolderNotFound,
    InvalidSandboxName,
    MissingAgent,
    InvalidAgentName,
    OverlayCreateFailed,
    PresentSandboxFolderMismatch,
    SandboxCheckFailed,
    StoreReadFailed,
    StoreWriteFailed,
    EnvPathsMissing,
    BackendUnavailable,
};

/// Inputs for `prepareEnvironment` before sandbox launch.
pub const PrepareOptions = struct {
    io: std.Io,
    base_dir: std.Io.Dir = .cwd(),
    local_path: []const u8 = "./sbxenv.yaml",
    command: RunCommand,
    workdir_basename: []const u8,
    templates_dir: ?[]const u8 = null,
    temp_dir: ?[]const u8 = null,
    store: EnvStore,
    backend: ?sandbox.backend.SbxBackend = null,
    stderr_fd: ?c_int = null,
};

fn unlinkPath(path: []const u8) void {
    if (path.len == 0 or path.len >= std.fs.max_path_bytes) return;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const z: [:0]const u8 = buf[0..path.len :0];
    _ = std.c.unlink(z.ptr);
}

var overlay_counter: std.atomic.Value(u64) = .init(0);

fn sanitizeTempDir(candidate: []const u8) ?[]const u8 {
    if (candidate.len == 0) return null;
    if (candidate[0] != '/') return null;
    const trimmed = std.mem.trimEnd(u8, candidate, "/");
    if (trimmed.len == 0) return null;
    security.input.validateHostPath(candidate) catch return null;
    return trimmed;
}

fn resolveOverlayTempDir(explicit_dir: ?[]const u8, env_map: ?*const std.process.Environ.Map) []const u8 {
    if (explicit_dir) |td| {
        if (sanitizeTempDir(td)) |valid| return valid;
    }
    if (env_map) |map| {
        if (map.get("TMPDIR")) |td| {
            if (sanitizeTempDir(td)) |valid| return valid;
        }
    }
    return "/tmp";
}

fn createOverlayFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    temp_dir: []const u8,
    agent: []const u8,
) PrepareError![]u8 {
    const trimmed = std.mem.trimEnd(u8, temp_dir, "/");
    if (trimmed.len == 0 or trimmed[0] != '/') return error.OverlayCreateFailed;
    security.input.validateHostPath(trimmed) catch return error.OverlayCreateFailed;
    const base = trimmed;
    const content = std.fmt.allocPrint(
        allocator,
        "schemaVersion: \"1\"\nagent: \"{s}\"\n",
        .{agent},
    ) catch return error.OutOfMemory;
    defer allocator.free(content);

    const pid = std.c.getpid();
    var attempts: usize = 0;
    while (attempts < 100) : (attempts += 1) {
        var random_bytes: [8]u8 = undefined;
        io.random(&random_bytes);
        const random_hex = std.fmt.bytesToHex(random_bytes, .lower);
        const counter = overlay_counter.fetchAdd(1, .monotonic);
        const path = std.fmt.allocPrint(
            allocator,
            "{s}/perithek-agent-{d}-{d}-{s}.yaml",
            .{ base, pid, counter, random_hex[0..] },
        ) catch return error.OutOfMemory;
        errdefer allocator.free(path);
        security.input.validateHostPath(path) catch return error.OverlayCreateFailed;

        if (path.len >= std.fs.max_path_bytes) return error.OverlayCreateFailed;
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        @memcpy(path_buf[0..path.len], path);
        path_buf[path.len] = 0;
        const path_z: [:0]const u8 = path_buf[0..path.len :0];
        const flags = std.c.O{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .CLOEXEC = true,
        };
        const fd = std.c.open(path_z.ptr, flags, @as(std.c.mode_t, 0o600));
        if (fd < 0) {
            const err = std.posix.errno(fd);
            if (err == .EXIST) {
                allocator.free(path);
                continue;
            }
            return error.OverlayCreateFailed;
        }
        var off: usize = 0;
        var write_ok = true;
        while (off < content.len) {
            const rc = std.c.write(fd, content[off..].ptr, content.len - off);
            if (rc > 0) {
                off += @intCast(rc);
                continue;
            }
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            write_ok = false;
            break;
        }
        _ = std.c.close(fd);
        if (!write_ok) {
            unlinkPath(path);
            return error.OverlayCreateFailed;
        }
        return path;
    }
    return error.OverlayCreateFailed;
}

/// Prepared launch context; owns `snapshot` backing `env_paths` and `sbxenv_name`,
/// plus `resolved_agent` and any temporary overlay YAML file.
pub const LaunchPlan = struct {
    snapshot: EnvSnapshot,
    resolved_name: sandbox.naming.ResolvedName,
    resolved_agent: []u8,
    overlay_path: ?[]u8 = null,

    pub fn deinit(self: *LaunchPlan, allocator: std.mem.Allocator) void {
        if (self.overlay_path) |path| {
            unlinkPath(path);
            allocator.free(path);
        }
        allocator.free(self.resolved_agent);
        self.snapshot.deinit(allocator);
        self.* = undefined;
    }

    pub fn managerContext(
        self: *const LaunchPlan,
        command: RunCommand,
        workdir_basename: []const u8,
        vm_shell: []const u8,
    ) manager.Context {
        return .{
            .env_paths = self.snapshot.env_paths,
            .cli_name = command.cli_name,
            .sbxenv_name = self.snapshot.name,
            .agent = self.resolved_agent,
            .workdir_basename = workdir_basename,
            .agent_args = command.agent_args,
            .vm_shell = vm_shell,
        };
    }
};

fn writeFdAll(fd: c_int, bytes: []const u8) SessionError!void {
    if (fd < 0) return error.WriteFailed;
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = std.c.write(fd, bytes[off..].ptr, bytes.len - off);
        if (rc > 0) {
            off += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return error.WriteFailed;
    }
}

/// Best-effort write used by teardown vtable callbacks that cannot return errors.
fn writeFdBestEffort(fd: c_int, bytes: []const u8) void {
    if (fd < 0) return;
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = std.c.write(fd, bytes[off..].ptr, bytes.len - off);
        if (rc > 0) {
            off += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return;
    }
}

fn writeDiag(stderr_fd: ?c_int, text: []const u8) void {
    if (stderr_fd) |fd| writeFdBestEffort(fd, text);
}

fn isBareAgentFolderName(host: []const u8) bool {
    if (host.len == 0) return false;
    if (std.mem.indexOfScalar(u8, host, '/') != null) return false;
    if (std.mem.indexOfScalar(u8, host, '.') != null) return false;
    return validateAgentName(host);
}

fn writeFolderResolutionDiag(
    stderr_fd: ?c_int,
    io: std.Io,
    base_dir: std.Io.Dir,
    specs: []const FolderSpec,
) void {
    for (specs) |spec| {
        var real_buf: [std.fs.max_path_bytes]u8 = undefined;
        if (base_dir.realPathFile(io, spec.host, &real_buf)) |_| {
            continue;
        } else |_| {
            if (isBareAgentFolderName(spec.host)) {
                var msg_buf: [512]u8 = undefined;
                const msg = std.fmt.bufPrint(
                    &msg_buf,
                    "perithek: folder \"{s}\" not found (to select an agent, use: perithek run -a {s})\n",
                    .{ spec.host, spec.host },
                ) catch "";
                if (msg.len > 0) {
                    writeDiag(stderr_fd, msg);
                    return;
                }
            }
            break;
        }
    }
    writeDiag(stderr_fd, "perithek: folder path validation or realpath check failed\n");
}

fn readMergedOrDiag(
    store: EnvStore,
    options: PrepareOptions,
    allocator: std.mem.Allocator,
) PrepareError!EnvSnapshot {
    return store.readMerged(options.io, allocator, options.local_path, options.templates_dir) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            writeDiag(options.stderr_fd, "perithek: failed to read local/merged sbxenv.yaml configuration\n");
            return error.StoreReadFailed;
        },
    };
}

/// Validates CLI folders, resolves local sbxenv via `EnvStore`, checks sandbox
/// absence via `SbxBackend` before atomic writes, resolves agent/name policy, and
/// writes a temporary agent overlay YAML when the CLI agent overrides sbxenv.
/// @implements(TRM-CLI-001#a74776e1)
/// @implements(TRM-CLI-001.I4#aead4a1d)
/// @implements(TRM-CLI-001.I5#83ec6157)
/// @implements(TRM-CLI-001.I6#da9e4326)
/// @implements(TRM-CLI-001.I7#202fadd4)
/// @implements(TRM-CLI-001.S2#64d3b426)
/// @implements(TRM-CLI-001.S3#8e558ee6)
/// @implements(TRM-CLI-001.E3#933c7621)
/// @implements(TRM-CLI-001.E4#0cd5fed0)
pub fn prepareEnvironment(
    allocator: std.mem.Allocator,
    options: PrepareOptions,
) PrepareError!LaunchPlan {
    var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cwd_n = options.base_dir.realPath(options.io, &cwd_buf) catch {
        writeDiag(options.stderr_fd, "perithek: failed to resolve project directory\n");
        return error.FolderNotFound;
    };
    const cwd_real = cwd_buf[0..cwd_n];

    const specs_buf = allocator.alloc(FolderSpec, options.command.folders.len) catch return error.OutOfMemory;
    defer if (specs_buf.len > 0) allocator.free(specs_buf);
    for (options.command.folders, 0..) |raw_folder, i| {
        specs_buf[i] = parseFolderSpec(raw_folder) catch |err| {
            writeDiag(options.stderr_fd, "perithek: invalid folder mount syntax or SEC-INP-001 validation failed\n");
            return err;
        };
    }

    var snapshot = try readMergedOrDiag(options.store, options, allocator);
    errdefer snapshot.deinit(allocator);

    const resolved_source: []const u8 = blk: {
        if (options.command.agent) |raw_agent| {
            if (!validateAgentName(raw_agent)) {
                writeDiag(options.stderr_fd, "perithek: invalid agent identifier; pass a valid --agent <name>\n");
                return error.InvalidAgentName;
            }
            break :blk raw_agent;
        }
        if (!snapshot.local_exists) {
            writeDiag(options.stderr_fd, "perithek: no local sbxenv.yaml agent configured; pass --agent <name> or set agent: in ./sbxenv.yaml\n");
            return error.MissingAgent;
        }
        const declared = snapshot.agent orelse {
            writeDiag(options.stderr_fd, "perithek: no agent configured; pass --agent <name> or set agent: in ./sbxenv.yaml\n");
            return error.MissingAgent;
        };
        if (!validateAgentName(declared)) {
            writeDiag(options.stderr_fd, "perithek: invalid agent in sbxenv.yaml; pass --agent <name> or set a valid agent: in ./sbxenv.yaml\n");
            return error.MissingAgent;
        }
        break :blk declared;
    };
    const resolved_agent = allocator.dupe(u8, resolved_source) catch return error.OutOfMemory;
    errdefer allocator.free(resolved_agent);

    const yaml_name: ?[]const u8 = if (snapshot.name) |n| (if (n.len > 0) n else null) else null;
    const resolved_name = sandbox.naming.resolve(.{
        .cli_name = options.command.cli_name,
        .sbxenv_name = yaml_name,
        .agent = resolved_agent,
        .workdir_basename = options.workdir_basename,
    }) catch {
        writeDiag(options.stderr_fd, "perithek: sandbox name validation failed\n");
        return error.InvalidSandboxName;
    };

    var resolved_mounts = resolveFolderMounts(
        allocator,
        options.io,
        options.base_dir,
        specs_buf,
        cwd_real,
        snapshot.primary_workspace,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            writeFolderResolutionDiag(options.stderr_fd, options.io, options.base_dir, specs_buf);
            return err;
        },
    };
    defer resolved_mounts.deinit(allocator);

    const extra_mounts = resolved_mounts.mounts;
    const missing_buf = allocator.alloc(WorkspaceMount, extra_mounts.len) catch return error.OutOfMemory;
    defer if (missing_buf.len > 0) allocator.free(missing_buf);
    var missing_count: usize = 0;
    for (extra_mounts) |mount| {
        var declared = false;
        for (snapshot.additional_workspaces) |stored| {
            if (mountsIdentical(stored, mount)) {
                declared = true;
                break;
            }
        }
        if (!declared) {
            missing_buf[missing_count] = mount;
            missing_count += 1;
        }
    }

    if (missing_count > 0) {
        const be = options.backend orelse {
            writeDiag(options.stderr_fd, "perithek: sandbox backend unavailable for sbx ls check\n");
            return error.BackendUnavailable;
        };
        switch (be.listSandboxes(allocator)) {
            .err => |berr_value| {
                var berr = berr_value;
                defer berr.deinit(allocator);
                writeDiag(options.stderr_fd, "perithek: failed to query sandboxes before folder merge: ");
                writeDiag(options.stderr_fd, berr.summary());
                writeDiag(options.stderr_fd, "\n");
                const stderr_detail = berr.sanitizedStderr();
                if (stderr_detail.len > 0) {
                    writeDiag(options.stderr_fd, stderr_detail);
                    writeDiag(options.stderr_fd, "\n");
                }
                return error.SandboxCheckFailed;
            },
            .ok => |items| {
                defer sandbox.backend.freeItems(sandbox.backend.SandboxInfo, allocator, items);
                var present = false;
                for (items) |info| {
                    if (std.mem.eql(u8, info.name, resolved_name.slice())) {
                        present = true;
                        break;
                    }
                }
                if (present) {
                    writeDiag(options.stderr_fd, "perithek: folder arguments differ from present sandbox; use the Folders dialog to change folder mounts\n");
                    return error.PresentSandboxFolderMismatch;
                }
            },
        }

        options.store.writeLocal(options.io, allocator, .{
            .local_path = options.local_path,
            .agent = resolved_agent,
            .cli_name = options.command.cli_name,
            .derived_name = resolved_name.slice(),
            .additional_workspaces = missing_buf[0..missing_count],
            .create_if_missing = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                writeDiag(options.stderr_fd, "perithek: failed to atomically merge folders into local sbxenv.yaml\n");
                return error.StoreWriteFailed;
            },
        };

        const updated = try readMergedOrDiag(options.store, options, allocator);
        snapshot.deinit(allocator);
        snapshot = updated;
    } else if (!snapshot.local_exists) {
        options.store.writeLocal(options.io, allocator, .{
            .local_path = options.local_path,
            .agent = resolved_agent,
            .cli_name = options.command.cli_name,
            .derived_name = resolved_name.slice(),
            .additional_workspaces = &.{},
            .create_if_missing = true,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                writeDiag(options.stderr_fd, "perithek: local sbxenv.yaml is absent and could not be initialized\n");
                return error.StoreWriteFailed;
            },
        };

        const updated = try readMergedOrDiag(options.store, options, allocator);
        snapshot.deinit(allocator);
        snapshot = updated;
    }

    if (snapshot.env_paths.len == 0) {
        writeDiag(options.stderr_fd, "perithek: no environment file paths resolved for sbx env run\n");
        return error.EnvPathsMissing;
    }

    const need_overlay = if (options.command.agent) |raw_agent|
        (if (snapshot.agent) |declared| !std.mem.eql(u8, declared, raw_agent) else true)
    else
        false;

    var overlay_path: ?[]u8 = null;
    errdefer if (overlay_path) |path| {
        unlinkPath(path);
        allocator.free(path);
    };

    if (need_overlay) {
        const temp_dir = resolveOverlayTempDir(options.temp_dir, null);
        const overlay = try createOverlayFile(options.io, allocator, temp_dir, resolved_agent);
        overlay_path = overlay;

        const old_len = snapshot.env_paths.len;
        const new_paths = allocator.alloc([]const u8, old_len + 1) catch return error.OutOfMemory;
        for (snapshot.env_paths, 0..) |existing, i| new_paths[i] = existing;
        const overlay_env_copy = allocator.dupe(u8, overlay) catch {
            allocator.free(new_paths);
            return error.OutOfMemory;
        };
        new_paths[old_len] = overlay_env_copy;
        if (snapshot.env_paths.len > 0) allocator.free(snapshot.env_paths);
        snapshot.env_paths = new_paths;
    }

    return .{
        .snapshot = snapshot,
        .resolved_name = resolved_name,
        .resolved_agent = resolved_agent,
        .overlay_path = overlay_path,
    };
}

/// File descriptors used for host stdin, stdout, and stderr.
pub const Streams = struct {
    stdin_fd: c_int = 0,
    stdout_fd: c_int = 1,
    stderr_fd: c_int = 2,
};

/// Explicit error set for host terminal session setup.
pub const SessionError = error{
    NotATty,
    TermiosGetFailed,
    TermiosSetFailed,
    WriteFailed,
    OutOfMemory,
};

fn tcGetAttr(fd: c_int, term: *std.posix.termios) bool {
    if (builtin.os.tag == .linux) {
        while (true) {
            const rc = std.os.linux.tcgetattr(fd, term);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => return true,
                .INTR => continue,
                else => return false,
            }
        }
    }
    while (true) {
        const rc = std.c.tcgetattr(fd, term);
        switch (std.c.errno(rc)) {
            .SUCCESS => return true,
            .INTR => continue,
            else => return false,
        }
    }
}

fn tcSetAttr(fd: c_int, action: std.posix.TCSA, term: *const std.posix.termios) bool {
    if (builtin.os.tag == .linux) {
        while (true) {
            const rc = std.os.linux.tcsetattr(fd, action, term);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => return true,
                .INTR => continue,
                else => return false,
            }
        }
    }
    while (true) {
        const rc = std.c.tcsetattr(fd, action, term);
        switch (std.c.errno(rc)) {
            .SUCCESS => return true,
            .INTR => continue,
            else => return false,
        }
    }
}

/// Pure POSIX cfmakeraw-equivalent termios transformation for the host terminal.
/// @implements(TRM-CLI-001.I2#a1fe7bf3)
pub fn rawTermios(original: std.posix.termios) std.posix.termios {
    var raw = original;
    raw.iflag.IGNBRK = false;
    raw.iflag.BRKINT = false;
    raw.iflag.PARMRK = false;
    raw.iflag.ISTRIP = false;
    raw.iflag.INLCR = false;
    raw.iflag.IGNCR = false;
    raw.iflag.ICRNL = false;
    raw.iflag.IXON = false;
    raw.oflag.OPOST = false;
    raw.lflag.ECHO = false;
    raw.lflag.ECHONL = false;
    raw.lflag.ICANON = false;
    raw.lflag.ISIG = false;
    raw.lflag.IEXTEN = false;
    raw.cflag.PARENB = false;
    raw.cflag.CSIZE = .CS8;
    raw.cflag.CREAD = true;
    const vmin_idx: usize = @backingInt(std.posix.V.MIN);
    const vtime_idx: usize = @backingInt(std.posix.V.TIME);
    raw.cc[vmin_idx] = 1;
    raw.cc[vtime_idx] = 0;
    return raw;
}

/// Host terminal alternate-screen, window-title, and termios lifecycle.
/// Manages host alternate screen, window title, and saved/restored termios.
/// @implements(TUI-SEL-001.I6#1133e632)
pub const TerminalSession = struct {
    streams: Streams,
    original_termios: std.posix.termios = undefined,
    has_saved_termios: bool = false,
    active: bool = false,
    termios_restored: bool = true,
    title_restored: bool = true,

    pub const enter_sequence = "\x1b[?1049h\x1b[?2004h\x1b[?1000h\x1b[?1006h\x1b[?1002h\x1b[?1003h";
    pub const exit_sequence = "\x1b[?2004l\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?25h\x1b[?1049l";
    pub const title_clear_sequence = "\x1b]2;\x07";

    pub fn init(streams: Streams) TerminalSession {
        return .{ .streams = streams };
    }

    /// Enters the current host terminal alternate screen and raw mode after
    /// verifying both stdin and stdout are TTYs (E1: zero escape writes otherwise).
    /// @implements(TRM-CLI-001.I2#a1fe7bf3)
    /// @implements(TRM-CLI-001.E1#ec1c2f04)
    pub fn enter(self: *TerminalSession, allocator: std.mem.Allocator, title_label: []const u8) SessionError!void {
        if (std.c.isatty(self.streams.stdin_fd) != 1 or std.c.isatty(self.streams.stdout_fd) != 1) {
            return error.NotATty;
        }
        var saved: std.posix.termios = undefined;
        if (!tcGetAttr(self.streams.stdin_fd, &saved)) return error.TermiosGetFailed;

        const title_osc = security.display.buildOsc2Title(allocator, title_label) catch return error.OutOfMemory;
        defer allocator.free(title_osc);

        const raw = rawTermios(saved);
        if (!tcSetAttr(self.streams.stdin_fd, .NOW, &raw)) return error.TermiosSetFailed;
        errdefer _ = tcSetAttr(self.streams.stdin_fd, .NOW, &saved);

        try writeFdAll(self.streams.stdout_fd, enter_sequence);
        try writeFdAll(self.streams.stdout_fd, title_osc);

        self.original_termios = saved;
        self.has_saved_termios = true;
        self.active = true;
        self.termios_restored = false;
        self.title_restored = false;
    }

    /// Restores original termios and leaves alternate screen once.
    /// @implements(TRM-CLI-001.I2#a1fe7bf3)
    pub fn restoreTerminal(self: *TerminalSession) void {
        if (self.termios_restored) return;
        writeFdBestEffort(self.streams.stdout_fd, exit_sequence);
        if (self.has_saved_termios) {
            _ = tcSetAttr(self.streams.stdin_fd, .NOW, &self.original_termios);
        }
        self.termios_restored = true;
        self.active = false;
    }

    /// Clears/restores host window title via sanitized OSC 2 so no stale title persists.
    /// @implements(TRM-CLI-001.I2#a1fe7bf3)
    pub fn restoreTitle(self: *TerminalSession) void {
        if (self.title_restored) return;
        writeFdBestEffort(self.streams.stdout_fd, title_clear_sequence);
        self.title_restored = true;
    }

    pub fn restoreAll(self: *TerminalSession) void {
        self.restoreTerminal();
        self.restoreTitle();
    }

    pub fn hostTerminal(self: *TerminalSession) manager.HostTerminal {
        return .{ .ctx = self, .vtable = &host_terminal_vtable };
    }

    pub fn deinit(self: *TerminalSession) void {
        self.restoreAll();
        self.active = false;
    }
};

fn sessionHostRestore(ctx: ?*anyopaque) void {
    const self: *TerminalSession = @ptrCast(@alignCast(ctx.?));
    self.restoreTerminal();
}

fn sessionHostRestoreTitle(ctx: ?*anyopaque) void {
    const self: *TerminalSession = @ptrCast(@alignCast(ctx.?));
    self.restoreTitle();
}

const host_terminal_vtable = manager.HostTerminal.VTable{
    .restore = sessionHostRestore,
    .restoreTitle = sessionHostRestoreTitle,
};

/// Explicit error set for self-pipe signal setup.
pub const SignalError = error{
    SignalPipeFailed,
    SignalInstallFailed,
};

const signal_watched_sigs = [_]std.posix.SIG{ .INT, .TERM, .HUP, .WINCH };

var signal_pipe_write_fd: std.atomic.Value(c_int) = .init(-1);
var signal_pending_num: std.atomic.Value(u32) = .init(0);
var signal_resize_flag: std.atomic.Value(bool) = .init(false);

fn posixSignalHandler(sig: std.c.SIG) callconv(.c) void {
    const saved_errno = std.c._errno().*;
    defer std.c._errno().* = saved_errno;
    const number: u32 = @backingInt(sig);
    const winch_num: u32 = @backingInt(std.posix.SIG.WINCH);
    if (number == winch_num) {
        signal_resize_flag.store(true, .release);
    } else {
        signal_pending_num.store(number, .release);
    }
    const fd = signal_pipe_write_fd.load(.acquire);
    if (fd >= 0) {
        var byte: [1]u8 = .{@as(u8, @truncate(number))};
        _ = std.c.write(fd, &byte, 1);
    }
}

fn setCloexecFd(fd: c_int) bool {
    return std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) == 0;
}

fn createNonblockPipe(fds: *[2]c_int) bool {
    fds.* = .{ -1, -1 };
    if (comptime builtin.os.tag == .linux) {
        const flags = std.c.O{ .CLOEXEC = true, .NONBLOCK = true };
        if (std.c.pipe2(fds, flags) != 0) {
            fds.* = .{ -1, -1 };
            return false;
        }
        return true;
    }
    if (std.c.pipe(fds) != 0) {
        fds.* = .{ -1, -1 };
        return false;
    }
    for (fds) |fd| {
        if (!setNonblockFd(fd) or !setCloexecFd(fd)) {
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
            fds.* = .{ -1, -1 };
            return false;
        }
    }
    return true;
}

/// Self-pipe backed SIGINT/SIGTERM/SIGHUP (+ SIGWINCH) dispatcher.
/// Async signal handlers only update atomics and write one byte to a nonblocking self-pipe.
/// @implements(TRM-CLI-001.I2#a1fe7bf3)
pub const SignalGuard = struct {
    pipe_fds: [2]c_int = .{ -1, -1 },
    old_actions: [signal_watched_sigs.len]std.posix.Sigaction = undefined,
    installed_count: usize = 0,

    pub fn init() SignalError!SignalGuard {
        if (signal_pipe_write_fd.load(.seq_cst) != -1) return error.SignalPipeFailed;
        var fds: [2]c_int = undefined;
        if (!createNonblockPipe(&fds)) return error.SignalPipeFailed;

        signal_pending_num.store(0, .seq_cst);
        signal_resize_flag.store(false, .seq_cst);
        signal_pipe_write_fd.store(fds[1], .seq_cst);
        errdefer {
            signal_pipe_write_fd.store(-1, .seq_cst);
            signal_pending_num.store(0, .seq_cst);
            signal_resize_flag.store(false, .seq_cst);
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
        }

        var act = std.mem.zeroes(std.posix.Sigaction);
        act.handler = .{ .handler = posixSignalHandler };
        act.mask = std.posix.sigemptyset();
        act.flags = 0;

        var old_actions: [signal_watched_sigs.len]std.posix.Sigaction = undefined;
        var installed: usize = 0;
        errdefer {
            for (0..installed) |i| {
                _ = std.c.sigaction(signal_watched_sigs[i], &old_actions[i], null);
            }
        }
        for (signal_watched_sigs, 0..) |sig, i| {
            if (std.c.sigaction(sig, &act, &old_actions[i]) != 0) return error.SignalInstallFailed;
            installed = i + 1;
        }

        return .{
            .pipe_fds = fds,
            .old_actions = old_actions,
            .installed_count = installed,
        };
    }

    pub fn deinit(self: *SignalGuard) void {
        if (self.pipe_fds[0] < 0 and self.pipe_fds[1] < 0) return;
        for (0..self.installed_count) |i| {
            _ = std.c.sigaction(signal_watched_sigs[i], &self.old_actions[i], null);
        }
        signal_pipe_write_fd.store(-1, .seq_cst);
        signal_pending_num.store(0, .seq_cst);
        signal_resize_flag.store(false, .seq_cst);
        if (self.pipe_fds[0] >= 0) _ = std.c.close(self.pipe_fds[0]);
        if (self.pipe_fds[1] >= 0) _ = std.c.close(self.pipe_fds[1]);
        self.pipe_fds = .{ -1, -1 };
        self.installed_count = 0;
    }

    pub fn readFd(self: *const SignalGuard) c_int {
        return self.pipe_fds[0];
    }

    pub fn pendingSignal(self: *SignalGuard) ?std.posix.SIG {
        if (self.pipe_fds[0] >= 0) {
            var drain: [64]u8 = undefined;
            while (true) {
                const rc = std.c.read(self.pipe_fds[0], &drain, drain.len);
                if (rc > 0) continue;
                if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
                break;
            }
        }
        const num = signal_pending_num.swap(0, .seq_cst);
        if (num == 0) return null;
        const tag: std.meta.Tag(std.posix.SIG) = @intCast(num);
        return @fromBackingInt(@intCast(tag));
    }

    pub fn takeResizePending(self: *SignalGuard) bool {
        _ = self;
        return signal_resize_flag.swap(false, .seq_cst);
    }
};

/// Signature of the host config loader seam (defaults to `config.load`).
pub const ConfigLoader = *const fn (
    io: std.Io,
    allocator: std.mem.Allocator,
    env: config.config.Env,
) config.config.Error!config.HostConfig;

/// Request passed to an interactive session runner implementation (`tui.session`).
pub const SessionRequest = struct {
    io: std.Io,
    streams: Streams,
    command: RunCommand,
    plan: *const LaunchPlan,
    host_config: *const config.HostConfig,
    workdir_basename: []const u8,
    vm_shell: []const u8,
    backend: sandbox.backend.SbxBackend,
    spawner: manager.Spawner,
    env_map: ?*std.process.Environ.Map = null,
    loop_budget: ?usize = null,
    poll_timeout_ms: i32 = 20,
    policy_syncer: ?PolicySyncer = null,
    fresh_sandbox: bool = false,
    local_path: []const u8 = "",
};

/// Runtime vtable hook allowing the composition root to inject the full TUI session.
pub const SessionRunner = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    pub const VTable = struct {
        run: *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, request: SessionRequest) u8,
    };
};

/// Outcome returned by the interactive startup template selection dialog.
pub const TemplatePickerOutcome = enum {
    selected,
    cancelled,
};

/// Typed error set for the startup template picker port.
pub const TemplatePickerError = error{
    OutOfMemory,
    Failed,
};

/// Inputs passed to the startup template picker after CLI folders are validated.
pub const TemplatePickerRequest = struct {
    io: std.Io,
    streams: Streams,
    templates_dir: ?[]const u8 = null,
    home: []const u8 = "",
    agents: []const []const u8 = &.{},
    cli_agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8 = "",
    local_path: []const u8 = "./sbxenv.yaml",
    resolved_mounts: []const WorkspaceMount = &.{},
    env_map: ?*std.process.Environ.Map = null,
};

/// Runtime vtable seam allowing the composition root to inject the startup picker.
pub const TemplatePicker = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    /// Vtable entries implemented by the startup template picker adapter.
    pub const VTable = struct {
        pick: *const fn (
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            request: TemplatePickerRequest,
        ) TemplatePickerError!TemplatePickerOutcome,
    };

    /// Invoke the picker adapter with the given allocation scope and request.
    pub fn pick(
        self: TemplatePicker,
        allocator: std.mem.Allocator,
        request: TemplatePickerRequest,
    ) TemplatePickerError!TemplatePickerOutcome {
        return self.vtable.pick(self.ctx, allocator, request);
    }
};

/// Inputs passed to the standalone `perithek edit [path]` editor adapter.
pub const EditRequest = struct {
    io: std.Io,
    streams: Streams = .{},
    target_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    home: []const u8 = "",
    agents: []const []const u8 = &.{},
    cli_agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8 = "",
    env_map: ?*std.process.Environ.Map = null,
    backend: ?sandbox.backend.SbxBackend = null,
};

/// Outcome of the standalone editor adapter (`exit` code or launch `run`).
pub const EditOutcome = union(enum) {
    exit: u8,
    run,
};

/// Runtime vtable seam injecting the WYSIWYG editor (`TRM-CLI-004`).
pub const EnvEditor = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable = &VTable{},

    pub const VTable = struct {
        run: *const fn (
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            request: EditRequest,
        ) EditOutcome = unavailable,
    };

    fn unavailable(_: ?*anyopaque, _: std.mem.Allocator, _: EditRequest) EditOutcome {
        return .{ .exit = 1 };
    }
};

/// Inputs passed to the fresh-sandbox declarative policy sync hook (`FLD-POL-001`).
pub const PolicySyncRequest = struct {
    io: std.Io,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    local_path: []const u8,
    templates_dir: ?[]const u8 = null,
};

/// Runtime vtable seam syncing `.perithek.yaml` policies on fresh sandbox creation.
pub const PolicySyncer = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable = &VTable{},

    pub const VTable = struct {
        sync: *const fn (
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            request: PolicySyncRequest,
        ) void = noop,
    };

    fn noop(_: ?*anyopaque, _: std.mem.Allocator, _: PolicySyncRequest) void {}
};

/// Runtime dependencies and I/O configuration for `runCli`.
pub const RunContext = struct {
    io: std.Io,
    streams: Streams = .{},
    env: config.config.Env = .{},
    version: []const u8 = "0.1.0-dev",
    base_dir: std.Io.Dir = .cwd(),
    local_path: []const u8 = "./sbxenv.yaml",
    temp_dir: ?[]const u8 = null,
    env_store: ?EnvStore = null,
    backend: ?sandbox.backend.SbxBackend = null,
    config_loader: ?ConfigLoader = null,
    spawner: manager.Spawner = .{},
    env_map: ?*std.process.Environ.Map = null,
    workdir_basename_override: ?[]const u8 = null,
    loop_budget: ?usize = null,
    poll_timeout_ms: i32 = 20,
    session_runner: ?SessionRunner = null,
    template_picker: ?TemplatePicker = null,
    env_editor: ?EnvEditor = null,
    policy_syncer: ?PolicySyncer = null,
    upgrade_fetcher: ?upgrade.Fetcher = null,
    upgrade_exe_path: ?[]const u8 = null,
    upgrade_hooks: upgrade.Hooks = .{},
};

const FdOutput = struct {
    stdout_fd: c_int = -1,
    stderr_fd: c_int = -1,

    fn output(self: *FdOutput) upgrade.Output {
        return .{
            .ctx = self,
            .write_out = writeOut,
            .write_err = writeErr,
        };
    }

    fn writeOut(ctx: *anyopaque, bytes: []const u8) void {
        const self: *FdOutput = @ptrCast(@alignCast(ctx));
        writeFdBestEffort(self.stdout_fd, bytes);
    }

    fn writeErr(ctx: *anyopaque, bytes: []const u8) void {
        const self: *FdOutput = @ptrCast(@alignCast(ctx));
        writeFdBestEffort(self.stderr_fd, bytes);
    }
};

const TermDims = struct { rows: u16, cols: u16 };

fn queryTermSize(fd: c_int, fallback_rows: u16, fallback_cols: u16) TermDims {
    var ws: std.posix.winsize = undefined;
    const ReqType = switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => c_ulong,
        else => c_int,
    };
    const req: ReqType = @intCast(std.c.T.IOCGWINSZ);
    if (std.c.ioctl(fd, req, &ws) == 0 and ws.row > 0 and ws.col > 0) {
        return .{ .rows = ws.row, .cols = ws.col };
    }
    return .{ .rows = fallback_rows, .cols = fallback_cols };
}

/// @implements(TRM-CLI-001.I2#a1fe7bf3)
/// @implements(TRM-CLI-001.I3#31d38aa2)
/// @implements(TRM-CLI-001.S1#38793af6)
fn runAgentSession(
    allocator: std.mem.Allocator,
    ctx: RunContext,
    command: RunCommand,
    plan: *LaunchPlan,
    workdir_basename: []const u8,
    vm_shell: []const u8,
    fresh_sandbox: bool,
    templates_dir: ?[]const u8,
) u8 {
    var session = TerminalSession.init(ctx.streams);
    const title_label = std.fmt.allocPrint(allocator, "perithek · {s}", .{plan.resolved_name.slice()}) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: out of memory preparing window title\n");
        return 1;
    };
    defer allocator.free(title_label);

    // Teardown order (LIFO execution): vx -> manager -> session -> sig_guard.
    var sig_guard = SignalGuard.init() catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to install signal handlers\n");
        return 1;
    };
    defer sig_guard.deinit();

    session.enter(allocator, title_label) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to enter host terminal session\n");
        return 1;
    };
    defer session.deinit();

    const dims = queryTermSize(ctx.streams.stdin_fd, 24, 80);
    var mgr = manager.Manager.init(allocator, .{
        .context = plan.managerContext(command, workdir_basename, vm_shell),
        .rows = dims.rows,
        .cols = dims.cols,
        .spawner = ctx.spawner,
        .hooks = .{ .host_terminal = session.hostTerminal() },
        .stderr_fd = ctx.streams.stderr_fd,
    });
    defer mgr.deinit();

    mgr.startup() catch {
        // Manager.startup already wrote a concise stderr error and invoked restore hook;
        // session.deinit + manager.deinit finish title and handle cleanup.
        return 1;
    };
    if (fresh_sandbox) {
        if (ctx.policy_syncer) |syncer| {
            var cli_sbx = sandbox.cli_adapter.CliSbxBackend.init(ctx.io, .{});
            const backend = ctx.backend orelse cli_sbx.asBackend();
            syncer.vtable.sync(syncer.ctx, allocator, .{
                .io = ctx.io,
                .backend = backend,
                .sandbox_name = plan.resolved_name.slice(),
                .local_path = ctx.local_path,
                .templates_dir = templates_dir,
            });
        }
    }

    var fallback_env_map = std.process.Environ.Map.init(allocator);
    defer fallback_env_map.deinit();
    const env_map_ptr = ctx.env_map orelse &fallback_env_map;

    var vx = vaxis.Vaxis.init(ctx.io, allocator, env_map_ptr, .{}) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to initialize terminal renderer\n");
        return 1;
    };
    vx.state.alt_screen = true;

    var vx_scratch = std.Io.Writer.Allocating.init(allocator);
    var frame_aw = std.Io.Writer.Allocating.init(allocator);
    defer {
        vx.deinit(allocator, &vx_scratch.writer);
        frame_aw.deinit();
        vx_scratch.deinit();
    }

    var vp = viewport.Viewport.init(allocator, dims.cols, dims.rows) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to initialize viewport\n");
        return 1;
    };
    defer vp.deinit();

    vx.resize(allocator, &frame_aw.writer, .{
        .rows = dims.rows,
        .cols = dims.cols,
        .x_pixel = 0,
        .y_pixel = 0,
    }) catch return 1;
    writeFdBestEffort(ctx.streams.stdout_fd, frame_aw.written());
    frame_aw.writer.end = 0;

    var iterations: usize = 0;
    while (true) {
        if (ctx.loop_budget) |budget| {
            if (iterations >= budget) return 1;
        }
        iterations += 1;

        var fds = [_]std.posix.pollfd{
            .{ .fd = ctx.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = sig_guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = std.posix.poll(&fds, ctx.poll_timeout_ms) catch return 1;

        if (sig_guard.pendingSignal()) |sig| {
            const info = mgr.handleSignal(sig);
            return info.exitCode();
        }

        if (sig_guard.takeResizePending()) {
            const new_dims = queryTermSize(ctx.streams.stdin_fd, mgr.options.rows, mgr.options.cols);
            mgr.resize(new_dims.rows, new_dims.cols) catch return 1;
            vp.resize(new_dims.cols, new_dims.rows) catch return 1;
            vx.resize(allocator, &frame_aw.writer, .{
                .rows = new_dims.rows,
                .cols = new_dims.cols,
                .x_pixel = 0,
                .y_pixel = 0,
            }) catch return 1;
            writeFdBestEffort(ctx.streams.stdout_fd, frame_aw.written());
            frame_aw.writer.end = 0;
        }

        if ((fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            var in_buf: [4096]u8 = undefined;
            const rc = std.c.read(ctx.streams.stdin_fd, &in_buf, in_buf.len);
            if (rc > 0) {
                mgr.sendInput(in_buf[0..@intCast(rc)]) catch |err| switch (err) {
                    error.NoActivePty, error.NotRunning, error.AlreadyClosed, error.WriteFailed => {},
                    else => return 1,
                };
            } else if (rc == 0) {
                return 0;
            } else {
                const e = std.posix.errno(rc);
                if (e != .INTR and e != .AGAIN) return 1;
            }
        }

        if (mgr.tick()) |ev| {
            switch (ev) {
                .agent_exited => |info| return info.exitCode(),
                .vm_exited, .vm_failed, .vm_fallback_started => {},
            }
        }

        if (mgr.activeVt()) |state| {
            const layout_rows = vp.layout.rows;
            const win = if (vp.layout.paused) vx.window() else vx.window().child(.{ .height = layout_rows });
            vp.drawIntoWindow(win, state) catch return 1;
            vx.render(&frame_aw.writer) catch return 1;
            const bytes = frame_aw.written();
            if (bytes.len > 0) {
                writeFdAll(ctx.streams.stdout_fd, bytes) catch return 1;
            }
            frame_aw.writer.end = 0;
        }
    }
}

/// Runs perithek CLI for full `argv` (including `argv[0]`) and returns the exit
/// code. Non-interactive subcommands dispatch before host config or local
/// sbxenv load; `init` with wrappers reads only host config agents. Never
/// terminates the process directly.
/// @implements(TRM-CLI-001#a74776e1)
/// @implements(TRM-CLI-001.I1#6a3c97dd)
/// @implements(TRM-CLI-001.I7#202fadd4)
/// @implements(TRM-CLI-001.E1#ec1c2f04)
/// @implements(TRM-CLI-001.E2#9cf8712b)
/// @implements(TRM-CLI-001.E3#933c7621)
/// @implements(TRM-CLI-001.E4#0cd5fed0)
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
pub fn runCli(allocator: std.mem.Allocator, ctx: RunContext, argv: []const []const u8) u8 {
    const args: []const []const u8 = if (argv.len > 0) argv[1..] else &.{};
    var parsed = parse(allocator, args) catch |err| {
        const text: []const u8 = switch (err) {
            error.MissingShell, error.InvalidShell, error.UnsupportedShellFlag, error.ExtraShellArg => shell_init.usage_text,
            error.UpgradeUsage => upgrade.usage_text,
            else => usage_text,
        };
        writeFdBestEffort(ctx.streams.stderr_fd, text);
        return 2;
    };
    defer parsed.deinit(allocator);

    switch (parsed.command) {
        .help => {
            writeFdBestEffort(ctx.streams.stdout_fd, help_text);
            return 0;
        },
        .version => {
            writeFdBestEffort(ctx.streams.stdout_fd, "perithek ");
            writeFdBestEffort(ctx.streams.stdout_fd, ctx.version);
            writeFdBestEffort(ctx.streams.stdout_fd, "\n");
            return 0;
        },
        .edit => |edit_cmd| {
            if (ctx.streams.stdin_fd < 0 or ctx.streams.stdout_fd < 0 or
                std.c.isatty(ctx.streams.stdin_fd) != 1 or std.c.isatty(ctx.streams.stdout_fd) != 1)
            {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: edit requires a TTY on both stdin and stdout\n");
                return 1;
            }
            var target_dir: ?std.Io.Dir = null;
            defer if (target_dir) |*d| d.close(ctx.io);
            var target_owned: ?[]u8 = null;
            defer if (target_owned) |owned| allocator.free(owned);
            var resolved_target: []const u8 = edit_cmd.path;
            if (ctx.base_dir.statFile(ctx.io, edit_cmd.path, .{})) |stat| {
                if (stat.kind == .directory) {
                    const trimmed = std.mem.trimEnd(u8, edit_cmd.path, "/");
                    const joined = if (trimmed.len == 0)
                        std.fmt.allocPrint(allocator, "/sbxenv.yaml", .{}) catch {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory resolving edit path\n");
                            return 1;
                        }
                    else
                        std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{trimmed}) catch {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory resolving edit path\n");
                            return 1;
                        };
                    target_owned = joined;
                    resolved_target = joined;
                }
            } else |_| {}

            const loader: ConfigLoader = ctx.config_loader orelse config.config.load;
            var cfg = loader(ctx.io, allocator, ctx.env) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to load host config: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer cfg.deinit(allocator);
            var target_parent_buf: [std.fs.max_path_bytes]u8 = undefined;
            var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
            const workdir_basename: []const u8 = if (ctx.workdir_basename_override) |override| override else blk: {
                if (std.fs.path.dirname(resolved_target)) |dir| {
                    if (dir.len > 0) {
                        const parent_len = if (std.fs.path.isAbsolute(dir))
                            std.Io.Dir.realPathFileAbsolute(ctx.io, dir, &target_parent_buf) catch 0
                        else
                            ctx.base_dir.realPathFile(ctx.io, dir, &target_parent_buf) catch 0;
                        if (parent_len > 0) {
                            break :blk std.fs.path.basename(target_parent_buf[0..parent_len]);
                        }
                    }
                }
                const cwd_n = ctx.base_dir.realPath(ctx.io, &cwd_buf) catch {
                    writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to resolve working directory\n");
                    return 1;
                };
                break :blk std.fs.path.basename(cwd_buf[0..cwd_n]);
            };
            const editor = ctx.env_editor orelse {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: editor is not available\n");
                return 1;
            };
            const outcome = editor.vtable.run(editor.ctx, allocator, .{
                .io = ctx.io,
                .streams = ctx.streams,
                .target_path = resolved_target,
                .templates_dir = cfg.templates_dir,
                .home = ctx.env.home,
                .agents = cfg.agents,
                .workdir_basename = workdir_basename,
                .env_map = ctx.env_map,
                .backend = ctx.backend,
            });
            switch (outcome) {
                .exit => |code| return code,
                .run => {
                    var run_ctx = ctx;
                    run_ctx.local_path = resolved_target;
                    run_ctx.workdir_basename_override = workdir_basename;
                    if (std.fs.path.dirname(resolved_target)) |dir| {
                        if (dir.len > 0) {
                            const opened: ?std.Io.Dir = if (std.fs.path.isAbsolute(dir))
                                std.Io.Dir.openDirAbsolute(ctx.io, dir, .{}) catch null
                            else
                                ctx.base_dir.openDir(ctx.io, dir, .{}) catch null;
                            if (opened) |d| {
                                target_dir = d;
                                run_ctx.base_dir = d;
                            }
                        }
                    }
                    const run_argv = [_][]const u8{ "perithek", "run" };
                    return runCli(allocator, run_ctx, &run_argv);
                },
            }
        },
        .init => |ic| {
            if (!ic.wrappers) {
                writeFdBestEffort(ctx.streams.stdout_fd, shell_init.completionScript(ic.shell));
                return 0;
            }
            const loader: ConfigLoader = ctx.config_loader orelse config.config.load;
            var cfg = loader(ctx.io, allocator, ctx.env) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to load host config: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer cfg.deinit(allocator);
            const script = shell_init.initScriptAlloc(allocator, ic.shell, true, cfg.agents) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to generate shell init script: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer allocator.free(script);
            writeFdBestEffort(ctx.streams.stdout_fd, script);
            return 0;
        },
        .completion => |shell| {
            writeFdBestEffort(ctx.streams.stdout_fd, shell_init.completionScript(shell));
            return 0;
        },
        .upgrade => |upgrade_options| {
            const exe_owned: ?[:0]u8 = if (ctx.upgrade_exe_path == null)
                std.process.executablePathAlloc(ctx.io, allocator) catch {
                    writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to determine current executable path\n");
                    return 1;
                }
            else
                null;
            defer if (exe_owned) |path| allocator.free(path);
            const exe_path: []const u8 = ctx.upgrade_exe_path orelse exe_owned.?;
            var local_http = upgrade.PureHttpFetcher.init(ctx.io);
            const fetcher = ctx.upgrade_fetcher orelse local_http.fetcher();
            var fd_output = FdOutput{
                .stdout_fd = ctx.streams.stdout_fd,
                .stderr_fd = ctx.streams.stderr_fd,
            };
            return upgrade.execute(.{
                .io = ctx.io,
                .allocator = allocator,
                .fetcher = fetcher,
                .options = upgrade_options,
                .current_version = ctx.version,
                .exe_path = exe_path,
                .hooks = ctx.upgrade_hooks,
                .output = fd_output.output(),
            });
        },
        .run => |command| {
            if (ctx.streams.stdin_fd < 0 or ctx.streams.stdout_fd < 0 or
                std.c.isatty(ctx.streams.stdin_fd) != 1 or std.c.isatty(ctx.streams.stdout_fd) != 1)
            {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: interactive agent launch requires a TTY on both stdin and stdout\n");
                return 1;
            }

            const loader: ConfigLoader = ctx.config_loader orelse config.config.load;
            var cfg = loader(ctx.io, allocator, ctx.env) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to load host config: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer cfg.deinit(allocator);

            var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
            const cwd_n = ctx.base_dir.realPath(ctx.io, &cwd_buf) catch {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to resolve working directory\n");
                return 1;
            };
            const cwd_real = cwd_buf[0..cwd_n];
            const workdir_basename = ctx.workdir_basename_override orelse std.fs.path.basename(cwd_real);

            var cli_sbx = sandbox.cli_adapter.CliSbxBackend.init(ctx.io, .{});
            const backend = ctx.backend orelse cli_sbx.asBackend();
            const store = ctx.env_store orelse defaultEnvStore();

            const temp_dir = resolveOverlayTempDir(ctx.temp_dir, ctx.env_map);

            // Startup template selection: skipped whenever local sbxenv.yaml exists.
            var preflight_snapshot = store.readMerged(ctx.io, allocator, ctx.local_path, cfg.templates_dir) catch {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to read local/merged sbxenv.yaml configuration\n");
                return 1;
            };
            defer preflight_snapshot.deinit(allocator);
            if (!preflight_snapshot.local_exists) {
                if (ctx.template_picker) |picker| {
                    const specs_buf = allocator.alloc(FolderSpec, command.folders.len) catch {
                        writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory preparing folder arguments\n");
                        return 1;
                    };
                    defer if (specs_buf.len > 0) allocator.free(specs_buf);
                    for (command.folders, 0..) |raw_folder, i| {
                        specs_buf[i] = parseFolderSpec(raw_folder) catch {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: invalid folder mount syntax or SEC-INP-001 validation failed\n");
                            return 1;
                        };
                    }
                    var preflight_mounts = resolveFolderMounts(
                        allocator,
                        ctx.io,
                        ctx.base_dir,
                        specs_buf,
                        cwd_real,
                        preflight_snapshot.primary_workspace,
                    ) catch |err| switch (err) {
                        error.OutOfMemory => {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory resolving folders\n");
                            return 1;
                        },
                        else => {
                            writeFolderResolutionDiag(ctx.streams.stderr_fd, ctx.io, ctx.base_dir, specs_buf);
                            return 1;
                        },
                    };
                    defer preflight_mounts.deinit(allocator);
                    const outcome = picker.vtable.pick(picker.ctx, allocator, .{
                        .io = ctx.io,
                        .streams = ctx.streams,
                        .templates_dir = cfg.templates_dir,
                        .home = ctx.env.home,
                        .agents = cfg.agents,
                        .cli_agent = command.agent,
                        .cli_name = command.cli_name,
                        .workdir_basename = workdir_basename,
                        .local_path = ctx.local_path,
                        .resolved_mounts = preflight_mounts.mounts,
                        .env_map = ctx.env_map,
                    }) catch |err| switch (err) {
                        error.OutOfMemory => {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory during template selection\n");
                            return 1;
                        },
                        error.Failed => {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: startup template selection failed\n");
                            return 1;
                        },
                    };
                    if (outcome == .cancelled) return 0;
                    var reloaded = store.readMerged(ctx.io, allocator, ctx.local_path, cfg.templates_dir) catch {
                        writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to read selected local/merged sbxenv.yaml configuration\n");
                        return 1;
                    };
                    defer reloaded.deinit(allocator);
                    if (!reloaded.local_exists) {
                        writeFdBestEffort(ctx.streams.stderr_fd, "perithek: template selection did not create local sbxenv.yaml\n");
                        return 1;
                    }
                }
            }

            var plan = prepareEnvironment(allocator, .{
                .io = ctx.io,
                .base_dir = ctx.base_dir,
                .local_path = ctx.local_path,
                .command = command,
                .workdir_basename = workdir_basename,
                .templates_dir = cfg.templates_dir,
                .temp_dir = temp_dir,
                .store = store,
                .backend = backend,
                .stderr_fd = ctx.streams.stderr_fd,
            }) catch {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: environment preparation aborted\n");
                return 1;
            };
            defer plan.deinit(allocator);

            var fresh_sandbox = false;
            if (ctx.policy_syncer != null) {
                switch (backend.listSandboxes(allocator)) {
                    .ok => |items| {
                        defer sandbox.backend.freeItems(sandbox.backend.SandboxInfo, allocator, items);
                        var present = false;
                        for (items) |info| {
                            if (std.mem.eql(u8, info.name, plan.resolved_name.slice())) {
                                present = true;
                                break;
                            }
                        }
                        fresh_sandbox = !present;
                    },
                    .err => |be_val| {
                        var be = be_val;
                        be.deinit(allocator);
                    },
                }
            }

            if (ctx.session_runner) |runner| {
                return runner.vtable.run(runner.ctx, allocator, .{
                    .io = ctx.io,
                    .streams = ctx.streams,
                    .command = command,
                    .plan = &plan,
                    .host_config = &cfg,
                    .workdir_basename = workdir_basename,
                    .vm_shell = cfg.vm_shell,
                    .backend = backend,
                    .spawner = ctx.spawner,
                    .env_map = ctx.env_map,
                    .loop_budget = ctx.loop_budget,
                    .poll_timeout_ms = ctx.poll_timeout_ms,
                    .policy_syncer = ctx.policy_syncer,
                    .fresh_sandbox = fresh_sandbox,
                    .local_path = ctx.local_path,
                });
            }
            return runAgentSession(allocator, ctx, command, &plan, workdir_basename, cfg.vm_shell, fresh_sandbox, cfg.templates_dir);
        },
    }
}

/// Optional production adapters injected by the composition root at process entry.
pub const InitHooks = struct {
    env_store: ?EnvStore = null,
    template_picker: ?TemplatePicker = null,
    session_runner: ?SessionRunner = null,
    env_editor: ?EnvEditor = null,
    policy_syncer: ?PolicySyncer = null,
};

/// Process entry adapter used by `src/main.zig` with full runtime hooks.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
/// @implements(FLD-TPL-001.I1#80896148)
pub fn runFromInitWithHooks(init: std.process.Init, version: []const u8, hooks: InitHooks) u8 {
    const arena = init.arena.allocator();
    const raw_args = std.process.Args.toSlice(init.minimal.args, arena) catch return 1;
    const args = arena.alloc([]const u8, raw_args.len) catch return 1;
    for (raw_args, 0..) |arg, i| args[i] = arg;
    return runCli(init.gpa, .{
        .io = init.io,
        .env = .{
            .xdg_config_home = init.environ_map.get("XDG_CONFIG_HOME") orelse "",
            .home = init.environ_map.get("HOME") orelse "",
        },
        .version = version,
        .env_map = init.environ_map,
        .env_store = hooks.env_store,
        .template_picker = hooks.template_picker,
        .session_runner = hooks.session_runner,
        .env_editor = hooks.env_editor,
        .policy_syncer = hooks.policy_syncer,
    }, args);
}

/// Process entry adapter used by `src/main.zig` with an optional TUI session runner hook.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
pub fn runFromInitWithRunner(init: std.process.Init, version: []const u8, session_runner: ?SessionRunner) u8 {
    return runFromInitWithHooks(init, version, .{ .session_runner = session_runner });
}

/// Process entry adapter used by `src/main.zig`.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
pub fn runFromInit(init: std.process.Init, version: []const u8) u8 {
    return runFromInitWithHooks(init, version, .{});
}

// ---------------------------------------------------------------------------
// Test support: fixed-capacity strings, trace log, fake EnvStore, fake SbxBackend
// ---------------------------------------------------------------------------

fn FixedStr(comptime N: usize) type {
    return struct {
        buf: [N]u8 = @splat(0),
        len: usize = 0,

        const Self = @This();

        fn fromSlice(s: []const u8) error{Overflow}!Self {
            if (s.len > N) return error.Overflow;
            var out: Self = .{};
            out.set(s);
            return out;
        }

        fn set(self: *Self, s: []const u8) void {
            std.debug.assert(s.len <= N);
            @memcpy(self.buf[0..s.len], s);
            self.len = s.len;
        }

        fn slice(self: *const Self) []const u8 {
            return self.buf[0..self.len];
        }
    };
}

const TraceEvent = enum { config_load, store_read, store_write, list_sandboxes, pty_spawn, term_enter };

const TestTrace = struct {
    events: [512]TraceEvent = undefined,
    len: usize = 0,

    fn record(self: *TestTrace, ev: TraceEvent) void {
        if (self.len < self.events.len) {
            self.events[self.len] = ev;
            self.len += 1;
        }
    }

    fn count(self: *const TestTrace, ev: TraceEvent) usize {
        var n: usize = 0;
        for (self.events[0..self.len]) |e| if (e == ev) {
            n += 1;
        };
        return n;
    }

    fn firstIndex(self: *const TestTrace, ev: TraceEvent) ?usize {
        for (self.events[0..self.len], 0..) |e, i| if (e == ev) return i;
        return null;
    }

    fn lastIndex(self: *const TestTrace, ev: TraceEvent) ?usize {
        var found: ?usize = null;
        for (self.events[0..self.len], 0..) |e, i| if (e == ev) {
            found = i;
        };
        return found;
    }
};

const ModelMount = struct {
    path: FixedStr(256) = .{},
    target: FixedStr(128) = .{},
    has_target: bool = false,
    read_only: bool = false,

    fn targetSlice(self: *const ModelMount) ?[]const u8 {
        return if (self.has_target) self.target.slice() else null;
    }

    fn toMount(self: *const ModelMount) WorkspaceMount {
        return .{ .path = self.path.slice(), .target = self.targetSlice(), .read_only = self.read_only };
    }

    fn fromMount(m: WorkspaceMount) error{Overflow}!ModelMount {
        return .{
            .path = try FixedStr(256).fromSlice(m.path),
            .target = if (m.target) |t| try FixedStr(128).fromSlice(t) else .{},
            .has_target = if (m.target) |t| t.len > 0 else false,
            .read_only = m.read_only,
        };
    }
};

fn normTarget(t: ?[]const u8) ?[]const u8 {
    if (t) |s| if (s.len > 0) return s;
    return null;
}

fn sameMount(a: WorkspaceMount, b: WorkspaceMount) bool {
    if (a.read_only != b.read_only) return false;
    if (!std.mem.eql(u8, a.path, b.path)) return false;
    const ta = normTarget(a.target);
    const tb = normTarget(b.target);
    if (ta == null or tb == null) return ta == null and tb == null;
    return std.mem.eql(u8, ta.?, tb.?);
}

const SnapshotInit = struct {
    local_exists: bool = false,
    agent: ?[]const u8 = null,
    name: ?[]const u8 = null,
    primary_workspace: ?[]const u8 = null,
    env_paths: []const []const u8 = &.{},
    mounts: []const WorkspaceMount = &.{},
};

fn makeOwnedSnapshot(allocator: std.mem.Allocator, init: SnapshotInit) EnvStoreError!EnvSnapshot {
    var out = EnvSnapshot{ .local_exists = init.local_exists };
    errdefer out.deinit(allocator);

    if (init.agent) |s| out.agent = allocator.dupe(u8, s) catch return error.OutOfMemory;
    if (init.name) |s| out.name = allocator.dupe(u8, s) catch return error.OutOfMemory;
    if (init.primary_workspace) |s| out.primary_workspace = allocator.dupe(u8, s) catch return error.OutOfMemory;

    if (init.env_paths.len > 0) {
        const paths = allocator.alloc([]const u8, init.env_paths.len) catch return error.OutOfMemory;
        var filled: usize = 0;
        errdefer {
            for (paths[0..filled]) |p| allocator.free(p);
            allocator.free(paths);
        }
        for (init.env_paths, 0..) |p, i| {
            paths[i] = allocator.dupe(u8, p) catch return error.OutOfMemory;
            filled += 1;
        }
        out.env_paths = paths;
    }

    if (init.mounts.len > 0) {
        const mounts = allocator.alloc(WorkspaceMount, init.mounts.len) catch return error.OutOfMemory;
        var m_filled: usize = 0;
        errdefer {
            for (mounts[0..m_filled]) |m| {
                allocator.free(m.path);
                if (m.target) |t| allocator.free(t);
            }
            allocator.free(mounts);
        }
        for (init.mounts, 0..) |m, i| {
            const p_copy = allocator.dupe(u8, m.path) catch return error.OutOfMemory;
            errdefer allocator.free(p_copy);
            const t_copy: ?[]u8 = if (normTarget(m.target)) |t|
                (allocator.dupe(u8, t) catch return error.OutOfMemory)
            else
                null;
            errdefer if (t_copy) |t| allocator.free(t);
            mounts[i] = .{ .path = p_copy, .target = t_copy, .read_only = m.read_only };
            m_filled += 1;
        }
        out.additional_workspaces = mounts;
    }
    return out;
}

const FakeEnvStore = struct {
    local_exists: bool = true,
    agent: FixedStr(32) = .{},
    has_agent: bool = false,
    name: FixedStr(64) = .{},
    has_name: bool = false,
    primary_workspace: FixedStr(256) = .{},
    has_primary: bool = false,
    env_paths_buf: [8]FixedStr(256) = @splat(.{}),
    env_paths_len: usize = 0,
    stored_mounts: [32]ModelMount = @splat(.{}),
    stored_mounts_len: usize = 0,
    write_sets_name: bool = true,

    fail_read: ?EnvStoreError = null,
    fail_write: ?EnvStoreError = null,
    read_calls: usize = 0,
    write_calls: usize = 0,
    trace: ?*TestTrace = null,

    last_write_mounts: [32]ModelMount = @splat(.{}),
    last_write_mounts_len: usize = 0,
    last_write_local_path: FixedStr(256) = .{},

    fn asStore(self: *FakeEnvStore) EnvStore {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn setAgent(self: *FakeEnvStore, value: ?[]const u8) void {
        self.has_agent = value != null;
        if (value) |v| self.agent.set(v);
    }

    fn setName(self: *FakeEnvStore, value: ?[]const u8) void {
        self.has_name = value != null;
        if (value) |v| self.name.set(v);
    }

    fn setEnvPaths(self: *FakeEnvStore, paths: []const []const u8) void {
        self.env_paths_len = @min(paths.len, self.env_paths_buf.len);
        for (paths[0..self.env_paths_len], 0..) |p, i| self.env_paths_buf[i].set(p);
    }

    fn clearStoredMounts(self: *FakeEnvStore) void {
        self.stored_mounts_len = 0;
    }

    fn addStoredMount(self: *FakeEnvStore, m: WorkspaceMount) !void {
        self.stored_mounts[self.stored_mounts_len] = try ModelMount.fromMount(m);
        self.stored_mounts_len += 1;
    }

    fn readMergedFn(
        ctx: ?*anyopaque,
        _: std.Io,
        allocator: std.mem.Allocator,
        _: []const u8,
        _: ?[]const u8,
    ) EnvStoreError!EnvSnapshot {
        const self: *FakeEnvStore = @ptrCast(@alignCast(ctx.?));
        self.read_calls += 1;
        if (self.trace) |t| t.record(.store_read);
        if (self.fail_read) |err| return err;

        var paths: [8][]const u8 = undefined;
        for (self.env_paths_buf[0..self.env_paths_len], 0..) |*p, i| paths[i] = p.slice();
        var mounts: [32]WorkspaceMount = undefined;
        for (self.stored_mounts[0..self.stored_mounts_len], 0..) |*m, i| mounts[i] = m.toMount();

        return makeOwnedSnapshot(allocator, .{
            .local_exists = self.local_exists,
            .agent = if (self.has_agent) self.agent.slice() else null,
            .name = if (self.has_name) self.name.slice() else null,
            .primary_workspace = if (self.has_primary) self.primary_workspace.slice() else null,
            .env_paths = paths[0..self.env_paths_len],
            .mounts = mounts[0..self.stored_mounts_len],
        });
    }

    fn writeLocalFn(
        ctx: ?*anyopaque,
        _: std.Io,
        _: std.mem.Allocator,
        request: WriteLocalRequest,
    ) EnvStoreError!void {
        const self: *FakeEnvStore = @ptrCast(@alignCast(ctx.?));
        self.write_calls += 1;
        if (self.trace) |t| t.record(.store_write);
        if (self.fail_write) |err| return err;

        self.last_write_local_path.set(request.local_path);
        self.last_write_mounts_len = @min(request.additional_workspaces.len, self.last_write_mounts.len);
        for (request.additional_workspaces[0..self.last_write_mounts_len], 0..) |m, i| {
            self.last_write_mounts[i] = ModelMount.fromMount(m) catch return error.WriteFailed;
        }

        // Validate all capacities before mutating model (atomic all-or-nothing simulation).
        var new_mounts: [32]ModelMount = @splat(.{});
        var new_count: usize = 0;
        for (request.additional_workspaces) |m| {
            var exists = false;
            for (self.stored_mounts[0..self.stored_mounts_len]) |*existing| {
                if (sameMount(existing.toMount(), m)) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                new_mounts[new_count] = ModelMount.fromMount(m) catch return error.WriteFailed;
                new_count += 1;
            }
        }
        if (self.stored_mounts_len + new_count > self.stored_mounts.len) return error.WriteFailed;

        const was_local = self.local_exists;
        for (new_mounts[0..new_count]) |m| {
            self.stored_mounts[self.stored_mounts_len] = m;
            self.stored_mounts_len += 1;
        }
        if (!was_local) {
            self.local_exists = true;
            self.setAgent(request.agent);
            if (self.write_sets_name) {
                self.setName(request.cli_name orelse request.derived_name);
            }
            if (self.env_paths_len == 0) self.setEnvPaths(&.{request.local_path});
        }
    }

    const vtable = EnvStore.VTable{
        .readMerged = readMergedFn,
        .writeLocal = writeLocalFn,
    };
};

const FakeListBackend = struct {
    trace: ?*TestTrace = null,
    ls_json: ?[]const u8 = null,
    list_error_kind: ?sandbox.backend.ErrorKind = null,
    list_calls: usize = 0,
    unexpected_calls: usize = 0,
    ls_stderr_text: ?[]const u8 = null,

    fn asBackend(self: *FakeListBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn listSandboxesFn(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
    ) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        const self: *FakeListBackend = @ptrCast(@alignCast(ctx));
        self.list_calls += 1;
        if (self.trace) |t| t.record(.list_sandboxes);
        if (self.list_error_kind) |kind| {
            const stderr_copy: ?[]u8 = if (self.ls_stderr_text) |s| (allocator.dupe(u8, s) catch null) else null;
            return .{ .err = .{ .kind = kind, .stderr = stderr_copy, .exit_code = 1 } };
        }
        const json = self.ls_json orelse return .{ .ok = &.{} };
        const items = sandbox.json_parsers.parseLs(allocator, json) catch |err| {
            const kind: sandbox.backend.ErrorKind = switch (err) {
                error.OutOfMemory => .io_failed,
                error.MalformedJson => .malformed_json,
                error.MissingField => .missing_field,
                error.InvalidFieldType => .invalid_field_type,
            };
            return .{ .err = .{ .kind = kind } };
        };
        return .{ .ok = items };
    }

    fn unexpected(ctx: *anyopaque) sandbox.backend.BackendError {
        const self: *FakeListBackend = @ptrCast(@alignCast(ctx));
        self.unexpected_calls += 1;
        return .{ .kind = .invalid_argument };
    }

    fn loadNetworkLogFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return .{ .err = unexpected(ctx) };
    }
    fn listPoliciesFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        return .{ .err = unexpected(ctx) };
    }
    fn listApprovalsFn(ctx: *anyopaque, _: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        return .{ .err = unexpected(ctx) };
    }
    fn respondApprovalFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn listSecretsFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        return .{ .err = unexpected(ctx) };
    }
    fn setSecretFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.SetSecretOptions, _: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn removeSecretFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn allowNetworkFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn denyNetworkFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn removeNetworkRuleFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn removeEnvironmentFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn runEnvironmentFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn execEnvironmentFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    fn streamEventsFn(ctx: *anyopaque, _: std.mem.Allocator, _: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }

    const vtable = sandbox.backend.SbxBackend.VTable{
        .listSandboxes = listSandboxesFn,
        .loadNetworkLog = loadNetworkLogFn,
        .listPolicies = listPoliciesFn,
        .listApprovals = listApprovalsFn,
        .respondApproval = respondApprovalFn,
        .listSecrets = listSecretsFn,
        .setSecret = setSecretFn,
        .removeSecret = removeSecretFn,
        .allowNetwork = allowNetworkFn,
        .denyNetwork = denyNetworkFn,
        .removeNetworkRule = removeNetworkRuleFn,
        .removeEnvironment = removeEnvironmentFn,
        .runEnvironment = runEnvironmentFn,
        .execEnvironment = execEnvironmentFn,
        .streamEvents = streamEventsFn,
    };
};

const PipePair = struct {
    fds: [2]c_int = .{ -1, -1 },

    fn init() !PipePair {
        var p = PipePair{};
        if (std.c.pipe(&p.fds) != 0) return error.PipeFailed;
        return p;
    }

    fn closeWrite(self: *PipePair) void {
        if (self.fds[1] >= 0) {
            _ = std.c.close(self.fds[1]);
            self.fds[1] = -1;
        }
    }

    fn deinit(self: *PipePair) void {
        self.closeWrite();
        if (self.fds[0] >= 0) {
            _ = std.c.close(self.fds[0]);
            self.fds[0] = -1;
        }
    }

    fn readAll(self: *PipePair, buf: []u8) ![]u8 {
        self.closeWrite();
        var total: usize = 0;
        while (true) {
            if (total >= buf.len) return error.CaptureOverflow;
            const rc = std.c.read(self.fds[0], buf[total..].ptr, buf.len - total);
            if (rc > 0) {
                total += @intCast(rc);
                continue;
            }
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            if (rc < 0) return error.ReadFailed;
            break;
        }
        return buf[0..total];
    }
};

const RunCapture = struct {
    in_pipe: PipePair,
    out_pipe: PipePair,
    err_pipe: PipePair,
    out_storage: [32768]u8 = undefined,
    err_storage: [16384]u8 = undefined,
    out: []const u8 = "",
    err: []const u8 = "",

    fn init() !RunCapture {
        var cap = RunCapture{
            .in_pipe = try PipePair.init(),
            .out_pipe = undefined,
            .err_pipe = undefined,
        };
        cap.out_pipe = PipePair.init() catch |err| {
            cap.in_pipe.deinit();
            return err;
        };
        cap.err_pipe = PipePair.init() catch |err| {
            cap.in_pipe.deinit();
            cap.out_pipe.deinit();
            return err;
        };
        return cap;
    }

    fn deinit(self: *RunCapture) void {
        self.in_pipe.deinit();
        self.out_pipe.deinit();
        self.err_pipe.deinit();
    }

    fn run(self: *RunCapture, allocator: std.mem.Allocator, ctx: RunContext, argv: []const []const u8) u8 {
        var local = ctx;
        local.streams = .{
            .stdin_fd = self.in_pipe.fds[0],
            .stdout_fd = self.out_pipe.fds[1],
            .stderr_fd = self.err_pipe.fds[1],
        };
        const code = runCli(allocator, local, argv);
        self.out_pipe.closeWrite();
        self.err_pipe.closeWrite();
        self.out = self.out_pipe.readAll(&self.out_storage) catch &.{};
        self.err = self.err_pipe.readAll(&self.err_storage) catch &.{};
        return code;
    }
};

extern "c" fn openpty(
    amaster: *c_int,
    aslave: *c_int,
    name: ?[*:0]u8,
    termp: ?*const std.posix.termios,
    winp: ?*const std.posix.winsize,
) c_int;

fn setNonblockFd(fd: c_int) bool {
    const flags_raw = std.c.fcntl(fd, std.c.F.GETFL);
    if (flags_raw < 0) return false;
    var flags: std.c.O = @bitCast(@as(u32, @intCast(flags_raw)));
    flags.NONBLOCK = true;
    return std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @bitCast(flags))) >= 0;
}

const HostPty = struct {
    master: c_int,
    slave: c_int,

    fn open() !HostPty {
        var master: c_int = -1;
        var slave: c_int = -1;
        var winsize = std.posix.winsize{ .row = 24, .col = 80, .xpixel = 0, .ypixel = 0 };
        if (openpty(&master, &slave, null, null, &winsize) != 0) return error.OpenPtyFailed;
        errdefer {
            _ = std.c.close(master);
            _ = std.c.close(slave);
        }
        var t: std.posix.termios = undefined;
        if (!tcGetAttr(slave, &t)) return error.TermiosGetFailed;
        t.lflag.ECHO = true;
        t.lflag.ICANON = true;
        t.lflag.ISIG = true;
        t.lflag.IEXTEN = true;
        t.oflag.OPOST = true;
        t.iflag.ICRNL = true;
        t.iflag.IXON = true;
        t.cflag.CSIZE = .CS8;
        t.cflag.PARENB = false;
        if (!tcSetAttr(slave, .NOW, &t)) return error.TermiosSetFailed;
        if (!setNonblockFd(master)) return error.OpenPtyFailed;
        return .{ .master = master, .slave = slave };
    }

    fn deinit(self: *HostPty) void {
        _ = std.c.close(self.master);
        _ = std.c.close(self.slave);
        self.master = -1;
        self.slave = -1;
    }

    fn termiosNow(self: *HostPty) !std.posix.termios {
        var t: std.posix.termios = undefined;
        if (!tcGetAttr(self.slave, &t)) return error.TermiosGetFailed;
        return t;
    }

    fn readMaster(self: *HostPty, buf: []u8) usize {
        var total: usize = 0;
        while (total < buf.len) {
            const rc = std.c.read(self.master, buf[total..].ptr, buf.len - total);
            if (rc > 0) {
                total += @intCast(rc);
                continue;
            }
            break;
        }
        return total;
    }
};

fn expectSameTermios(expected: std.posix.termios, actual: std.posix.termios) !void {
    try std.testing.expectEqual(expected.lflag.ECHO, actual.lflag.ECHO);
    try std.testing.expectEqual(expected.lflag.ECHONL, actual.lflag.ECHONL);
    try std.testing.expectEqual(expected.lflag.ICANON, actual.lflag.ICANON);
    try std.testing.expectEqual(expected.lflag.ISIG, actual.lflag.ISIG);
    try std.testing.expectEqual(expected.lflag.IEXTEN, actual.lflag.IEXTEN);
    try std.testing.expectEqual(expected.oflag.OPOST, actual.oflag.OPOST);
    try std.testing.expectEqual(expected.iflag.ICRNL, actual.iflag.ICRNL);
    try std.testing.expectEqual(expected.iflag.IXON, actual.iflag.IXON);
    try std.testing.expectEqual(expected.iflag.IGNBRK, actual.iflag.IGNBRK);
    try std.testing.expectEqual(expected.iflag.BRKINT, actual.iflag.BRKINT);
    try std.testing.expectEqual(expected.iflag.PARMRK, actual.iflag.PARMRK);
    try std.testing.expectEqual(expected.iflag.ISTRIP, actual.iflag.ISTRIP);
    try std.testing.expectEqual(expected.iflag.INLCR, actual.iflag.INLCR);
    try std.testing.expectEqual(expected.iflag.IGNCR, actual.iflag.IGNCR);
    try std.testing.expectEqual(expected.cflag.PARENB, actual.cflag.PARENB);
    try std.testing.expectEqual(expected.cflag.CSIZE, actual.cflag.CSIZE);
    try std.testing.expect(std.mem.eql(u8, expected.cc[0..], actual.cc[0..]));
}

fn writeAllFdBlocking(fd: c_int, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = std.c.write(fd, bytes[off..].ptr, bytes.len - off);
        if (rc > 0) {
            off += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        break;
    }
}

fn sleepMsLocal(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
}

fn expectArgvEquals(actual: []const []const u8, expected: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, 0..) |e, i| try std.testing.expectEqualStrings(e, actual[i]);
}

// ---------------------------------------------------------------------------
// Parser tests (TRM-CLI-001.I1, I5, I6, E2; TRM-CLI-002.I1, E1)
// ---------------------------------------------------------------------------

test "TRM-CLI-001.I1 parses run with optional agents and dispatches help/version before --" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const allocator = std.testing.allocator;

    var bare = try parse(allocator, &.{"run"});
    defer bare.deinit(allocator);
    switch (bare.command) {
        .run => |r| {
            try std.testing.expect(r.agent == null);
            try std.testing.expect(r.cli_name == null);
            try std.testing.expectEqual(@as(usize, 0), r.folders.len);
            try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
        },
        else => return error.TestUnexpectedResult,
    }

    for ([_]struct { text: []const u8, agent: []const u8 }{
        .{ .text = "claude", .agent = "claude" },
        .{ .text = "opencode", .agent = "opencode" },
        .{ .text = "vibe", .agent = "vibe" },
        .{ .text = "pi", .agent = "pi" },
        .{ .text = "gemini-2.5", .agent = "gemini-2.5" },
    }) |case| {
        var p = try parse(allocator, &.{ "run", "--agent", case.text });
        defer p.deinit(allocator);
        switch (p.command) {
            .run => |r| {
                try std.testing.expectEqualStrings(case.agent, r.agent.?);
                try std.testing.expect(r.cli_name == null);
                try std.testing.expectEqual(@as(usize, 0), r.folders.len);
                try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
            },
            else => return error.TestUnexpectedResult,
        }
        var ps = try parse(allocator, &.{ "run", "-a", case.text });
        defer ps.deinit(allocator);
        switch (ps.command) {
            .run => |r| try std.testing.expectEqualStrings(case.agent, r.agent.?),
            else => return error.TestUnexpectedResult,
        }
    }

    for ([_][]const u8{ "--help", "-h" }) |flag| {
        var p = try parse(allocator, &.{flag});
        defer p.deinit(allocator);
        try std.testing.expect(p.command == .help);
    }
    var v = try parse(allocator, &.{"--version"});
    defer v.deinit(allocator);
    try std.testing.expect(v.command == .version);

    var ch = try parse(allocator, &.{ "run", "--agent", "claude", "--help", "--name" });
    defer ch.deinit(allocator);
    try std.testing.expect(ch.command == .help);

    var cv = try parse(allocator, &.{ "run", "--agent", "opencode", "/tmp", "--version" });
    defer cv.deinit(allocator);
    try std.testing.expect(cv.command == .version);

    var after = try parse(allocator, &.{ "run", "--agent", "claude", "--", "--help", "--version", "-h" });
    defer after.deinit(allocator);
    switch (after.command) {
        .run => |r| {
            try expectArgvEquals(r.agent_args, &.{ "--help", "--version", "-h" });
        },
        else => return error.TestUnexpectedResult,
    }

    var init_h = try parse(allocator, &.{ "init", "--help" });
    defer init_h.deinit(allocator);
    try std.testing.expect(init_h.command == .help);
}

const ReferenceOutcome = union(enum) {
    help,
    version,
    err: ParseError,
    run: struct {
        agent: ?[]const u8,
        cli_name: ?[]const u8,
        folders: [8][]const u8,
        folder_count: usize,
        agent_args: []const []const u8,
    },
};

fn referenceParse(args: []const []const u8) ReferenceOutcome {
    for (args) |tok| {
        if (std.mem.eql(u8, tok, "--")) break;
        if (std.mem.eql(u8, tok, "--help") or std.mem.eql(u8, tok, "-h")) return .help;
        if (std.mem.eql(u8, tok, "--version")) return .version;
    }
    if (args.len == 0) return .{ .err = error.MissingCommand };
    if (std.mem.eql(u8, args[0], "--")) return .{ .err = error.MissingCommand };
    if (args[0].len > 0 and args[0][0] == '-') return .{ .err = error.UnknownFlag };
    if (!std.mem.eql(u8, args[0], "run")) return .{ .err = error.UnknownCommand };

    var out = ReferenceOutcome{ .run = .{
        .agent = null,
        .cli_name = null,
        .folders = undefined,
        .folder_count = 0,
        .agent_args = &.{},
    } };
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const tok = args[i];
        if (std.mem.eql(u8, tok, "--")) {
            out.run.agent_args = args[i + 1 ..];
            return out;
        }
        if (std.mem.eql(u8, tok, "--name")) {
            if (i + 1 >= args.len) return .{ .err = error.MissingNameValue };
            const val = args[i + 1];
            if (val.len == 0 or val[0] == '-') return .{ .err = error.MissingNameValue };
            out.run.cli_name = val;
            i += 1;
            continue;
        }
        if (std.mem.eql(u8, tok, "-a") or std.mem.eql(u8, tok, "--agent")) {
            if (i + 1 >= args.len) return .{ .err = error.MissingAgentValue };
            const val = args[i + 1];
            if (val.len == 0 or val[0] == '-') return .{ .err = error.MissingAgentValue };
            if (!validateAgentName(val)) return .{ .err = error.InvalidAgentName };
            out.run.agent = val;
            i += 1;
            continue;
        }
        if (tok.len > 0 and tok[0] == '-') return .{ .err = error.UnknownFlag };
        if (out.run.folder_count < out.run.folders.len) {
            out.run.folders[out.run.folder_count] = tok;
            out.run.folder_count += 1;
        }
    }
    return out;
}

test "TRM-CLI-001.I1 property: CLI grammar matches independent reference model" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const token_pool = [_][]const u8{
                "run",      "claude", "opencode", "vibe",      "--agent",  "-a",
                "pi",       "--name", "dev-box",  ".",         "/data:ro", "--",
                "--resume", "--help", "-h",       "--version", "--bogus",
            };
            var storage: [10][]const u8 = undefined;
            const n = rng.intRangeAtMost(usize, 0, storage.len);
            for (0..n) |i| storage[i] = token_pool[rng.uintLessThan(usize, token_pool.len)];
            const args = storage[0..n];

            const expected = referenceParse(args);
            var actual = parse(allocator, args) catch |err| {
                switch (expected) {
                    .err => |exp_err| try std.testing.expectEqual(exp_err, err),
                    else => return err,
                }
                return;
            };
            defer actual.deinit(allocator);

            switch (expected) {
                .help => try std.testing.expect(actual.command == .help),
                .version => try std.testing.expect(actual.command == .version),
                .err => return error.TestUnexpectedResult,
                .run => |exp| {
                    switch (actual.command) {
                        .run => |r| {
                            if (exp.agent) |agent| {
                                try std.testing.expectEqualStrings(agent, r.agent.?);
                            } else {
                                try std.testing.expect(r.agent == null);
                            }
                            if (exp.cli_name) |name| {
                                try std.testing.expectEqualStrings(name, r.cli_name.?);
                            } else {
                                try std.testing.expect(r.cli_name == null);
                            }
                            try expectArgvEquals(r.folders, exp.folders[0..exp.folder_count]);
                            try expectArgvEquals(r.agent_args, exp.agent_args);
                        },
                        else => return error.TestUnexpectedResult,
                    }
                },
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TRM-CLI-001.I5 and I6 parses --name, folders, and verbatim agent args after --" {
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;

    var p = try parse(allocator, &.{ "run", "--agent", "opencode", "--name", "dev-box", ".", "/data:ro", "/src:/work/src", "--", "--model", "sonnet", "--resume" });
    defer p.deinit(allocator);
    switch (p.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("opencode", r.agent.?);
            try std.testing.expectEqualStrings("dev-box", r.cli_name.?);
            try expectArgvEquals(r.folders, &.{ ".", "/data:ro", "/src:/work/src" });
            try expectArgvEquals(r.agent_args, &.{ "--model", "sonnet", "--resume" });
        },
        else => return error.TestUnexpectedResult,
    }

    var trailing = try parse(allocator, &.{ "run", "--agent", "claude", "--" });
    defer trailing.deinit(allocator);
    switch (trailing.command) {
        .run => |r| {
            try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
            try std.testing.expectEqual(@as(usize, 0), r.folders.len);
        },
        else => return error.TestUnexpectedResult,
    }

    var verbatim = try parse(allocator, &.{ "run", "--agent", "claude", "folderA", "--", "--name", "--", "run" });
    defer verbatim.deinit(allocator);
    switch (verbatim.command) {
        .run => |r| {
            try expectArgvEquals(r.folders, &.{"folderA"});
            try expectArgvEquals(r.agent_args, &.{ "--name", "--", "run" });
            try std.testing.expect(r.cli_name == null);
        },
        else => return error.TestUnexpectedResult,
    }

    var order = try parse(allocator, &.{ "run", "--agent", "claude", "/a", "--name", "first", "/b" });
    defer order.deinit(allocator);
    switch (order.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("first", r.cli_name.?);
            try expectArgvEquals(r.folders, &.{ "/a", "/b" });
        },
        else => return error.TestUnexpectedResult,
    }
}

test "TRM-CLI-001.E2 parse rejects absent/unknown commands, unknown flags, and missing --name/--agent values" {
    // @test(TRM-CLI-001.E2#9cf8712b)
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{}));
    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{"--"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{"--bogus"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{"-x"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"gemini"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"Claude"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"claude"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"opencode"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"unknowncmd"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "--force" }));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "-n", "foo" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "--" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "--resume" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "-a" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "--" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "--agent", "bad name" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "-a", "bad/slash" }));

    // E2 cases exit with code 2, print usage to stderr, and write nothing to stdout.
    const e2_cases = [_][]const []const u8{
        &.{"perithek"},
        &.{ "perithek", "claude" },
        &.{ "perithek", "opencode" },
        &.{ "perithek", "unknown-agent" },
        &.{ "perithek", "--bogus" },
        &.{ "perithek", "run", "--force" },
        &.{ "perithek", "run", "--name" },
        &.{ "perithek", "run", "--name", "--" },
        &.{ "perithek", "run", "--name", "-bad" },
        &.{ "perithek", "run", "--agent" },
        &.{ "perithek", "run", "-a", "bad name" },
    };
    for (e2_cases) |argv| {
        var store = FakeEnvStore{};
        var cap = try RunCapture.init();
        defer cap.deinit();
        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env_store = store.asStore(),
        }, argv);
        try std.testing.expectEqual(@as(u8, 2), code);
        try std.testing.expectEqual(@as(usize, 0), cap.out.len);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "Usage") != null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "run") != null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "--agent") != null);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    }
}

test "TRM-CLI-001.I6 property: arbitrary tokens after first -- pass verbatim" {
    // @test(TRM-CLI-001.I6#da9e4326)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const folder_alphabet = "abc._/xyz01";
            const folder_count = rng.intRangeAtMost(usize, 0, 6);
            var slices: [16][]const u8 = undefined;
            var folder_bufs: [6][24]u8 = undefined;
            slices[0] = "run";
            for (0..folder_count) |i| {
                const n = rng.intRangeAtMost(usize, 1, folder_bufs[i].len);
                for (0..n) |j| folder_bufs[i][j] = folder_alphabet[rng.uintLessThan(usize, folder_alphabet.len)];
                slices[i + 1] = folder_bufs[i][0..n];
            }
            slices[folder_count + 1] = "--";
            var passthrough: [6][]const u8 = undefined;
            const p_count = rng.intRangeAtMost(usize, 0, passthrough.len);
            for (0..p_count) |i| {
                passthrough[i] = switch (rng.uintLessThan(u8, 4)) {
                    0 => "--help",
                    1 => "--name",
                    2 => "--",
                    else => "-p",
                };
                slices[folder_count + 2 + i] = passthrough[i];
            }

            var p = try parse(allocator, slices[0 .. folder_count + 2 + p_count]);
            defer p.deinit(allocator);
            switch (p.command) {
                .run => |r| {
                    try std.testing.expectEqual(folder_count, r.folders.len);
                    for (slices[1 .. folder_count + 1], 0..) |expected_f, i| {
                        try std.testing.expectEqualStrings(expected_f, r.folders[i]);
                    }
                    try expectArgvEquals(r.agent_args, passthrough[0..p_count]);
                },
                else => return error.TestUnexpectedResult,
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "parse supports init/completion grammar and shell errors" {
    const allocator = std.testing.allocator;

    var init_bash = try parse(allocator, &.{ "init", "bash" });
    defer init_bash.deinit(allocator);
    try std.testing.expectEqual(Shell.bash, init_bash.command.init.shell);
    try std.testing.expect(init_bash.command.init.wrappers);

    var init_zsh = try parse(allocator, &.{ "init", "zsh", "--no-wrappers" });
    defer init_zsh.deinit(allocator);
    try std.testing.expectEqual(Shell.zsh, init_zsh.command.init.shell);
    try std.testing.expect(!init_zsh.command.init.wrappers);

    var init_fish = try parse(allocator, &.{ "init", "fish" });
    defer init_fish.deinit(allocator);
    try std.testing.expectEqual(Shell.fish, init_fish.command.init.shell);
    try std.testing.expect(init_fish.command.init.wrappers);

    var c1 = try parse(allocator, &.{ "completion", "bash" });
    defer c1.deinit(allocator);
    try std.testing.expectEqual(Shell.bash, c1.command.completion);
    var c2 = try parse(allocator, &.{ "completion", "zsh" });
    defer c2.deinit(allocator);
    try std.testing.expectEqual(Shell.zsh, c2.command.completion);
    var c3 = try parse(allocator, &.{ "completion", "fish" });
    defer c3.deinit(allocator);
    try std.testing.expectEqual(Shell.fish, c3.command.completion);

    try std.testing.expectError(error.MissingShell, parse(allocator, &.{"init"}));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "init", "sh" }));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "init", "BASH" }));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "init", "--no-wrappers" }));
    try std.testing.expectError(error.UnsupportedShellFlag, parse(allocator, &.{ "init", "bash", "-x" }));
    try std.testing.expectError(error.ExtraShellArg, parse(allocator, &.{ "init", "bash", "extra" }));
    try std.testing.expectError(error.ExtraShellArg, parse(allocator, &.{ "init", "bash", "--no-wrappers", "--no-wrappers" }));
    try std.testing.expectError(error.MissingShell, parse(allocator, &.{"completion"}));
    try std.testing.expectError(error.InvalidShell, parse(allocator, &.{ "completion", "powershell" }));
    try std.testing.expectError(error.UnsupportedShellFlag, parse(allocator, &.{ "completion", "zsh", "--no-wrappers" }));
    try std.testing.expectError(error.ExtraShellArg, parse(allocator, &.{ "completion", "fish", "extra" }));
}

// ---------------------------------------------------------------------------
// Folder mount syntax & realpath validation (TRM-CLI-001.I4, E4)
// ---------------------------------------------------------------------------

test "TRM-CLI-001.I4 parseFolderSpec parses HOST[:TARGET][:ro] grammar strictly" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const cases = [_]struct { raw: []const u8, host: []const u8, target: ?[]const u8, ro: bool }{
        .{ .raw = "/data", .host = "/data", .target = null, .ro = false },
        .{ .raw = "/data:ro", .host = "/data", .target = null, .ro = true },
        .{ .raw = "/data:/mnt/data", .host = "/data", .target = "/mnt/data", .ro = false },
        .{ .raw = "/data:/mnt/data:ro", .host = "/data", .target = "/mnt/data", .ro = true },
        .{ .raw = ".", .host = ".", .target = null, .ro = false },
        .{ .raw = "../sibling dir", .host = "../sibling dir", .target = null, .ro = false },
    };
    for (cases) |c| {
        const spec = try parseFolderSpec(c.raw);
        try std.testing.expectEqualStrings(c.host, spec.host);
        if (c.target) |t| {
            try std.testing.expectEqualStrings(t, spec.target.?);
        } else {
            try std.testing.expect(spec.target == null);
        }
        try std.testing.expectEqual(c.ro, spec.read_only);
    }

    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(""));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(":"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(":ro"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec(":/mnt"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/b:c:d"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/mnt:rw"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/mnt:RO"));
    try std.testing.expectError(error.InvalidTargetPath, parseFolderSpec("/a::ro"));
    try std.testing.expectError(error.InvalidTargetPath, parseFolderSpec("/a:relative"));
    try std.testing.expectError(error.InvalidTargetPath, parseFolderSpec("/a:/mnt/../etc"));
    try std.testing.expectError(error.InvalidFolderSyntax, parseFolderSpec("/a:/mnt:ro:x"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("-lead"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("bad\x00nul"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("bad\x1besc"));
    try std.testing.expectError(error.InvalidHostPath, parseFolderSpec("bad\tcontrol"));
}

test "TRM-CLI-001.I4 resolveFolderMounts realpath, primary dedupe, and mount flags" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work/sub");
    try tmp.dir.createDirPath(std.testing.io, "extra_a");
    try tmp.dir.createDirPath(std.testing.io, "extra_b");

    var work_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const primary_real = try std.fmt.allocPrint(allocator, "{s}/work", .{root_buf[0..root_n]});
    defer allocator.free(primary_real);
    const extra_a_real = try std.fmt.allocPrint(allocator, "{s}/extra_a", .{root_buf[0..root_n]});
    defer allocator.free(extra_a_real);
    const extra_b_real = try std.fmt.allocPrint(allocator, "{s}/extra_b", .{root_buf[0..root_n]});
    defer allocator.free(extra_b_real);

    const specs = [_]FolderSpec{
        .{ .host = "." },
        .{ .host = primary_real },
        .{ .host = "./sub/.." },
        .{ .host = "../extra_a", .read_only = true },
        .{ .host = "../extra_a", .read_only = true },
        .{ .host = "../extra_b", .target = "/mnt/b", .read_only = true },
        .{ .host = "../extra_a" },
    };
    var resolved = try resolveFolderMounts(allocator, std.testing.io, work_dir, &specs, primary_real, null);
    defer resolved.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 3), resolved.mounts.len);
    try std.testing.expectEqualStrings(extra_a_real, resolved.mounts[0].path);
    try std.testing.expect(resolved.mounts[0].read_only);
    try std.testing.expect(resolved.mounts[0].target == null);
    try std.testing.expectEqualStrings(extra_b_real, resolved.mounts[1].path);
    try std.testing.expectEqualStrings("/mnt/b", resolved.mounts[1].target.?);
    try std.testing.expect(resolved.mounts[1].read_only);
    try std.testing.expectEqualStrings(extra_a_real, resolved.mounts[2].path);
    try std.testing.expect(!resolved.mounts[2].read_only);

    // Symlink to extra_a resolves via realpath to extra_a canonical path.
    try tmp.dir.symLink(std.testing.io, extra_a_real, "work/link_a", .{});
    var symlink_resolved = try resolveFolderMounts(allocator, std.testing.io, work_dir, &.{.{ .host = "link_a", .read_only = true }}, primary_real, null);
    defer symlink_resolved.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), symlink_resolved.mounts.len);
    try std.testing.expectEqualStrings(extra_a_real, symlink_resolved.mounts[0].path);
    try std.testing.expect(symlink_resolved.mounts[0].read_only);

    // Nonexistent host path fails cleanly without partial allocation leaks.
    try std.testing.expectError(
        error.FolderNotFound,
        resolveFolderMounts(allocator, std.testing.io, work_dir, &.{
            .{ .host = "../extra_a" },
            .{ .host = "../definitely_missing_subdir_98765" },
        }, primary_real, null),
    );
    try std.testing.expectError(
        error.InvalidHostPath,
        resolveFolderMounts(allocator, std.testing.io, work_dir, &.{.{ .host = "-bad" }}, primary_real, null),
    );
}

fn countToken(argv: []const []const u8, needle: []const u8) usize {
    var n: usize = 0;
    for (argv) |item| if (std.mem.eql(u8, item, needle)) {
        n += 1;
    };
    return n;
}

fn buildAgentArgvList(allocator: std.mem.Allocator, context: manager.Context) !manager.OwnedArgv {
    return manager.buildAgentArgv(allocator, context);
}

test "TRM-CLI-001.I5 name precedence and --name passing across env sources" {
    // @test(TRM-CLI-001.I5#83ec6157)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const Case = struct {
        cli_name: ?[]const u8,
        yaml_name: ?[]const u8,
        expected_has_name_flag: bool,
        expected_name_arg: ?[]const u8,
    };
    const cases = [_]Case{
        .{ .cli_name = "cli-box", .yaml_name = "yaml-box", .expected_has_name_flag = true, .expected_name_arg = "cli-box" },
        .{ .cli_name = null, .yaml_name = "yaml-box", .expected_has_name_flag = false, .expected_name_arg = null },
        .{ .cli_name = null, .yaml_name = null, .expected_has_name_flag = true, .expected_name_arg = "opencode-my-app" },
        .{ .cli_name = "cli-only", .yaml_name = null, .expected_has_name_flag = true, .expected_name_arg = "cli-only" },
    };

    for (cases) |case| {
        var store = FakeEnvStore{
            .local_exists = true,
            .env_paths_len = 0,
        };
        store.setAgent("opencode");
        store.setName(case.yaml_name);
        store.setEnvPaths(&.{"./sbxenv.yaml"});

        var plan = try prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "opencode", .cli_name = case.cli_name },
            .workdir_basename = "My__App",
            .store = store.asStore(),
        });
        defer plan.deinit(allocator);

        const mctx = plan.managerContext(.{ .agent = "opencode", .cli_name = case.cli_name }, "My__App", "bash");
        var argv = try buildAgentArgvList(allocator, mctx);
        defer argv.deinit();
        const slice = argv.slice();
        try std.testing.expectEqualStrings("sbx", slice[0]);
        try std.testing.expectEqualStrings("env", slice[1]);
        try std.testing.expectEqualStrings("run", slice[2]);
        try std.testing.expectEqual(@as(usize, 0), countToken(slice, "--force"));
        if (case.expected_has_name_flag) {
            try std.testing.expectEqual(@as(usize, 1), countToken(slice, "--name"));
            const name_idx = for (slice, 0..) |item, i| {
                if (std.mem.eql(u8, item, "--name")) break i;
            } else return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings(case.expected_name_arg.?, slice[name_idx + 1]);
        } else {
            try std.testing.expectEqual(@as(usize, 0), countToken(slice, "--name"));
        }
    }

    // Invalid explicit or derived names abort before any sandbox check or write.
    const bad_names = [_][]const u8{ "Bad_Name", "default", "a", "trail-", "a..b" };
    for (bad_names) |bad| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var fake_backend = FakeListBackend{};
        try std.testing.expectError(error.InvalidSandboxName, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "claude", .cli_name = bad },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
        }));
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    }
}

test "TRM-CLI-001.I6 prepared manager argv passes agent args after -- and omits bare -- when empty" {
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{
            .agent = "claude",
            .cli_name = "dev-box",
            .agent_args = &.{ "--resume", "--model", "x" },
        },
        .workdir_basename = "demo",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);

    const rcmd = RunCommand{ .agent = "claude", .cli_name = "dev-box", .agent_args = &.{ "--resume", "--model", "x" } };
    var argv = try buildAgentArgvList(allocator, plan.managerContext(rcmd, "demo", "bash"));
    defer argv.deinit();
    try std.testing.expectEqualStrings("sbx", argv.slice()[0]);
    try std.testing.expectEqualStrings("env", argv.slice()[1]);
    try std.testing.expectEqualStrings("run", argv.slice()[2]);
    try std.testing.expectEqual(@as(usize, 1), countToken(argv.slice(), "--"));
    try std.testing.expectEqualStrings("--", argv.slice()[argv.slice().len - 4]);
    try std.testing.expectEqualStrings("--resume", argv.slice()[argv.slice().len - 3]);
    try std.testing.expectEqualStrings("--model", argv.slice()[argv.slice().len - 2]);
    try std.testing.expectEqualStrings("x", argv.slice()[argv.slice().len - 1]);

    var empty_plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .cli_name = "dev-box", .agent_args = &.{} },
        .workdir_basename = "demo",
        .store = store.asStore(),
    });
    defer empty_plan.deinit(allocator);
    const empty_cmd = RunCommand{ .agent = "claude", .cli_name = "dev-box", .agent_args = &.{} };
    var empty_argv = try buildAgentArgvList(allocator, empty_plan.managerContext(empty_cmd, "demo", "bash"));
    defer empty_argv.deinit();
    try std.testing.expectEqual(@as(usize, 0), countToken(empty_argv.slice(), "--"));
}

test "TRM-CLI-001.S2 opencode --name dev-box . /data:ro -- --model sonnet persists mapping and launches" {
    // @integration(TRM-CLI-001.S2#64d3b426)
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "data");
    try tmp.dir.createDirPath(std.testing.io, "work");
    var proj_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer proj_dir.close(std.testing.io);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const data_real = try std.fmt.allocPrint(allocator, "{s}/data", .{root_buf[0..root_n]});
    defer allocator.free(data_real);

    var trace = TestTrace{};
    var store = FakeEnvStore{ .local_exists = true, .trace = &trace };
    store.setAgent("opencode");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var fake_backend = FakeListBackend{ .ls_json = "[]", .trace = &trace };

    const data_ro_arg = try std.fmt.allocPrint(allocator, "{s}:ro", .{data_real});
    defer allocator.free(data_ro_arg);

    const cli_folders = [_][]const u8{ ".", data_ro_arg };
    const agent_args = [_][]const u8{ "--model", "sonnet" };
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = proj_dir,
        .command = .{
            .agent = "opencode",
            .cli_name = "dev-box",
            .folders = &cli_folders,
            .agent_args = &agent_args,
        },
        .workdir_basename = "work",
        .store = store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer plan.deinit(allocator);

    // Persisted model has mapping path=<realpath data>, readOnly=true, and no ".".
    try std.testing.expect(store.local_exists);
    try std.testing.expectEqual(@as(usize, 1), store.stored_mounts_len);
    try std.testing.expectEqualStrings(data_real, store.stored_mounts[0].path.slice());
    try std.testing.expect(store.stored_mounts[0].read_only);
    try std.testing.expect(!store.stored_mounts[0].has_target);
    try std.testing.expectEqual(@as(usize, 1), store.write_calls);
    try std.testing.expectEqual(@as(usize, 1), fake_backend.list_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

    const list_idx = trace.firstIndex(.list_sandboxes).?;
    const write_idx = trace.firstIndex(.store_write).?;
    try std.testing.expect(list_idx < write_idx);

    const rcmd = RunCommand{ .agent = "opencode", .cli_name = "dev-box", .agent_args = &agent_args };
    var argv = try buildAgentArgvList(allocator, plan.managerContext(rcmd, "work", "bash"));
    defer argv.deinit();
    const expected_argv = [_][]const u8{
        "sbx", "env", "run", "--name", "dev-box", "./sbxenv.yaml", "--", "--model", "sonnet",
    };
    try expectArgvEquals(argv.slice(), &expected_argv);
}

test "TRM-CLI-001.I4 already-declared folders skip sbx ls and writes; shorthand-equivalent match" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "data");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const data_real = try std.fmt.allocPrint(allocator, "{s}/data", .{root_buf[0..root_n]});
    defer allocator.free(data_real);

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    // Stored shorthand expanded by store into a non-readOnly mount.
    try store.addStoredMount(.{ .path = data_real, .target = null, .read_only = false });

    var fake_backend = FakeListBackend{ .ls_json = "[]" };
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .folders = &.{data_real} },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer plan.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    try std.testing.expectEqual(@as(usize, 1), store.stored_mounts_len);

    // Ensures local sbxenv.yaml exists when missing and no extra folders requested.
    var fresh_store = FakeEnvStore{ .local_exists = false, .write_sets_name = false };
    var fresh_plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude" },
        .workdir_basename = "proj",
        .store = fresh_store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer fresh_plan.deinit(allocator);
    try std.testing.expect(fresh_store.local_exists);
    try std.testing.expectEqual(@as(usize, 1), fresh_store.write_calls);
    try std.testing.expectEqualStrings("./sbxenv.yaml", fresh_plan.snapshot.env_paths[0]);
}

test "TRM-CLI-001.I4 present sandbox with differing folders refuses and writes nothing" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra1");
    try tmp.dir.createDirPath(std.testing.io, "extra2");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const ex1 = try std.fmt.allocPrint(allocator, "{s}/extra1", .{root_buf[0..root_n]});
    defer allocator.free(ex1);
    const ex2 = try std.fmt.allocPrint(allocator, "{s}/extra2", .{root_buf[0..root_n]});
    defer allocator.free(ex2);

    for ([_][]const u8{ "running", "stopped" }) |status| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setEnvPaths(&.{"./sbxenv.yaml"});

        const json = try std.fmt.allocPrint(
            allocator,
            "[{{\"name\":\"other-sbx\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":null,\"ports\":null}}," ++
                "{{\"name\":\"my-box\",\"agent\":\"claude\",\"status\":\"{s}\",\"workspaces\":[\"{s}\"],\"ports\":null}}]",
            .{ status, ex1 },
        );
        defer allocator.free(json);
        var fake_backend = FakeListBackend{ .ls_json = json };

        var stderr_mut = try PipePair.init();
        defer stderr_mut.deinit();

        try std.testing.expectError(error.PresentSandboxFolderMismatch, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "claude", .cli_name = "my-box", .folders = &.{ ex1, ex2 } },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .stderr_fd = stderr_mut.fds[1],
        }));

        var sbuf: [2048]u8 = undefined;
        const stderr_bytes = try stderr_mut.readAll(&sbuf);
        try std.testing.expect(std.mem.indexOf(u8, stderr_bytes, "Folders") != null);
        try std.testing.expect(std.mem.indexOf(u8, stderr_bytes, "dialog") != null);
        try std.testing.expectEqual(@as(usize, 1), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), store.stored_mounts_len);
    }

    // Non-matching sandbox names in sbx ls mean our sandbox is ABSENT -> merge succeeds.
    var store2 = FakeEnvStore{ .local_exists = true };
    store2.setAgent("claude");
    store2.setEnvPaths(&.{"./sbxenv.yaml"});
    var backend2 = FakeListBackend{
        .ls_json = "[{\"name\":\"different-box\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":null,\"ports\":null}]",
    };
    var plan2 = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .cli_name = "my-box", .folders = &.{ex1} },
        .workdir_basename = "proj",
        .store = store2.asStore(),
        .backend = backend2.asBackend(),
    });
    defer plan2.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), store2.write_calls);
    try std.testing.expectEqual(@as(usize, 1), store2.stored_mounts_len);
}

test "TRM-CLI-001.I4 sandboxd unreachable via sbx ls aborts without writes" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra");

    const kinds = [_]sandbox.backend.ErrorKind{
        .missing_executable, .spawn_failed, .non_zero_exit, .io_failed,
    };
    for (kinds) |kind| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var fake_backend = FakeListBackend{
            .list_error_kind = kind,
            .ls_stderr_text = "sandboxd unreachable",
        };
        var stderr_pipe = try PipePair.init();
        defer stderr_pipe.deinit();

        try std.testing.expectError(error.SandboxCheckFailed, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{ .agent = "claude", .folders = &.{"./extra"} },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .stderr_fd = stderr_pipe.fds[1],
        }));
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 1), fake_backend.list_calls);
        var buf: [2048]u8 = undefined;
        const err_bytes = try stderr_pipe.readAll(&buf);
        try std.testing.expect(std.mem.indexOf(u8, err_bytes, "sandboxd unreachable") != null);
    }
}

test "TRM-CLI-001.I7 CLI agent differing from sbxenv uses overlay without refusing" {
    // @test(TRM-CLI-001.I7#202fadd4)
    // @integration(TRM-CLI-001.S3#8e558ee6)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const overlay_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(overlay_dir);

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var fake_backend = FakeListBackend{};

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .temp_dir = overlay_dir,
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings("opencode", plan.resolved_agent);
    try std.testing.expect(plan.overlay_path != null);
    try std.testing.expectEqual(@as(usize, 2), plan.snapshot.env_paths.len);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);

    // Same agent in merged config launches normally without overlay (non-degenerate control).
    var ok_store = FakeEnvStore{ .local_exists = true };
    ok_store.setAgent("opencode");
    ok_store.setEnvPaths(&.{"./sbxenv.yaml"});
    var ok_plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = ok_store.asStore(),
        .backend = fake_backend.asBackend(),
    });
    defer ok_plan.deinit(allocator);
    try std.testing.expect(ok_plan.overlay_path == null);
    try std.testing.expectEqual(@as(usize, 1), ok_plan.snapshot.env_paths.len);
}

test "TRM-CLI-001.E4 invalid folder syntax, SEC-INP-001 failures, and missing paths exit non-zero untouched" {
    // @test(TRM-CLI-001.E4#0cd5fed0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "colon:dir");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const colon_dir_abs = try std.fmt.allocPrint(allocator, "{s}/colon:dir", .{root_buf[0..root_n]});
    defer allocator.free(colon_dir_abs);
    const sentinel = "schemaVersion: \"1\"\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = sentinel });
    const sbxenv_abs = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(sbxenv_abs);

    const bad_folders = [_][]const u8{
        "a:b:c:d",
        "/tmp:/mnt:rw",
        "",
        ":ro",
        "bad\x1bpath",
        "/tmp:relative",
        "/tmp:/a/../b",
        "/nonexistent-perithek-e4-13579",
        colon_dir_abs,
    };
    for (bad_folders) |bad| {
        var st = FakeEnvStore{ .local_exists = true };
        st.setAgent("claude");
        st.setEnvPaths(&.{sbxenv_abs});
        var fake_backend = FakeListBackend{ .ls_json = "[]" };
        var host_pty = try HostPty.open();
        defer host_pty.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        const argv = [_][]const u8{ "perithek", "run", "--agent", "claude", bad };
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host_pty.slave, .stdout_fd = host_pty.slave, .stderr_fd = err_pipe.fds[1] },
            .base_dir = tmp.dir,
            .local_path = sbxenv_abs,
            .env_store = st.asStore(),
            .backend = fake_backend.asBackend(),
        }, &argv);

        try std.testing.expectEqual(@as(u8, 1), code);
        var master_buf: [4096]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host_pty.readMaster(&master_buf));
        var err_buf: [4096]u8 = undefined;
        const err_bytes = try err_pipe.readAll(&err_buf);
        try std.testing.expect(err_bytes.len > 0);
        try std.testing.expectEqual(@as(usize, 0), st.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

        const on_disk = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
        defer allocator.free(on_disk);
        try std.testing.expectEqualStrings(sentinel, on_disk);
    }
}

test "TRM-CLI-001.E4 bare agent identifier as folder prints helpful -a hint" {
    // @test(TRM-CLI-001.E4#0cd5fed0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: \"1\"\nagent: claude\nworkspace: .\n" });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const sbxenv_abs = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(sbxenv_abs);

    for ([_][]const u8{ "claude", "opencode" }) |agent_name| {
        var st = FakeEnvStore{ .local_exists = true };
        st.setAgent("claude");
        st.setEnvPaths(&.{sbxenv_abs});
        var fake_backend = FakeListBackend{ .ls_json = "[]" };
        var host_pty = try HostPty.open();
        defer host_pty.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();
        const argv = [_][]const u8{ "perithek", "run", "--agent", "claude", agent_name };
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host_pty.slave, .stdout_fd = host_pty.slave, .stderr_fd = err_pipe.fds[1] },
            .base_dir = tmp.dir,
            .local_path = sbxenv_abs,
            .env_store = st.asStore(),
            .backend = fake_backend.asBackend(),
        }, &argv);
        try std.testing.expectEqual(@as(u8, 1), code);
        var err_buf: [4096]u8 = undefined;
        const err_bytes = try err_pipe.readAll(&err_buf);
        const expected = try std.fmt.allocPrint(
            allocator,
            "perithek: folder \"{s}\" not found (to select an agent, use: perithek run -a {s})",
            .{ agent_name, agent_name },
        );
        defer allocator.free(expected);
        try std.testing.expect(std.mem.indexOf(u8, err_bytes, expected) != null);
        try std.testing.expectEqual(@as(usize, 0), st.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    }
}

test "TRM-CLI-001.I3 launches only sbx env run without guest installs or tmux" {
    // @test(TRM-CLI-001.I3#31d38aa2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude" },
        .workdir_basename = "demo",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);
    const rcmd = RunCommand{ .agent = "claude" };
    var argv = try manager.buildAgentArgv(allocator, plan.managerContext(rcmd, "demo", "bash"));
    defer argv.deinit();
    try std.testing.expectEqualStrings("sbx", argv.slice()[0]);
    try std.testing.expectEqualStrings("env", argv.slice()[1]);
    try std.testing.expectEqualStrings("run", argv.slice()[2]);
    try std.testing.expectEqual(@as(usize, 0), countToken(argv.slice(), "tmux"));

    // Full runCli launch never invokes backend exec/run/remove mutation methods.
    var fake_backend = FakeListBackend{};
    var host_pty = try HostPty.open();
    defer host_pty.deinit();
    var spawner = TestSpawner{ .mode = .printf };
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host_pty.slave, .stdout_fd = host_pty.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .spawner = spawner.spawner(),
        .loop_budget = 2000,
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    for (spawner.argv[0..spawner.argc]) |arg| {
        try std.testing.expect(!std.mem.eql(u8, arg.slice(), "tmux"));
    }
}

test "TRM-CLI-001 defaultEnvStore resolves existing local sbxenv.yaml and leaves YAML merge to S-04 seam" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.S1#38793af6)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "name: demo\nagent: claude\n" });

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const abs_yaml = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(abs_yaml);

    const store = defaultEnvStore();
    var snap = try store.readMerged(std.testing.io, allocator, abs_yaml, null);
    defer snap.deinit(allocator);
    try std.testing.expect(snap.local_exists);
    try std.testing.expectEqual(@as(usize, 1), snap.env_paths.len);
    try std.testing.expectEqualStrings(abs_yaml, snap.env_paths[0]);

    var missing_snap = try store.readMerged(std.testing.io, allocator, "/nonexistent-sbxenv-987/sbxenv.yaml", null);
    defer missing_snap.deinit(allocator);
    try std.testing.expect(!missing_snap.local_exists);
    try std.testing.expectEqual(@as(usize, 0), missing_snap.env_paths.len);
    try std.testing.expectError(error.Unsupported, store.writeLocal(std.testing.io, allocator, .{
        .local_path = abs_yaml,
        .agent = "claude",
        .derived_name = "claude-proj",
        .additional_workspaces = &.{.{ .path = "/tmp" }},
    }));

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .local_path = abs_yaml,
        .command = .{ .agent = "claude" },
        .workdir_basename = "work",
        .store = store,
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings(abs_yaml, plan.snapshot.env_paths[0]);

    // Without local sbxenv.yaml and without a YAML writer plugged in, aborts cleanly without writing YAML.
    var empty_tmp = std.testing.tmpDir(.{});
    defer empty_tmp.cleanup();
    var empty_root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const empty_root_n = try empty_tmp.dir.realPath(std.testing.io, &empty_root_buf);
    const missing_yaml = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{empty_root_buf[0..empty_root_n]});
    defer allocator.free(missing_yaml);
    try std.testing.expectError(error.StoreWriteFailed, prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = empty_tmp.dir,
        .local_path = missing_yaml,
        .command = .{ .agent = "claude" },
        .workdir_basename = "work",
        .store = store,
    }));
    try std.testing.expectError(error.FileNotFound, empty_tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "TRM-CLI-001.I4 property: folder dedupe, canonical primary filter, and argv name/-- shape" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work");
    try tmp.dir.createDirPath(std.testing.io, "extraA");
    try tmp.dir.createDirPath(std.testing.io, "extraB");
    var work_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const alloc = std.testing.allocator;
    const cwd_real = try std.fmt.allocPrint(alloc, "{s}/work", .{root_buf[0..root_n]});
    defer alloc.free(cwd_real);
    const ex_a = try std.fmt.allocPrint(alloc, "{s}/extraA", .{root_buf[0..root_n]});
    defer alloc.free(ex_a);
    const ex_b = try std.fmt.allocPrint(alloc, "{s}/extraB", .{root_buf[0..root_n]});
    defer alloc.free(ex_b);

    var path_a_ro_buf: [600]u8 = undefined;
    const paro = try std.fmt.bufPrint(&path_a_ro_buf, "{s}:ro", .{ex_a});
    var path_b_target_buf: [600]u8 = undefined;
    const pbt = try std.fmt.bufPrint(&path_b_target_buf, "{s}:/target/b", .{ex_b});

    var prng = std.Random.DefaultPrng.init(0x51CE_2026_ABCD_1234);
    const rng = prng.random();

    for (0..400) |_| {
        const a_ro = rng.uintLessThan(u8, 2) == 1;
        const include_b = rng.uintLessThan(u8, 2) == 1;
        const include_plain_a = rng.uintLessThan(u8, 2) == 1;
        const use_cli_name = rng.uintLessThan(u8, 2) == 1;
        const use_yaml_name = rng.uintLessThan(u8, 2) == 1;
        const yaml_name: ?[]const u8 = if (use_yaml_name) "yaml-name" else null;
        const cli_name: ?[]const u8 = if (use_cli_name) "cli-name" else null;

        var folder_buf: [6][]const u8 = undefined;
        var f_len: usize = 0;
        folder_buf[f_len] = ".";
        f_len += 1;
        folder_buf[f_len] = cwd_real;
        f_len += 1;
        folder_buf[f_len] = if (a_ro) paro else ex_a;
        f_len += 1;
        if (include_b) {
            folder_buf[f_len] = pbt;
            f_len += 1;
        }
        if (include_plain_a) {
            folder_buf[f_len] = ex_a;
            f_len += 1;
        }

        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setName(yaml_name);
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var fake_backend = FakeListBackend{ .ls_json = "[]" };

        const agent_args: []const []const u8 = switch (rng.uintLessThan(u8, 3)) {
            0 => &.{},
            1 => &.{"--resume"},
            else => &.{ "--model", "opus-4.6" },
        };

        var plan = try prepareEnvironment(alloc, .{
            .io = std.testing.io,
            .base_dir = work_dir,
            .command = .{
                .agent = "claude",
                .cli_name = cli_name,
                .folders = folder_buf[0..f_len],
                .agent_args = agent_args,
            },
            .workdir_basename = "work",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
        });
        defer plan.deinit(alloc);

        for (plan.snapshot.additional_workspaces) |m| {
            try std.testing.expect(!std.mem.eql(u8, m.path, cwd_real));
            try std.testing.expect(!std.mem.eql(u8, m.path, "."));
        }

        // Compute expected deduplicated extra set independently from folder_buf inputs.
        var expected_mounts: [3]WorkspaceMount = undefined;
        var expected_count: usize = 0;
        for (folder_buf[0..f_len]) |raw_f| {
            if (std.mem.eql(u8, raw_f, ".") or std.mem.eql(u8, raw_f, cwd_real)) continue;
            const spec = try parseFolderSpec(raw_f);
            // Only extra_a/extra_b real paths remain.
            var candidate = WorkspaceMount{ .path = ex_a, .target = spec.target, .read_only = spec.read_only };
            if (std.mem.eql(u8, spec.host, ex_b)) candidate.path = ex_b;
            var dup = false;
            for (expected_mounts[0..expected_count]) |existing| {
                if (sameMount(existing, candidate)) dup = true;
            }
            if (!dup) {
                expected_mounts[expected_count] = candidate;
                expected_count += 1;
            }
        }
        try std.testing.expectEqual(expected_count, store.stored_mounts_len);
        for (expected_mounts[0..expected_count]) |want| {
            var found = false;
            for (store.stored_mounts[0..store.stored_mounts_len]) |got| {
                if (sameMount(got.toMount(), want)) found = true;
            }
            try std.testing.expect(found);
        }

        const mctx = plan.managerContext(.{
            .agent = "claude",
            .cli_name = cli_name,
            .agent_args = agent_args,
        }, "work", "bash");
        var argv = try manager.buildAgentArgv(alloc, mctx);
        defer argv.deinit();
        const slice = argv.slice();
        const has_name_flag = cli_name != null or yaml_name == null;
        try std.testing.expectEqual(@as(usize, if (has_name_flag) 1 else 0), countToken(slice, "--name"));
        if (agent_args.len > 0) {
            try std.testing.expectEqual(@as(usize, 1), countToken(slice, "--"));
            try expectArgvEquals(slice[slice.len - agent_args.len ..], agent_args);
            try std.testing.expectEqualStrings("--", slice[slice.len - agent_args.len - 1]);
        } else {
            try std.testing.expectEqual(@as(usize, 0), countToken(slice, "--"));
        }
    }
}

// ---------------------------------------------------------------------------
// Terminal session, termios, alternate screen, and signal guard tests
// ---------------------------------------------------------------------------

test "TRM-CLI-001.I2 rawTermios disables canonical/echo/ISIG/OPOST and sets CS8 VMIN/VTIME" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    var host = try HostPty.open();
    defer host.deinit();
    const original = try host.termiosNow();

    const raw = rawTermios(original);
    try std.testing.expect(!raw.lflag.ECHO);
    try std.testing.expect(!raw.lflag.ECHONL);
    try std.testing.expect(!raw.lflag.ICANON);
    try std.testing.expect(!raw.lflag.ISIG);
    try std.testing.expect(!raw.lflag.IEXTEN);
    try std.testing.expect(!raw.oflag.OPOST);
    try std.testing.expect(!raw.iflag.ICRNL);
    try std.testing.expect(!raw.iflag.IXON);
    try std.testing.expect(!raw.iflag.IGNBRK);
    try std.testing.expect(!raw.iflag.BRKINT);
    try std.testing.expect(!raw.iflag.PARMRK);
    try std.testing.expect(!raw.iflag.ISTRIP);
    try std.testing.expect(!raw.iflag.INLCR);
    try std.testing.expect(!raw.iflag.IGNCR);
    try std.testing.expect(!raw.cflag.PARENB);
    try std.testing.expect(raw.cflag.CSIZE == .CS8);
    try std.testing.expect(raw.cflag.CREAD);

    const vmin_idx: usize = @backingInt(std.posix.V.MIN);
    const vtime_idx: usize = @backingInt(std.posix.V.TIME);
    try std.testing.expectEqual(@as(std.c.cc_t, 1), raw.cc[vmin_idx]);
    try std.testing.expectEqual(@as(std.c.cc_t, 0), raw.cc[vtime_idx]);

    // Input termios value is unchanged (pure value function).
    try expectSameTermios(original, try host.termiosNow());
}

test "TRM-CLI-001.I2 TerminalSession enters alternate screen on PTY and restores mode and title once" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();

    var session = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = 2 });
    try session.enter(std.testing.allocator, "perithek · claude\x1b]2;evil\x07");

    // During session, slave is in raw mode (ECHO/ICANON/OPOST disabled).
    const during = try host.termiosNow();
    try std.testing.expect(!during.lflag.ECHO);
    try std.testing.expect(!during.lflag.ICANON);
    try std.testing.expect(!during.oflag.OPOST);
    try std.testing.expect(session.active);

    session.restoreAll();
    // Repeated restore calls are idempotent (manager hooks + defer both safe).
    session.restoreTerminal();
    session.restoreTitle();
    session.restoreAll();
    session.deinit();

    const after = try host.termiosNow();
    try expectSameTermios(before, after);

    var captured: [16384]u8 = undefined;
    const n = host.readMaster(&captured);
    const bytes = captured[0..n];
    try std.testing.expect(std.mem.startsWith(u8, bytes, TerminalSession.enter_sequence));
    try std.testing.expect(std.mem.indexOf(u8, bytes, "\x1b]2;perithek · claude") != null);
    // Malicious OSC payload inside title is stripped completely (SEC-DSP-001) and never breaks out.
    try std.testing.expect(std.mem.indexOf(u8, bytes, "evil") == null);
    const title_end = std.mem.indexOf(u8, bytes, "\x1b]2;perithek · claude\x07") orelse return error.TestUnexpectedResult;
    const title_end_end = title_end + "\x1b]2;perithek · claude\x07".len;
    const clear_pos = std.mem.lastIndexOf(u8, bytes, TerminalSession.title_clear_sequence).?;
    try std.testing.expect(clear_pos > title_end_end);

    // Restoration sequence emitted exactly once and followed by title clear.
    const exit_seq = TerminalSession.exit_sequence;
    try std.testing.expect(std.mem.endsWith(u8, bytes, exit_seq ++ TerminalSession.title_clear_sequence));
    const first_exit = std.mem.indexOf(u8, bytes, exit_seq).?;
    try std.testing.expect(std.mem.lastIndexOf(u8, bytes, exit_seq).? == first_exit);
    try std.testing.expect(first_exit > std.mem.indexOf(u8, bytes, TerminalSession.enter_sequence).?);
}

test "TRM-RND-001.I4 TerminalSession enables SGR mouse mode on entry and disables it on teardown" {
    // @test(TRM-RND-001.I4#d56173be)
    // @test(TUI-SEL-001.I6#1133e632)
    try std.testing.expect(std.mem.indexOf(u8, TerminalSession.enter_sequence, "\x1b[?1000h\x1b[?1006h\x1b[?1002h\x1b[?1003h") != null);
    try std.testing.expect(std.mem.indexOf(u8, TerminalSession.exit_sequence, "\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l") != null);

    var host = try HostPty.open();
    defer host.deinit();
    var session = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = 2 });
    try session.enter(std.testing.allocator, "perithek");
    session.deinit();
    var captured: [16384]u8 = undefined;
    const n = host.readMaster(&captured);
    const bytes = captured[0..n];
    const enable_pos = std.mem.indexOf(u8, bytes, "\x1b[?1000h\x1b[?1006h") orelse return error.TestUnexpectedResult;
    const disable_pos = std.mem.indexOf(u8, bytes, "\x1b[?1006l\x1b[?1000l") orelse return error.TestUnexpectedResult;
    try std.testing.expect(disable_pos > enable_pos);
}

test "TRM-CLI-001.E1 TerminalSession refuses non-TTY stdin or stdout with zero escape writes" {
    // @test(TRM-CLI-001.E1#ec1c2f04)
    const allocator = std.testing.allocator;

    // stdin non-TTY, stdout TTY.
    {
        var in_pipe = try PipePair.init();
        defer in_pipe.deinit();
        var host = try HostPty.open();
        defer host.deinit();
        var session = TerminalSession.init(.{ .stdin_fd = in_pipe.fds[0], .stdout_fd = host.slave });
        try std.testing.expectError(error.NotATty, session.enter(allocator, "perithek"));
        var buf: [1024]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host.readMaster(&buf));
    }

    // stdin TTY, stdout non-TTY.
    {
        var host = try HostPty.open();
        defer host.deinit();
        var out_pipe = try PipePair.init();
        defer out_pipe.deinit();
        var session = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = out_pipe.fds[1] });
        try std.testing.expectError(error.NotATty, session.enter(allocator, "perithek"));
        var buf: [1024]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), (try out_pipe.readAll(&buf)).len);
        try expectSameTermios(try host.termiosNow(), try host.termiosNow());
    }
}

test "TRM-CLI-001.I2 SignalGuard catches SIGINT SIGTERM SIGHUP via self-pipe and restores prior handlers" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    const signals = [_]std.posix.SIG{ .INT, .TERM, .HUP };
    var before: [3]std.posix.Sigaction = undefined;
    for (signals, 0..) |sig, i| {
        try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(sig, null, &before[i]));
    }

    var guard = try SignalGuard.init();
    defer guard.deinit();
    const saved_read_fd = guard.readFd();

    var installed: [3]std.posix.Sigaction = undefined;
    for (signals, 0..) |sig, i| {
        try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(sig, null, &installed[i]));
        try std.testing.expect(installed[i].handler.handler != null);
        try std.testing.expect(installed[i].handler.handler != before[i].handler.handler);
    }

    const expected_codes = [_]u8{ 130, 143, 129 };
    for (signals, 0..) |sig, i| {
        try std.testing.expectEqual(@as(c_int, 0), std.c.kill(std.c.getpid(), sig));
        var received: ?std.posix.SIG = null;
        var attempts: usize = 0;
        while (attempts < 100 and received == null) : (attempts += 1) {
            var fds = [_]std.posix.pollfd{.{ .fd = guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 }};
            _ = std.posix.poll(&fds, 100) catch 0;
            received = guard.pendingSignal();
        }
        try std.testing.expectEqual(sig, received.?);
        const number: u32 = @backingInt(received.?);
        try std.testing.expectEqual(expected_codes[i], @as(u8, @intCast(128 + number)));
    }

    // SIGWINCH wakes poll without producing a fatal pending signal.
    try std.testing.expectEqual(@as(c_int, 0), std.c.kill(std.c.getpid(), .WINCH));
    var fds = [_]std.posix.pollfd{.{ .fd = guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 }};
    _ = std.posix.poll(&fds, 200) catch 0;
    try std.testing.expect(guard.pendingSignal() == null);
    try std.testing.expect(guard.takeResizePending());
    try std.testing.expect(!guard.takeResizePending());

    guard.deinit();
    guard.deinit();

    // Prior dispositions restored and self-pipe fds closed (EBADF on fcntl).
    for (signals, 0..) |sig, i| {
        var after: std.posix.Sigaction = undefined;
        try std.testing.expectEqual(@as(c_int, 0), std.c.sigaction(sig, null, &after));
        try std.testing.expect(after.handler.handler == before[i].handler.handler);
    }
    try std.testing.expect(std.c.fcntl(saved_read_fd, std.c.F.GETFL) == -1);
}

// ---------------------------------------------------------------------------
// Full runCli integration tests: S1, I2, E1, I5, I6, CFG-HST-001.I7, TRM-CLI-002
// ---------------------------------------------------------------------------

const TestSpawner = struct {
    mode: enum { cat, printf, fail_openpty, fake_exit_7 } = .cat,
    spawned_flag: std.atomic.Value(bool) = .init(false),
    spawn_count: usize = 0,
    argc: usize = 0,
    argv: [24]FixedStr(512) = @splat(.{}),
    last_pid: std.posix.pid_t = 0,

    fn spawn(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: manager.SpawnRequest) manager.Error!*pty.PtyHandle {
        const self: *TestSpawner = @ptrCast(@alignCast(ctx.?));
        self.spawn_count += 1;
        self.argc = @min(request.argv.len, self.argv.len);
        for (request.argv[0..self.argc], 0..) |item, i| self.argv[i].set(item);
        if (self.mode == .fail_openpty) return error.OpenPtyFailed;
        if (self.mode == .fake_exit_7) {
            self.last_pid = 0;
            const fake_handle = try pty.PtyHandle.initFakeWithSize(allocator, .{ .code = 7 }, request.rows, request.cols);
            self.spawned_flag.store(true, .release);
            return fake_handle;
        }

        const handle = if (self.mode == .printf)
            try pty.PtyHandle.spawn(allocator, .{
                .argv = &.{ "/usr/bin/printf", "S1_NORMAL_EXIT_MARK" },
                .rows = request.rows,
                .cols = request.cols,
            })
        else
            try pty.PtyHandle.spawn(allocator, .{
                .argv = &.{"/usr/bin/cat"},
                .rows = request.rows,
                .cols = request.cols,
            });
        self.last_pid = handle.childPid() orelse 0;
        self.spawned_flag.store(true, .release);
        return handle;
    }

    fn spawner(self: *TestSpawner) manager.Spawner {
        return .{ .ctx = self, .spawnFn = spawn };
    }
};

const TemplatePickerStub = struct {
    calls: usize = 0,
    outcome: TemplatePickerOutcome = .cancelled,

    fn pick(
        ctx: ?*anyopaque,
        _: std.mem.Allocator,
        _: TemplatePickerRequest,
    ) TemplatePickerError!TemplatePickerOutcome {
        const self: *TemplatePickerStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        return self.outcome;
    }

    fn picker(self: *TemplatePickerStub) TemplatePicker {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable = TemplatePicker.VTable{ .pick = pick };
};

const SignalSender = struct {
    signal: std.posix.SIG,
    wait_flag: *const std.atomic.Value(bool),
    master_fd: c_int = -1,
    input_bytes: ?[]const u8 = null,
    delay_ms: u64 = 120,

    fn run(self: *SignalSender) void {
        var waited: u64 = 0;
        while (!self.wait_flag.load(.acquire) and waited < 3000) : (waited += 2) {
            sleepMsLocal(2);
        }
        if (self.input_bytes) |bytes| {
            if (self.master_fd >= 0) writeAllFdBlocking(self.master_fd, bytes);
        }
        sleepMsLocal(self.delay_ms);
        _ = std.c.kill(std.c.getpid(), self.signal);
    }
};

fn dumpPipeNonblocking(fd: c_int, label: []const u8) void {
    var buf: [8192]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = std.posix.poll(&fds, 0) catch break;
        if (ready == 0) break;
        const rc = std.c.read(fd, buf[total..].ptr, buf.len - total);
        if (rc <= 0) break;
        total += @intCast(rc);
    }
    if (total > 0) std.debug.print("[{s} stderr] {s}\n", .{ label, buf[0..total] });
}

fn expectChildAlreadyReaped(pid: std.posix.pid_t) !void {
    if (pid <= 0) return error.TestUnexpectedResult;
    var status: c_int = 0;
    const rc = std.c.waitpid(pid, &status, std.c.W.NOHANG);
    try std.testing.expectEqual(@as(@TypeOf(rc), -1), rc);
    try std.testing.expectEqual(std.posix.E.CHILD, std.posix.errno(rc));
}

test "TRM-IN-001 TRM-CLI-001.S1 enters alternate screen, launches sbx env run with env paths, exits 0" {
    // @integration(TRM-CLI-001.S1#38793af6)
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{ "/cfg/templates/base.yaml", "./sbxenv.yaml" });

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();

    var spawner = TestSpawner{ .mode = .printf };
    const argv = [_][]const u8{ "perithek", "run", "--name", "s1-box", "--", "--resume" };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
        .loop_budget = 4000,
        .poll_timeout_ms = 10,
    }, &argv);

    if (code != 0) dumpPipeNonblocking(err_pipe.fds[0], "S1");
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    try expectChildAlreadyReaped(spawner.last_pid);
    try expectSameTermios(before, try host.termiosNow());

    // Reconstruct spawner argv slice and verify exact sbx env run contract.
    var spawner_slices: [24][]const u8 = undefined;
    for (spawner.argv[0..spawner.argc], 0..) |*item, i| spawner_slices[i] = item.slice();
    const expected_spawn = [_][]const u8{
        "sbx", "env", "run", "--name", "s1-box", "/cfg/templates/base.yaml", "./sbxenv.yaml", "--", "--resume",
    };
    try expectArgvEquals(spawner_slices[0..spawner.argc], &expected_spawn);

    var master_storage: [65536]u8 = undefined;
    var total: usize = 0;
    var spins: usize = 0;
    while (spins < 50) : (spins += 1) {
        total += host.readMaster(master_storage[total..]);
        if (total > 0 and std.mem.indexOf(u8, master_storage[0..total], TerminalSession.title_clear_sequence) != null) break;
        sleepMsLocal(10);
    }
    const out = master_storage[0..total];
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
    const enter_pos = std.mem.indexOf(u8, out, TerminalSession.enter_sequence).?;
    const exit_pos = std.mem.lastIndexOf(u8, out, TerminalSession.exit_sequence) orelse return error.TestUnexpectedResult;
    try std.testing.expect(exit_pos > enter_pos);
    try std.testing.expect(std.mem.indexOf(u8, out, "perithek") != null);
    const clear_pos = std.mem.lastIndexOf(u8, out, TerminalSession.title_clear_sequence).?;
    try std.testing.expect(clear_pos > enter_pos);
}

test "FLD-TPL-001.I1 S3 runCli skips template picker when local sbxenv.yaml exists and launches direct" {
    // @test(FLD-TPL-001.I1#80896148)
    // @integration(FLD-TPL-001.S3#1d77d7f8)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: zig.yaml\n",
    });

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{ "/cfg/templates/zig.yaml", "./sbxenv.yaml" });
    var picker = TemplatePickerStub{ .outcome = .selected };

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();

    var spawner = TestSpawner{ .mode = .printf };
    const argv = [_][]const u8{ "perithek", "run", "--name", "s3-box" };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .template_picker = picker.picker(),
        .spawner = spawner.spawner(),
        .loop_budget = 4000,
        .poll_timeout_ms = 10,
    }, &argv);

    if (code != 0) dumpPipeNonblocking(err_pipe.fds[0], "S3");
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 0), picker.calls);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    try expectChildAlreadyReaped(spawner.last_pid);
    try expectSameTermios(before, try host.termiosNow());

    var spawner_slices: [24][]const u8 = undefined;
    for (spawner.argv[0..spawner.argc], 0..) |*item, i| spawner_slices[i] = item.slice();
    const expected_spawn = [_][]const u8{
        "sbx", "env", "run", "--name", "s3-box", "/cfg/templates/zig.yaml", "./sbxenv.yaml",
    };
    try expectArgvEquals(spawner_slices[0..spawner.argc], &expected_spawn);
}

test "FLD-TPL-001.S4 runCli picker cancel exits 0 with zero writes, zero spawns and restored terminal" {
    // @integration(FLD-TPL-001.S4#04ab428f)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = false };
    var picker = TemplatePickerStub{ .outcome = .cancelled };

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .template_picker = picker.picker(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });

    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), picker.calls);
    try std.testing.expectEqual(@as(usize, 1), store.read_calls);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try expectSameTermios(before, try host.termiosNow());
    var master_buf: [1024]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expectEqual(@as(usize, 0), err_text.len);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "TRM-CLI-001.I2 runCli handles SIGINT/SIGTERM/SIGHUP with teardown, roundtrip I/O, and 128+sig exit" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    const allocator = std.testing.allocator;
    const cases = [_]struct { sig: std.posix.SIG, code: u8, send_input: bool }{
        .{ .sig = .INT, .code = 130, .send_input = true },
        .{ .sig = .TERM, .code = 143, .send_input = false },
        .{ .sig = .HUP, .code = 129, .send_input = false },
    };

    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setName("named-sbx");
        store.setEnvPaths(&.{"./sbxenv.yaml"});

        var host = try HostPty.open();
        defer host.deinit();
        const before = try host.termiosNow();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        var spawner = TestSpawner{ .mode = .cat };
        var sender = SignalSender{
            .signal = case.sig,
            .wait_flag = &spawner.spawned_flag,
            .master_fd = host.master,
            .input_bytes = if (case.send_input) "roundtrip-marker-42\n" else null,
            .delay_ms = 150,
        };
        const thread = try std.Thread.spawn(.{}, SignalSender.run, .{&sender});
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .spawner = spawner.spawner(),
            .loop_budget = 6000,
            .poll_timeout_ms = 10,
        }, &.{ "perithek", "run" });
        thread.join();

        if (code != case.code) dumpPipeNonblocking(err_pipe.fds[0], "SIGNAL");
        try std.testing.expectEqual(case.code, code);
        try expectChildAlreadyReaped(spawner.last_pid);
        try expectSameTermios(before, try host.termiosNow());

        // Merged sbxenv provides name -> --name omitted when CLI --name absent (I5).
        var sp_slices: [24][]const u8 = undefined;
        for (spawner.argv[0..spawner.argc], 0..) |*item, i| sp_slices[i] = item.slice();
        try std.testing.expectEqual(@as(usize, 0), countToken(sp_slices[0..spawner.argc], "--name"));

        var master_storage: [65536]u8 = undefined;
        var total: usize = 0;
        var spins: usize = 0;
        while (spins < 50) : (spins += 1) {
            total += host.readMaster(master_storage[total..]);
            if (total > 0 and std.mem.indexOf(u8, master_storage[0..total], TerminalSession.exit_sequence) != null) break;
            sleepMsLocal(10);
        }
        const out = master_storage[0..total];
        try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
        try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.exit_sequence) != null);
        try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.title_clear_sequence) != null);
        if (case.send_input) {
            try std.testing.expect(std.mem.indexOf(u8, out, "roundtrip-marker-42") != null);
        }
    }
}

test "TRM-CLI-001.E1 interactive launch with non-TTY stdin or stdout exits non-zero with zero escapes" {
    // @test(TRM-CLI-001.E1#ec1c2f04)
    const allocator = std.testing.allocator;

    // Case 1: stdin pipe, stdout TTY -> stdout PTY gets zero bytes.
    {
        var in_pipe = try PipePair.init();
        defer in_pipe.deinit();
        var host = try HostPty.open();
        defer host.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();
        var store = FakeEnvStore{ .local_exists = true };
        var spawner = TestSpawner{};

        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = in_pipe.fds[0], .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
            .env_store = store.asStore(),
            .spawner = spawner.spawner(),
        }, &.{ "perithek", "run" });
        try std.testing.expect(code != 0);
        var master_buf: [2048]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
        var err_buf: [2048]u8 = undefined;
        const err_text = try err_pipe.readAll(&err_buf);
        try std.testing.expect(err_text.len > 0);
        try std.testing.expect(std.mem.indexOf(u8, err_text, "TTY") != null);
        try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
    }

    // Case 2: stdin TTY, stdout pipe -> stdout pipe gets zero escape bytes.
    {
        var host = try HostPty.open();
        defer host.deinit();
        var out_pipe = try PipePair.init();
        defer out_pipe.deinit();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host.slave, .stdout_fd = out_pipe.fds[1], .stderr_fd = err_pipe.fds[1] },
        }, &.{ "perithek", "run", "--agent", "opencode" });
        try std.testing.expect(code != 0);
        var out_buf: [2048]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), (try out_pipe.readAll(&out_buf)).len);
        var err_buf: [2048]u8 = undefined;
        try std.testing.expect((try err_pipe.readAll(&err_buf)).len > 0);
    }
}

test "TRM-CLI-001.E3 runCli invalid sbxenv agent exits non-zero without alternate screen bytes" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("bad/agent");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });
    try std.testing.expect(code != 0);
    var master_buf: [2048]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "--agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "sbxenv.yaml") != null);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
}

test "TRM-PTY-001 startup PTY failure via runCli restores alternate screen and exits non-zero" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();

    var spawner = TestSpawner{ .mode = .fail_openpty };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });

    try std.testing.expect(code != 0);
    try expectSameTermios(before, try host.termiosNow());
    var master_storage: [32768]u8 = undefined;
    const n = host.readMaster(&master_storage);
    const out = master_storage[0..n];
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.exit_sequence) != null);
    var err_buf: [4096]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(err_text.len > 0);
}

var test_config_load_calls: usize = 0;

fn countingConfigLoader(
    io: std.Io,
    allocator: std.mem.Allocator,
    env: config.config.Env,
) config.config.Error!config.HostConfig {
    test_config_load_calls += 1;
    return config.config.load(io, allocator, env);
}

test "TRM-CLI-001.I1 and CFG-HST-001.I7 non-wrapper dispatch bypasses config; init wrappers reads only host config" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    // @test(TRM-CLI-001.I7#202fadd4)
    // @test(CFG-HST-001.I7#707625c5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Malformed config on disk that MUST never be read for non-wrapper commands.
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const xdg_abs = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root_buf[0..root_n]});
    defer allocator.free(xdg_abs);
    try tmp.dir.createDirPath(std.testing.io, "xdg/perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "xdg/perithek/config.json",
        .data = "{\"host_shortcut\":\"Alt+H\",\"bad_unknown\":1}",
    });

    const Case = struct { argv: []const []const u8, exit_code: u8, config_loads: usize };
    const cases = [_]Case{
        .{ .argv = &.{ "perithek", "--help" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "-h" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "--version" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "run", "--help" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "run", "-h" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init", "bash", "--no-wrappers" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init", "zsh", "--no-wrappers" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init", "fish", "--no-wrappers" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "bash" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "zsh" }, .exit_code = 0, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "fish" }, .exit_code = 0, .config_loads = 0 },
        // Invalid shell invocations still dispatch before config/sbxenv load and exit 2.
        .{ .argv = &.{ "perithek", "init", "powershell" }, .exit_code = 2, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "completion", "tcsh" }, .exit_code = 2, .config_loads = 0 },
        .{ .argv = &.{ "perithek", "init" }, .exit_code = 2, .config_loads = 0 },
        // init with wrappers reads only host config (malformed config fails non-zero).
        .{ .argv = &.{ "perithek", "init", "bash" }, .exit_code = 1, .config_loads = 1 },
        .{ .argv = &.{ "perithek", "init", "zsh" }, .exit_code = 1, .config_loads = 1 },
        .{ .argv = &.{ "perithek", "init", "fish" }, .exit_code = 1, .config_loads = 1 },
    };

    for (cases) |case| {
        test_config_load_calls = 0;
        var store = FakeEnvStore{ .local_exists = true, .fail_read = error.ReadFailed, .fail_write = error.WriteFailed };
        var fake_backend = FakeListBackend{};
        var cap = try RunCapture.init();
        defer cap.deinit();

        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env = .{ .xdg_config_home = xdg_abs, .home = "" },
            .version = "9.8.7-test",
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .config_loader = countingConfigLoader,
        }, case.argv);

        try std.testing.expectEqual(case.exit_code, code);
        try std.testing.expectEqual(case.config_loads, test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

        if (case.exit_code == 0) {
            try std.testing.expect(cap.out.len > 0);
            try std.testing.expectEqual(@as(usize, 0), cap.err.len);
            if (case.argv[1][0] == '-') {
                if (std.mem.eql(u8, case.argv[1], "--version")) {
                    try std.testing.expect(std.mem.indexOf(u8, cap.out, "9.8.7-test") != null);
                } else {
                    try std.testing.expectEqualStrings(help_text, cap.out);
                }
            } else if (std.mem.eql(u8, case.argv[1], "init")) {
                const shell = shell_init.parseShell(case.argv[2]).?;
                try std.testing.expectEqualStrings(shell_init.initScript(shell, false), cap.out);
            } else if (std.mem.eql(u8, case.argv[1], "completion")) {
                try std.testing.expectEqualStrings(shell_init.completionScript(shell_init.parseShell(case.argv[2]).?), cap.out);
            } else if (std.mem.eql(u8, case.argv[1], "run")) {
                try std.testing.expectEqualStrings(help_text, cap.out);
            }
        } else {
            try std.testing.expectEqual(@as(usize, 0), cap.out.len);
            try std.testing.expect(cap.err.len > 0);
        }
    }
}

test "CFG-HST-001.E1 malformed host config fails before terminal init for interactive launch" {
    // @test(CFG-HST-001.E1#ea4f0369)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "xdg/perithek");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const xdg_abs = try std.fmt.allocPrint(allocator, "{s}/xdg", .{root_buf[0..root_n]});
    defer allocator.free(xdg_abs);

    const bad_configs = [_][]const u8{
        "{\"bell_alert\":",
        "{\"theme\":\"bogus-theme\"}",
    };
    for (bad_configs) |bad_json| {
        try tmp.dir.writeFile(std.testing.io, .{
            .sub_path = "xdg/perithek/config.json",
            .data = bad_json,
        });
        var store = FakeEnvStore{ .local_exists = true };
        var host = try HostPty.open();
        defer host.deinit();
        const before = try host.termiosNow();
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();
        var spawner = TestSpawner{};

        test_config_load_calls = 0;
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
            .env = .{ .xdg_config_home = xdg_abs, .home = "" },
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .spawner = spawner.spawner(),
            .config_loader = countingConfigLoader,
        }, &.{ "perithek", "run" });

        try std.testing.expect(code != 0);
        try std.testing.expectEqual(@as(usize, 1), test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
        try expectSameTermios(before, try host.termiosNow());
        var master_buf: [1024]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
        var err_buf: [2048]u8 = undefined;
        const err_text = try err_pipe.readAll(&err_buf);
        try std.testing.expect(err_text.len > 0);
    }
}

test "TRM-CLI-002.E1 runCli rejects bad shell args with exit 2, stderr usage/shells, and empty stdout" {
    // @test(TRM-CLI-002.E1#e6f1d032)
    // @test(TRM-CLI-002.I1#911f0a8e)
    const allocator = std.testing.allocator;
    const bad_cases = [_][]const []const u8{
        &.{ "perithek", "init" },
        &.{ "perithek", "init", "powershell" },
        &.{ "perithek", "init", "sh" },
        &.{ "perithek", "init", "BASH" },
        &.{ "perithek", "init", "" },
        &.{ "perithek", "init", "--no-wrappers", "bash" },
        &.{ "perithek", "init", "bash", "extra" },
        &.{ "perithek", "init", "bash", "-x" },
        &.{ "perithek", "init", "bash", "--no-wrappers", "--no-wrappers" },
        &.{ "perithek", "completion" },
        &.{ "perithek", "completion", "tcsh" },
        &.{ "perithek", "completion", "zsh", "--no-wrappers" },
        &.{ "perithek", "completion", "fish", "extra" },
    };
    for (bad_cases) |argv| {
        test_config_load_calls = 0;
        var store = FakeEnvStore{};
        var fake_backend = FakeListBackend{};
        var cap = try RunCapture.init();
        defer cap.deinit();
        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env_store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .config_loader = countingConfigLoader,
        }, argv);

        try std.testing.expectEqual(@as(u8, 2), code);
        try std.testing.expectEqual(@as(usize, 0), cap.out.len);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "Usage") != null);
        for ([_][]const u8{ "bash", "zsh", "fish" }) |sh| {
            try std.testing.expect(std.mem.indexOf(u8, cap.err, sh) != null);
        }
        try std.testing.expectEqual(@as(usize, 0), test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    }
}

test "TRM-CLI-002.I5 and S1/S2/S3 runCli emits init/completion without TTY, sbx, config, or disk touches" {
    // @test(TRM-CLI-002.I5#c54f2008)
    // @test(TRM-CLI-002.I4#892377dc)
    // @test(TRM-CLI-002.I3#e74adfae)
    // @integration(TRM-CLI-002.S2#7af00eca)
    // @integration(TRM-CLI-002.S1#85c82d26)
    // @integration(TRM-CLI-002.S3#f343c4f5)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const commands = [_][]const []const u8{
        &.{ "perithek", "init", "bash" },
        &.{ "perithek", "init", "bash", "--no-wrappers" },
        &.{ "perithek", "init", "zsh" },
        &.{ "perithek", "init", "zsh", "--no-wrappers" },
        &.{ "perithek", "init", "fish" },
        &.{ "perithek", "init", "fish", "--no-wrappers" },
        &.{ "perithek", "completion", "bash" },
        &.{ "perithek", "completion", "zsh" },
        &.{ "perithek", "completion", "fish" },
    };
    for (commands) |argv| {
        test_config_load_calls = 0;
        var store = FakeEnvStore{};
        var fake_backend = FakeListBackend{};
        var cap = try RunCapture.init();
        defer cap.deinit();

        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env = .{ .xdg_config_home = "xdg_never_created", .home = "home_never_created" },
            .base_dir = tmp.dir,
            .env_store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .config_loader = countingConfigLoader,
        }, argv);

        const is_init_wrappers = std.mem.eql(u8, argv[1], "init") and argv.len == 3;
        try std.testing.expectEqual(@as(u8, 0), code);
        try std.testing.expectEqual(@as(usize, 0), cap.err.len);
        try std.testing.expectEqual(@as(usize, if (is_init_wrappers) 1 else 0), test_config_load_calls);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
        try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);

        const shell = shell_init.parseShell(argv[2]).?;
        if (std.mem.eql(u8, argv[1], "completion") or (argv.len == 4 and std.mem.eql(u8, argv[3], "--no-wrappers"))) {
            try std.testing.expectEqualStrings(shell_init.completionScript(shell), cap.out);
        } else {
            const expected_init = try shell_init.initScriptAlloc(allocator, shell, true, &config.config.default_agents);
            defer allocator.free(expected_init);
            try std.testing.expectEqualStrings(expected_init, cap.out);
        }
    }

    // Zero disk files or directories touched in tmp.dir or config paths.
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "xdg_never_created", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
    var count_entries: usize = 0;
    var dir_it = tmp.dir.iterate();
    while (try dir_it.next(std.testing.io)) |_| count_entries += 1;
    try std.testing.expectEqual(@as(usize, 0), count_entries);
}

// ---------------------------------------------------------------------------
// Allocation-failure safety (checkAllAllocationFailures) tests
// ---------------------------------------------------------------------------

test "TRM-CLI-001 allocating parser, folder resolver, and preparer free memory on all OOM paths" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    // @test(TRM-CLI-001.I6#da9e4326)
    const Oom = struct {
        fn parseFn(allocator: std.mem.Allocator) !void {
            var p = try parse(allocator, &.{ "run", "--agent", "claude", "dirA", "--name", "box", "dirB", "dirC", "--", "--resume", "--model", "x" });
            defer p.deinit(allocator);
        }

        fn resolveFn(allocator: std.mem.Allocator, io: std.Io, base_dir: std.Io.Dir, specs: []const FolderSpec, primary: []const u8) !void {
            var r = try resolveFolderMounts(allocator, io, base_dir, specs, primary, null);
            defer r.deinit(allocator);
        }

        fn enterSessionFn(allocator: std.mem.Allocator) !void {
            var host = try HostPty.open();
            defer host.deinit();
            var s = TerminalSession.init(.{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = 2 });
            try s.enter(allocator, "perithek · opencode — claude sandbox window title");
            s.deinit();
        }

        fn prepMergeFn(
            allocator: std.mem.Allocator,
            io: std.Io,
            base_dir: std.Io.Dir,
            folders: []const []const u8,
            create_mode: bool,
        ) !void {
            var local_store = FakeEnvStore{
                .local_exists = !create_mode,
                .write_sets_name = true,
            };
            local_store.setAgent("claude");
            if (!create_mode) local_store.setEnvPaths(&.{"./sbxenv.yaml"});
            var local_backend = FakeListBackend{ .ls_json = null };
            var plan = try prepareEnvironment(allocator, .{
                .io = io,
                .base_dir = base_dir,
                .command = .{ .agent = "claude", .folders = folders, .agent_args = &.{"--resume"} },
                .workdir_basename = "work",
                .store = local_store.asStore(),
                .backend = local_backend.asBackend(),
            });
            defer plan.deinit(allocator);
        }
    };

    try std.testing.checkAllAllocationFailures(std.testing.allocator, Oom.parseFn, .{});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Oom.enterSessionFn, .{});

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "work", "m0", "m1", "m2" }) |sub| {
        try tmp.dir.createDirPath(std.testing.io, sub);
    }
    var work_dir = try tmp.dir.openDir(std.testing.io, "work", .{});
    defer work_dir.close(std.testing.io);

    const allocator = std.testing.allocator;
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const p0 = try std.fmt.allocPrint(allocator, "{s}/m0", .{root_buf[0..root_n]});
    defer allocator.free(p0);
    const p1 = try std.fmt.allocPrint(allocator, "{s}/m1", .{root_buf[0..root_n]});
    defer allocator.free(p1);
    const p2_path = try std.fmt.allocPrint(allocator, "{s}/m2", .{root_buf[0..root_n]});
    defer allocator.free(p2_path);
    const p2_arg = try std.fmt.allocPrint(allocator, "{s}:ro", .{p2_path});
    defer allocator.free(p2_arg);
    const specs = [_]FolderSpec{
        .{ .host = p0 },
        .{ .host = p1, .target = "/mnt/one" },
        .{ .host = p2_path, .read_only = true },
    };
    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Oom.resolveFn,
        .{ std.testing.io, work_dir, &specs, p0 },
    );

    const folders = [_][]const u8{ p0, p1, p2_arg };
    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Oom.prepMergeFn,
        .{ std.testing.io, work_dir, &folders, false },
    );

    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        Oom.prepMergeFn,
        .{ std.testing.io, work_dir, &[_][]const u8{}, true },
    );
}

test "TRM-CLI-001.I4 prepareEnvironment queries real CliSbxBackend argv [sbx ls --no-input --json]" {
    // @test(TRM-CLI-001.I4#aead4a1d)
    const RunnerCapture = struct {
        calls: usize = 0,
        interactive_seen: bool = true,
        argc: usize = 0,
        argv: [8]FixedStr(64) = @splat(.{}),
        exit_code: u8 = 0,
        stdout_text: []const u8 = "[]",
        stderr_text: []const u8 = "daemon not running",

        fn runFn(
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            _: std.Io,
            request: sandbox.cli_adapter.RunRequest,
        ) sandbox.cli_adapter.RawResult {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            self.interactive_seen = request.interactive;
            self.argc = @min(request.argv.len, self.argv.len);
            for (request.argv[0..self.argc], 0..) |item, i| self.argv[i].set(item);
            return .{
                .exit_code = self.exit_code,
                .stdout = if (self.exit_code == 0) (allocator.dupe(u8, self.stdout_text) catch null) else null,
                .stderr = if (self.stderr_text.len > 0) (allocator.dupe(u8, self.stderr_text) catch null) else null,
            };
        }
    };

    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra_dir");

    // Absent sandbox: adapter returns [], prepare merges folders, argv is exact sbx ls --no-input --json.
    var cap_ok = RunnerCapture{};
    var cli_ok = sandbox.cli_adapter.CliSbxBackend.init(std.testing.io, .{
        .runner = .{ .ctx = &cap_ok, .runFn = RunnerCapture.runFn },
    });
    var store_ok = FakeEnvStore{ .local_exists = true };
    store_ok.setAgent("claude");
    store_ok.setEnvPaths(&.{"./sbxenv.yaml"});
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .folders = &.{"./extra_dir"} },
        .workdir_basename = "proj",
        .store = store_ok.asStore(),
        .backend = cli_ok.asBackend(),
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), cap_ok.calls);
    try std.testing.expect(!cap_ok.interactive_seen);
    var got: [8][]const u8 = undefined;
    for (cap_ok.argv[0..cap_ok.argc], 0..) |*a, i| got[i] = a.slice();
    try expectArgvEquals(got[0..cap_ok.argc], &.{ "sbx", "ls", "--no-input", "--json" });
    try std.testing.expectEqual(@as(usize, 1), store_ok.write_calls);

    // Sandboxd unreachable through real adapter: non-zero exit maps to non-zero failure and zero writes.
    var cap_err = RunnerCapture{ .exit_code = 1, .stderr_text = "sandboxd unreachable\x1b[31m!" };
    var cli_err = sandbox.cli_adapter.CliSbxBackend.init(std.testing.io, .{
        .runner = .{ .ctx = &cap_err, .runFn = RunnerCapture.runFn },
    });
    var store_err = FakeEnvStore{ .local_exists = true };
    store_err.setAgent("claude");
    store_err.setEnvPaths(&.{"./sbxenv.yaml"});
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    try std.testing.expectError(error.SandboxCheckFailed, prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "claude", .folders = &.{"./extra_dir"} },
        .workdir_basename = "proj",
        .store = store_err.asStore(),
        .backend = cli_err.asBackend(),
        .stderr_fd = err_pipe.fds[1],
    }));
    try std.testing.expectEqual(@as(usize, 0), store_err.write_calls);
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "sandboxd unreachable") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "\x1b") == null);
}

test "TRM-IN-001 TRM-CLI-001.S2 full runCli persists /data:ro mapping without '.' and launches expected argv" {
    // @integration(TRM-CLI-001.S2#64d3b426)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "data");

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const data_real = try std.fmt.allocPrint(allocator, "{s}/data", .{root_buf[0..root_n]});
    defer allocator.free(data_real);
    const data_ro_arg = try std.fmt.allocPrint(allocator, "{s}:ro", .{data_real});
    defer allocator.free(data_ro_arg);

    var trace = TestTrace{};
    var store = FakeEnvStore{ .local_exists = true, .trace = &trace };
    store.setAgent("opencode");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var fake_backend = FakeListBackend{ .ls_json = "[]", .trace = &trace };

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{ .mode = .printf };

    const argv = [_][]const u8{
        "perithek", "run", "--agent", "opencode", "--name", "dev-box", ".", data_ro_arg, "--", "--model", "sonnet",
    };
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .spawner = spawner.spawner(),
        .loop_budget = 4000,
        .poll_timeout_ms = 10,
    }, &argv);

    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), store.write_calls);
    try std.testing.expectEqual(@as(usize, 1), store.stored_mounts_len);
    try std.testing.expectEqualStrings(data_real, store.stored_mounts[0].path.slice());
    try std.testing.expect(store.stored_mounts[0].read_only);
    try std.testing.expect(trace.firstIndex(.list_sandboxes).? < trace.firstIndex(.store_write).?);

    var got: [24][]const u8 = undefined;
    for (spawner.argv[0..spawner.argc], 0..) |*a, i| got[i] = a.slice();
    try expectArgvEquals(got[0..spawner.argc], &.{
        "sbx", "env", "run", "--name", "dev-box", "./sbxenv.yaml", "--", "--model", "sonnet",
    });
}

test "TRM-CLI-001.I2 full runCli propagates non-zero normal agent exit code and restores terminal" {
    // @test(TRM-CLI-001.I2#a1fe7bf3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    const before = try host.termiosNow();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{ .mode = .fake_exit_7 };

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
        .loop_budget = 500,
        .poll_timeout_ms = 5,
    }, &.{ "perithek", "run" });

    try std.testing.expectEqual(@as(u8, 7), code);
    try std.testing.expectEqual(@as(usize, 1), spawner.spawn_count);
    try expectSameTermios(before, try host.termiosNow());
    var master_storage: [32768]u8 = undefined;
    const n = host.readMaster(&master_storage);
    const out = master_storage[0..n];
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.enter_sequence) != null);
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.exit_sequence) != null);
    try std.testing.expect(std.mem.indexOf(u8, out, TerminalSession.title_clear_sequence) != null);
}

test "TRM-IN-001 TRM-CLI-001.E3 full runCli present-sandbox folder mismatch prints Folders dialog hint" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "extra");

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var fake_backend = FakeListBackend{
        .ls_json = "[{\"name\":\"present-box\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":null,\"ports\":null}]",
    };

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fake_backend.asBackend(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run", "--name", "present-box", "./extra" });

    try std.testing.expectEqual(@as(u8, 1), code);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    var master_buf: [1024]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [2048]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Folders dialog") != null);
}

// ---------------------------------------------------------------------------
// SL-03 tests: open-ended agents, run syntax, overlays, init config loading
// ---------------------------------------------------------------------------

test "TRM-CLI-001.I1 validateAgentName accepts open-ended bare identifiers" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const valid = [_][]const u8{
        "claude", "opencode", "vibe",         "pi", "codex", "gemini-2.5", "a", "Z",
        "0",      "9agent",   "my-agent_1.2",
    };
    for (valid) |name| try std.testing.expect(validateAgentName(name));

    var max_buf: [63]u8 = @splat('a');
    max_buf[0] = '9';
    try std.testing.expect(validateAgentName(max_buf[0..]));
    var too_long: [64]u8 = @splat('a');
    try std.testing.expect(!validateAgentName(too_long[0..]));

    const invalid = [_][]const u8{
        "",            "-claude",   ".claude",   "_claude",
        "has space",   "a/b",       "a:b",       "a;b",
        "a$b",         "a'b",       "a\"b",      "a\\b",
        "caf\xc3\xa9", "bad\nname", "bad\tname", "bad\x1bname",
        "bad\x00name",
    };
    for (invalid) |name| try std.testing.expect(!validateAgentName(name));
}

test "TRM-CLI-001.I1 property: validateAgentName matches open-ended bare identifier grammar" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const alphabet = "abzAZ09._- /:;$\"'\\\x00\x1b\xc3\xa9\n\t";
            var buf: [80]u8 = undefined;
            const n = rng.intRangeAtMost(usize, 0, 70);
            for (0..n) |i| buf[i] = alphabet[rng.uintLessThan(usize, alphabet.len)];
            const sample = buf[0..n];
            var expected = sample.len >= 1 and sample.len <= 63;
            if (expected and !std.ascii.isAlphanumeric(sample[0])) expected = false;
            if (expected) {
                for (sample[1..]) |c| {
                    if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == '-')) {
                        expected = false;
                        break;
                    }
                }
            }
            try std.testing.expectEqual(expected, validateAgentName(sample));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TRM-CLI-001.I1 parse run syntax with -a/--agent, --name, folders, and -- args" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    // @test(TRM-CLI-001.I5#83ec6157)
    // @test(TRM-CLI-001.I6#da9e4326)
    const allocator = std.testing.allocator;

    var bare = try parse(allocator, &.{"run"});
    defer bare.deinit(allocator);
    switch (bare.command) {
        .run => |r| {
            try std.testing.expect(r.agent == null);
            try std.testing.expect(r.cli_name == null);
            try std.testing.expectEqual(@as(usize, 0), r.folders.len);
            try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
        },
        else => return error.TestUnexpectedResult,
    }

    var short = try parse(allocator, &.{ "run", "-a", "vibe" });
    defer short.deinit(allocator);
    switch (short.command) {
        .run => |r| try std.testing.expectEqualStrings("vibe", r.agent.?),
        else => return error.TestUnexpectedResult,
    }

    var full = try parse(allocator, &.{ "run", "--agent", "gemini-2.5", "--name", "dev-box", ".", "/data:ro", "--", "--model", "sonnet", "--resume" });
    defer full.deinit(allocator);
    switch (full.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("gemini-2.5", r.agent.?);
            try std.testing.expectEqualStrings("dev-box", r.cli_name.?);
            try expectArgvEquals(r.folders, &.{ ".", "/data:ro" });
            try expectArgvEquals(r.agent_args, &.{ "--model", "sonnet", "--resume" });
        },
        else => return error.TestUnexpectedResult,
    }

    var trailing = try parse(allocator, &.{ "run", "--agent", "pi", "--" });
    defer trailing.deinit(allocator);
    switch (trailing.command) {
        .run => |r| {
            try std.testing.expectEqualStrings("pi", r.agent.?);
            try std.testing.expectEqual(@as(usize, 0), r.agent_args.len);
        },
        else => return error.TestUnexpectedResult,
    }

    var help = try parse(allocator, &.{ "run", "--agent", "vibe", "--help" });
    defer help.deinit(allocator);
    try std.testing.expect(help.command == .help);

    var passthrough_help = try parse(allocator, &.{ "run", "--agent", "vibe", "--", "--help" });
    defer passthrough_help.deinit(allocator);
    switch (passthrough_help.command) {
        .run => |r| try expectArgvEquals(r.agent_args, &.{"--help"}),
        else => return error.TestUnexpectedResult,
    }
}

test "TRM-CLI-001.E2 parse and runCli reject old top-level agents and bad -a/--agent with exit 2" {
    // @test(TRM-CLI-001.E2#9cf8712b)
    // @test(TRM-CLI-001.I1#6a3c97dd)
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"claude"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"opencode"}));
    try std.testing.expectError(error.UnknownCommand, parse(allocator, &.{"vibe"}));
    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{}));
    try std.testing.expectError(error.MissingCommand, parse(allocator, &.{"--"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{"--bogus"}));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "-x" }));
    try std.testing.expectError(error.UnknownFlag, parse(allocator, &.{ "run", "--force" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name" }));
    try std.testing.expectError(error.MissingNameValue, parse(allocator, &.{ "run", "--name", "--" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "-a" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "--" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "-a", "-claude" }));
    try std.testing.expectError(error.MissingAgentValue, parse(allocator, &.{ "run", "--agent", "" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "--agent", "bad name" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "-a", "bad/slash" }));
    try std.testing.expectError(error.InvalidAgentName, parse(allocator, &.{ "run", "-a", "a:b" }));

    const e2_cases = [_][]const []const u8{
        &.{"perithek"},
        &.{ "perithek", "claude" },
        &.{ "perithek", "opencode" },
        &.{ "perithek", "unknown-agent" },
        &.{ "perithek", "--bogus" },
        &.{ "perithek", "run", "--force" },
        &.{ "perithek", "run", "--agent" },
        &.{ "perithek", "run", "-a" },
        &.{ "perithek", "run", "--agent", "-bad" },
        &.{ "perithek", "run", "--agent", "bad name" },
        &.{ "perithek", "run", "-a", "bad/slash" },
        &.{ "perithek", "run", "--name" },
        &.{ "perithek", "run", "--name", "--" },
    };
    for (e2_cases) |argv| {
        var store = FakeEnvStore{};
        var cap = try RunCapture.init();
        defer cap.deinit();
        const code = cap.run(allocator, .{
            .io = std.testing.io,
            .env_store = store.asStore(),
        }, argv);
        try std.testing.expectEqual(@as(u8, 2), code);
        try std.testing.expectEqual(@as(usize, 0), cap.out.len);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "Usage") != null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "run") != null);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "--agent") != null);
        try std.testing.expectEqual(@as(usize, 0), store.read_calls);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    }
}

test "TRM-CLI-001.I7 and S3 CLI agent differing from sbxenv writes 0600 overlay last and cleans up" {
    // @test(TRM-CLI-001.I7#202fadd4)
    // @integration(TRM-CLI-001.S3#8e558ee6)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n",
    });
    const sentinel = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(sentinel);

    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("box-name");
    store.setEnvPaths(&.{local_path});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .local_path = local_path,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .temp_dir = temp_dir,
    });

    try std.testing.expectEqualStrings("opencode", plan.resolved_agent);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    try std.testing.expectEqual(@as(usize, 2), plan.snapshot.env_paths.len);
    try std.testing.expectEqualStrings(local_path, plan.snapshot.env_paths[0]);
    const overlay_path = plan.overlay_path.?;
    try std.testing.expectEqualStrings(overlay_path, plan.snapshot.env_paths[1]);
    try std.testing.expect(std.mem.startsWith(u8, overlay_path, temp_dir));

    const overlay_bytes = try tmp.dir.readFileAlloc(std.testing.io, overlay_path, allocator, .limited(65536));
    defer allocator.free(overlay_bytes);
    try std.testing.expectEqualStrings("schemaVersion: \"1\"\nagent: \"opencode\"\n", overlay_bytes);
    const st = try tmp.dir.statFile(std.testing.io, overlay_path, .{});
    try std.testing.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);

    // Local sbxenv.yaml is untouched.
    const local_after = try tmp.dir.readFileAlloc(std.testing.io, local_path, allocator, .limited(65536));
    defer allocator.free(local_after);
    try std.testing.expectEqualStrings(sentinel, local_after);

    // managerContext consumes resolved_agent.
    const mctx = plan.managerContext(.{ .agent = "opencode" }, "proj", "bash");
    try std.testing.expectEqualStrings("opencode", mctx.agent);
    try std.testing.expectEqual(@as(usize, 2), mctx.env_paths.len);

    const overlay_dup = try allocator.dupe(u8, overlay_path);
    defer allocator.free(overlay_dup);
    plan.deinit(allocator);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, overlay_dup, .{}));
}

test "TRM-CLI-001.I1 and I7 overlay double-quotes YAML-special agent names" {
    // @test(TRM-CLI-001.I1#6a3c97dd)
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);

    const special_names = [_][]const u8{ "true", "null", "123" };
    for (special_names) |name| {
        var store = FakeEnvStore{ .local_exists = true };
        store.setAgent("claude");
        store.setEnvPaths(&.{local_path});

        var plan = try prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .local_path = local_path,
            .command = .{ .agent = name },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .temp_dir = temp_dir,
        });
        defer plan.deinit(allocator);
        try std.testing.expect(plan.overlay_path != null);
        const overlay_path = plan.overlay_path.?;
        const overlay_bytes = try tmp.dir.readFileAlloc(std.testing.io, overlay_path, allocator, .limited(65536));
        defer allocator.free(overlay_bytes);
        const expected = try std.fmt.allocPrint(
            allocator,
            "schemaVersion: \"1\"\nagent: \"{s}\"\n",
            .{name},
        );
        defer allocator.free(expected);
        try std.testing.expectEqualStrings(expected, overlay_bytes);
    }
}

test "TRM-CLI-001.I7 initializing absent sbxenv.yaml with --agent does not create overlay" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "tmp_overlays");
    try tmp.dir.createDirPath(std.testing.io, "extra");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/tmp_overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);
    const extra_abs = try std.fmt.allocPrint(allocator, "{s}/extra", .{root_buf[0..root_n]});
    defer allocator.free(extra_abs);

    const Case = struct {
        folders: []const []const u8,
        expect_mounts: usize,
    };
    const cases = [_]Case{
        .{ .folders = &.{}, .expect_mounts = 0 },
        .{ .folders = &.{extra_abs}, .expect_mounts = 1 },
    };
    for (cases) |case| {
        var store = FakeEnvStore{ .local_exists = false };
        var fake_backend = FakeListBackend{ .ls_json = "[]" };
        var plan = try prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .local_path = local_path,
            .command = .{ .agent = "vibe", .folders = case.folders },
            .workdir_basename = "proj",
            .store = store.asStore(),
            .backend = fake_backend.asBackend(),
            .temp_dir = temp_dir,
        });
        defer plan.deinit(allocator);

        try std.testing.expectEqual(@as(usize, 1), store.write_calls);
        try std.testing.expect(store.local_exists);
        try std.testing.expectEqual(case.expect_mounts, store.stored_mounts_len);
        try std.testing.expectEqualStrings("vibe", plan.resolved_agent);
        try std.testing.expectEqualStrings("vibe", plan.snapshot.agent.?);
        try std.testing.expect(plan.overlay_path == null);
        try std.testing.expectEqual(@as(usize, 1), plan.snapshot.env_paths.len);
        try std.testing.expectEqualStrings(local_path, plan.snapshot.env_paths[0]);
    }
}

test "TRM-CLI-001.I7 malformed or root TMPDIR falls back to /tmp and overlay cleans up" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    const malformed = [_][]const u8{
        "",    "relative/tmp", ".",           "/",
        "///", "/tmp\x00bad",  "/tmp\x1bbad", "-tmp",
    };
    for (malformed) |bad| {
        var map = try std.testing.environ.createMap(allocator);
        defer map.deinit();
        try map.put("TMPDIR", bad);
        try std.testing.expectEqualStrings("/tmp", resolveOverlayTempDir(null, &map));
    }

    var valid_map = try std.testing.environ.createMap(allocator);
    defer valid_map.deinit();
    try valid_map.put("TMPDIR", "/var/tmp/");
    try std.testing.expectEqualStrings("/var/tmp", resolveOverlayTempDir(null, &valid_map));
    try std.testing.expectEqualStrings("/custom", resolveOverlayTempDir("/custom/", &valid_map));

    var bad_map = try std.testing.environ.createMap(allocator);
    defer bad_map.deinit();
    try bad_map.put("TMPDIR", "/");
    const temp_dir = resolveOverlayTempDir(null, &bad_map);
    try std.testing.expectEqualStrings("/tmp", temp_dir);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setEnvPaths(&.{"./sbxenv.yaml"});
    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "opencode" },
        .workdir_basename = "proj",
        .store = store.asStore(),
        .temp_dir = temp_dir,
    });
    const overlay_path = plan.overlay_path.?;
    try std.testing.expect(std.mem.startsWith(u8, overlay_path, "/tmp/perithek-agent-"));
    const overlay_dup = try allocator.dupe(u8, overlay_path);
    defer allocator.free(overlay_dup);
    plan.deinit(allocator);
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(std.testing.io, overlay_dup, .{}));
}

test "TRM-CLI-001.I7 overlay skipped when CLI agent matches merged sbxenv.yaml" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("vibe");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{ .agent = "vibe" },
        .workdir_basename = "proj",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings("vibe", plan.resolved_agent);
    try std.testing.expect(plan.overlay_path == null);
    try std.testing.expectEqual(@as(usize, 1), plan.snapshot.env_paths.len);
}

test "TRM-CLI-001.I7 omitted agent resolves from merged sbxenv.yaml" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("pi");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var plan = try prepareEnvironment(allocator, .{
        .io = std.testing.io,
        .base_dir = tmp.dir,
        .command = .{},
        .workdir_basename = "proj",
        .store = store.asStore(),
    });
    defer plan.deinit(allocator);
    try std.testing.expectEqualStrings("pi", plan.resolved_agent);
    try std.testing.expect(plan.overlay_path == null);
}

test "TRM-CLI-001.E3 omitted agent with missing or invalid sbxenv agent fails with diagnostic and no writes" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const Case = struct {
        local_exists: bool,
        agent: ?[]const u8,
    };
    const cases = [_]Case{
        .{ .local_exists = true, .agent = null },
        .{ .local_exists = true, .agent = "bad/agent" },
        .{ .local_exists = true, .agent = "has space" },
        .{ .local_exists = true, .agent = "" },
        .{ .local_exists = false, .agent = null },
        .{ .local_exists = false, .agent = "claude" },
    };
    for (cases) |case| {
        var store = FakeEnvStore{ .local_exists = case.local_exists };
        if (case.agent) |a| store.setAgent(a);
        store.setEnvPaths(&.{"./sbxenv.yaml"});
        var err_pipe = try PipePair.init();
        defer err_pipe.deinit();

        try std.testing.expectError(error.MissingAgent, prepareEnvironment(allocator, .{
            .io = std.testing.io,
            .base_dir = tmp.dir,
            .command = .{},
            .workdir_basename = "proj",
            .store = store.asStore(),
            .stderr_fd = err_pipe.fds[1],
        }));
        var buf: [2048]u8 = undefined;
        const err = try err_pipe.readAll(&buf);
        try std.testing.expect(std.mem.indexOf(u8, err, "--agent") != null);
        try std.testing.expect(std.mem.indexOf(u8, err, "sbxenv.yaml") != null);
        try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    }
}

test "TRM-CLI-001.E3 full runCli missing agent exits non-zero without alternate screen or writes" {
    // @test(TRM-CLI-001.E3#933c7621)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var store = FakeEnvStore{ .local_exists = true };
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var host = try HostPty.open();
    defer host.deinit();
    var err_pipe = try PipePair.init();
    defer err_pipe.deinit();
    var spawner = TestSpawner{};

    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe.fds[1] },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .spawner = spawner.spawner(),
    }, &.{ "perithek", "run" });
    try std.testing.expect(code != 0);
    try std.testing.expectEqual(@as(usize, 0), spawner.spawn_count);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);
    var master_buf: [1024]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), host.readMaster(&master_buf));
    var err_buf: [4096]u8 = undefined;
    const err_text = try err_pipe.readAll(&err_buf);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "--agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "sbxenv.yaml") != null);
}

test "TRM-CLI-001 allocating prepareEnvironment with overlay is OOM-safe and leaves no temp files" {
    // @test(TRM-CLI-001.I7#202fadd4)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "overlays");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\n",
    });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const temp_dir = try std.fmt.allocPrint(allocator, "{s}/overlays", .{root_buf[0..root_n]});
    defer allocator.free(temp_dir);
    const local_path = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local_path);

    const Runner = struct {
        fn run(a: std.mem.Allocator, base: std.Io.Dir, local: []const u8, temp: []const u8) !void {
            var store = FakeEnvStore{ .local_exists = true };
            store.setAgent("claude");
            store.setEnvPaths(&.{local});
            var plan = try prepareEnvironment(a, .{
                .io = std.testing.io,
                .base_dir = base,
                .local_path = local,
                .command = .{ .agent = "opencode" },
                .workdir_basename = "proj",
                .store = store.asStore(),
                .temp_dir = temp,
            });
            defer plan.deinit(a);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{ tmp.dir, local_path, temp_dir });

    var overlays = try tmp.dir.openDir(std.testing.io, "overlays", .{ .iterate = true });
    defer overlays.close(std.testing.io);
    var it = overlays.iterate();
    try std.testing.expect((try it.next(std.testing.io)) == null);
}

test "TRM-CLI-002.I2 and CFG-HST-001.I7 init wrappers loads only config agents; non-wrapper commands touch zero config" {
    // @test(TRM-CLI-002.I2#dd4c08e1)
    // @test(CFG-HST-001.I7#707625c5)
    const allocator = std.testing.allocator;
    const agents = [_][]const u8{ "claude", "vibe" };
    const expected = try shell_init.initScriptAlloc(allocator, .bash, true, &agents);
    defer allocator.free(expected);

    const Loader = struct {
        var calls: usize = 0;
        fn load(
            _: std.Io,
            alloc: std.mem.Allocator,
            env: config.config.Env,
        ) config.config.Error!config.HostConfig {
            calls += 1;
            var cfg = try config.HostConfig.defaults(alloc, env);
            const owned = alloc.alloc([]const u8, 2) catch return error.OutOfMemory;
            var filled: usize = 0;
            errdefer {
                for (owned[0..filled]) |a| alloc.free(a);
                alloc.free(owned);
            }
            for ([_][]const u8{ "claude", "vibe" }, 0..) |name, i| {
                owned[i] = alloc.dupe(u8, name) catch return error.OutOfMemory;
                filled = i + 1;
            }
            for (cfg.agents) |old| alloc.free(old);
            alloc.free(cfg.agents);
            cfg.agents = owned;
            return cfg;
        }
    };

    Loader.calls = 0;
    var store = FakeEnvStore{ .local_exists = true, .fail_read = error.ReadFailed };
    var cap = try RunCapture.init();
    defer cap.deinit();
    const code = cap.run(allocator, .{
        .io = std.testing.io,
        .env_store = store.asStore(),
        .config_loader = Loader.load,
    }, &.{ "perithek", "init", "bash" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), Loader.calls);
    try std.testing.expectEqualStrings(expected, cap.out);
    try std.testing.expectEqual(@as(usize, 0), cap.err.len);
    try std.testing.expectEqual(@as(usize, 0), store.read_calls);
    try std.testing.expectEqual(@as(usize, 0), store.write_calls);

    // init --no-wrappers, completion, help, version never call config_loader.
    const bypass = [_][]const []const u8{
        &.{ "perithek", "--help" },
        &.{ "perithek", "-h" },
        &.{ "perithek", "--version" },
        &.{ "perithek", "completion", "bash" },
        &.{ "perithek", "completion", "zsh" },
        &.{ "perithek", "completion", "fish" },
        &.{ "perithek", "init", "bash", "--no-wrappers" },
        &.{ "perithek", "init", "zsh", "--no-wrappers" },
        &.{ "perithek", "init", "fish", "--no-wrappers" },
    };
    for (bypass) |argv| {
        Loader.calls = 0;
        var s = FakeEnvStore{ .local_exists = true, .fail_read = error.ReadFailed };
        var c = try RunCapture.init();
        defer c.deinit();
        const rc = c.run(allocator, .{
            .io = std.testing.io,
            .env_store = s.asStore(),
            .config_loader = Loader.load,
        }, argv);
        try std.testing.expectEqual(@as(u8, 0), rc);
        try std.testing.expectEqual(@as(usize, 0), Loader.calls);
        try std.testing.expectEqual(@as(usize, 0), s.read_calls);
        try std.testing.expectEqual(@as(usize, 0), c.err.len);
        try std.testing.expect(c.out.len > 0);
    }

    // Malformed host config fails init wrappers before any terminal init.
    const FailLoader = struct {
        fn load(
            _: std.Io,
            _: std.mem.Allocator,
            _: config.config.Env,
        ) config.config.Error!config.HostConfig {
            return error.MalformedJson;
        }
    }.load;
    var c2 = try RunCapture.init();
    defer c2.deinit();
    const rc2 = c2.run(allocator, .{
        .io = std.testing.io,
        .config_loader = FailLoader,
    }, &.{ "perithek", "init", "bash" });
    try std.testing.expect(rc2 != 0);
    try std.testing.expectEqual(@as(usize, 0), c2.out.len);
    try std.testing.expect(std.mem.indexOf(u8, c2.err, "MalformedJson") != null);
}

test "TRM-IN-003 TRM-CLI-003 parses upgrade flags and rejects usage before any network call" {
    // @integration(TRM-IN-003#cbf71d0b)
    // @test(TRM-CLI-003.I1#e3949e54)
    // @test(TRM-CLI-003.E2#bd6603d9)
    const allocator = std.testing.allocator;

    var bare = try parse(allocator, &.{"upgrade"});
    defer bare.deinit(allocator);
    switch (bare.command) {
        .upgrade => |u| {
            try std.testing.expect(!u.check);
            try std.testing.expect(u.version == null);
        },
        else => return error.TestUnexpectedResult,
    }

    var pinned = try parse(allocator, &.{ "upgrade", "--check", "--version", "v1.2.3" });
    defer pinned.deinit(allocator);
    switch (pinned.command) {
        .upgrade => |u| {
            try std.testing.expect(u.check);
            try std.testing.expectEqualStrings("v1.2.3", u.version.?);
        },
        else => return error.TestUnexpectedResult,
    }

    var help = try parse(allocator, &.{ "upgrade", "--help" });
    defer help.deinit(allocator);
    try std.testing.expect(help.command == .help);
    try std.testing.expect(std.mem.indexOf(u8, help_text, "perithek upgrade [--check] [--version <tag>]") != null);

    var help_short = try parse(allocator, &.{ "upgrade", "-h" });
    defer help_short.deinit(allocator);
    try std.testing.expect(help_short.command == .help);

    var help_after_flag = try parse(allocator, &.{ "upgrade", "--check", "--help" });
    defer help_after_flag.deinit(allocator);
    try std.testing.expect(help_after_flag.command == .help);

    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "-x" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--bogus" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "-h" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "--help" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--bogus", "--help" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--version", "v0.1.0", "--version", "v0.2.0" }));
    try std.testing.expectError(error.UpgradeUsage, parse(allocator, &.{ "upgrade", "--check", "--check" }));

    // Invalid CLI usage exits 2 with usage on stderr, zero stdout, and zero fetcher calls.
    const bad_argv = [_][]const []const u8{
        &.{ "perithek", "upgrade", "--version", "1.2.3" },
        &.{ "perithek", "upgrade", "--version", "-h" },
        &.{ "perithek", "upgrade", "--version", "--help" },
        &.{ "perithek", "upgrade", "--bogus", "--help" },
        &.{ "perithek", "upgrade", "--version", "v0.1.0", "--version", "v0.2.0" },
        &.{ "perithek", "upgrade", "--check", "--check" },
    };
    for (bad_argv) |argv| {
        var fake = upgrade.FakeFetcher{};
        var cap = try RunCapture.init();
        defer cap.deinit();
        const rc = cap.run(allocator, .{
            .io = std.testing.io,
            .upgrade_fetcher = fake.fetcher(),
            .upgrade_exe_path = "/nonexistent/perithek",
        }, argv);
        try std.testing.expectEqual(@as(u8, 2), rc);
        try std.testing.expectEqual(@as(usize, 0), cap.out.len);
        try std.testing.expect(std.mem.indexOf(u8, cap.err, "perithek upgrade") != null);
        try std.testing.expectEqual(@as(usize, 0), fake.resolve_calls);
        try std.testing.expectEqual(@as(usize, 0), fake.download_calls);
    }
}

test "TRM-IN-003 TRM-CLI-003 dispatches upgrade and --check without a TTY" {
    // @integration(TRM-IN-003#cbf71d0b)
    // @test(TRM-CLI-003.S1#3ac0d7db)
    // @test(TRM-CLI-003.S2#240e9da0)
    // @test(TRM-CLI-003.I7#d0993f51)
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(io, &root_buf);
    const exe_path = try std.fmt.allocPrint(allocator, "{s}/perithek", .{root_buf[0..root_n]});
    defer allocator.free(exe_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "perithek", .data = "OLD-BINARY" });

    const platform = try upgrade.hostPlatform();
    const asset = try upgrade.selectAssetName(allocator, "v0.2.0", platform.os, platform.arch);
    defer allocator.free(asset);

    var flate_buf: [std.compress.flate.max_window_len]u8 = undefined;
    var archive_writer = try std.Io.Writer.Allocating.initCapacity(allocator, 256);
    defer archive_writer.deinit();
    var compress = try std.compress.flate.Compress.init(&archive_writer.writer, &flate_buf, .gzip, .fastest);
    var tw: std.tar.Writer = .{ .underlying_writer = &compress.writer };
    try tw.writeFileBytes("perithek", "CLI-UPGRADED-BINARY", .{ .mode = 0o755 });
    try compress.finish();
    const archive = archive_writer.written();

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(archive, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    const sums = try std.fmt.allocPrint(allocator, "{s}  {s}\n", .{ hex[0..], asset });
    defer allocator.free(sums);

    var fake = upgrade.FakeFetcher{ .latest_tag = "v0.2.0", .checksums = sums, .archive = archive };
    var cap = try RunCapture.init();
    defer cap.deinit();
    const rc = cap.run(allocator, .{
        .io = io,
        .version = "v0.1.0",
        .upgrade_fetcher = fake.fetcher(),
        .upgrade_exe_path = exe_path,
    }, &.{ "perithek", "upgrade" });
    try std.testing.expectEqual(@as(u8, 0), rc);
    try std.testing.expect(std.mem.indexOf(u8, cap.out, "v0.2.0") != null);
    try std.testing.expectEqual(@as(usize, 0), cap.err.len);
    try std.testing.expectEqual(@as(usize, 2), fake.download_calls);
    const installed = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
    defer allocator.free(installed);
    try std.testing.expectEqualStrings("CLI-UPGRADED-BINARY", installed);

    // --check reports both versions and leaves the binary unchanged.
    var fake_check = upgrade.FakeFetcher{ .latest_tag = "v0.3.0" };
    var cap_check = try RunCapture.init();
    defer cap_check.deinit();
    const rc_check = cap_check.run(allocator, .{
        .io = io,
        .version = "v0.2.0",
        .upgrade_fetcher = fake_check.fetcher(),
        .upgrade_exe_path = exe_path,
    }, &.{ "perithek", "upgrade", "--check" });
    try std.testing.expectEqual(@as(u8, 0), rc_check);
    try std.testing.expect(std.mem.indexOf(u8, cap_check.out, "v0.2.0") != null);
    try std.testing.expect(std.mem.indexOf(u8, cap_check.out, "v0.3.0") != null);
    try std.testing.expectEqual(@as(usize, 0), fake_check.download_calls);
    const still = try tmp.dir.readFileAlloc(io, "perithek", allocator, .limited(1024));
    defer allocator.free(still);
    try std.testing.expectEqualStrings("CLI-UPGRADED-BINARY", still);
}

// ---------------------------------------------------------------------------
// TRM-CLI-004 standalone editor subcommand tests
// ---------------------------------------------------------------------------

const EditEditorStub = struct {
    calls: usize = 0,
    outcome: EditOutcome = .{ .exit = 0 },
    last_path_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    last_path_len: usize = 0,
    templates_buf: [512]u8 = @splat(0),
    templates_len: usize = 0,

    fn run(ctx: ?*anyopaque, _: std.mem.Allocator, request: EditRequest) EditOutcome {
        const self: *EditEditorStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        const n = @min(request.target_path.len, self.last_path_buf.len);
        @memcpy(self.last_path_buf[0..n], request.target_path[0..n]);
        self.last_path_len = n;
        if (request.templates_dir) |tdir| {
            const m = @min(tdir.len, self.templates_buf.len);
            @memcpy(self.templates_buf[0..m], tdir[0..m]);
            self.templates_len = m;
        }
        return self.outcome;
    }

    fn editor(self: *EditEditorStub) EnvEditor {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn lastPath(self: *const EditEditorStub) []const u8 {
        return self.last_path_buf[0..self.last_path_len];
    }

    const vtable = EnvEditor.VTable{ .run = run };
};

const EditRunnerStub = struct {
    calls: usize = 0,
    local_path_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    local_path_len: usize = 0,
    fresh_sandbox_seen: bool = false,
    had_policy_syncer: bool = false,
    last_policy_local_buf: [std.fs.max_path_bytes]u8 = @splat(0),
    last_policy_local_len: usize = 0,
    workdir_buf: [256]u8 = @splat(0),
    workdir_len: usize = 0,

    fn run(ctx: ?*anyopaque, _: std.mem.Allocator, request: SessionRequest) u8 {
        const self: *EditRunnerStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        self.fresh_sandbox_seen = request.fresh_sandbox;
        self.had_policy_syncer = request.policy_syncer != null;
        self.workdir_len = @min(request.workdir_basename.len, self.workdir_buf.len);
        @memcpy(self.workdir_buf[0..self.workdir_len], request.workdir_basename[0..self.workdir_len]);
        if (request.local_path.len > 0) {
            const m = @min(request.local_path.len, self.last_policy_local_buf.len);
            @memcpy(self.last_policy_local_buf[0..m], request.local_path[0..m]);
            self.last_policy_local_len = m;
        }
        const n = @min(request.plan.snapshot.env_paths.len, @as(usize, 4));
        if (n > 0) {
            const p = request.plan.snapshot.env_paths[n - 1];
            const m = @min(p.len, self.local_path_buf.len);
            @memcpy(self.local_path_buf[0..m], p[0..m]);
            self.local_path_len = m;
        }
        return 0;
    }

    fn runner(self: *EditRunnerStub) SessionRunner {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn localPath(self: *const EditRunnerStub) []const u8 {
        return self.local_path_buf[0..self.local_path_len];
    }

    fn workdirBasename(self: *const EditRunnerStub) []const u8 {
        return self.workdir_buf[0..self.workdir_len];
    }

    const vtable = SessionRunner.VTable{ .run = run };
};

const PolicySyncStub = struct {
    calls: usize = 0,
    sandbox_buf: [128]u8 = @splat(0),
    sandbox_len: usize = 0,

    fn sync(ctx: ?*anyopaque, _: std.mem.Allocator, request: PolicySyncRequest) void {
        const self: *PolicySyncStub = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        const n = @min(request.sandbox_name.len, self.sandbox_buf.len);
        @memcpy(self.sandbox_buf[0..n], request.sandbox_name[0..n]);
        self.sandbox_len = n;
    }

    fn syncer(self: *PolicySyncStub) PolicySyncer {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn sandboxName(self: *const PolicySyncStub) []const u8 {
        return self.sandbox_buf[0..self.sandbox_len];
    }

    const vtable = PolicySyncer.VTable{ .sync = sync };
};

test "TRM-CLI-004.I1 E2 edit grammar defaults path, rejects flags/extra/invalid paths with exit 2" {
    // @test(TRM-CLI-004.I1#b9bb4c09)
    // @test(TRM-CLI-004.E2#eab4a5ae)
    const allocator = std.testing.allocator;
    const expectEqualStrings = std.testing.expectEqualStrings;
    var p0 = try parse(allocator, &.{"edit"});
    defer p0.deinit(allocator);
    try std.testing.expectEqualStrings("./sbxenv.yaml", p0.command.edit.path);
    var p1 = try parse(allocator, &.{ "edit", "/work/custom.yaml" });
    defer p1.deinit(allocator);
    try std.testing.expectEqualStrings("/work/custom.yaml", p1.command.edit.path);
    var p2 = try parse(allocator, &.{ "edit", "./sub/file.yaml" });
    defer p2.deinit(allocator);
    try std.testing.expectEqualStrings("./sub/file.yaml", p2.command.edit.path);

    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "--bogus" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "-x" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "one", "two" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "-bad" }));
    try std.testing.expectError(error.EditUsage, parse(allocator, &.{ "edit", "bad\x1bpath" }));

    // Runtime E2: exit code 2, stdout empty, usage on stderr before TTY check.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var out_file = try tmp.dir.createFile(std.testing.io, "out.txt", .{});
    var err_file = try tmp.dir.createFile(std.testing.io, "err.txt", .{});
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = -1, .stdout_fd = out_file.handle, .stderr_fd = err_file.handle },
        .base_dir = tmp.dir,
    }, &.{ "perithek", "edit", "--unknown" });
    out_file.close(std.testing.io);
    err_file.close(std.testing.io);
    try std.testing.expectEqual(@as(u8, 2), code);
    const out_text = try tmp.dir.readFileAlloc(std.testing.io, "out.txt", allocator, .limited(65536));
    defer allocator.free(out_text);
    const err_text = try tmp.dir.readFileAlloc(std.testing.io, "err.txt", allocator, .limited(65536));
    defer allocator.free(err_text);
    try std.testing.expectEqual(@as(usize, 0), out_text.len);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "perithek edit [path]") != null);
    _ = expectEqualStrings;
}

test "TRM-CLI-004.I2 E1 edit requires interactive TTY, emits sanitized diagnostic and zero files" {
    // @test(TRM-CLI-004.I2#3b5ee5cf)
    // @test(TRM-CLI-004.E1#a603201f)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var stub = EditEditorStub{};
    const cases = [_][]const u8{ "none", "stdin_only", "stdout_only" };
    for (cases) |kind| {
        var out_file = try tmp.dir.createFile(std.testing.io, "out.txt", .{});
        var err_file = try tmp.dir.createFile(std.testing.io, "err.txt", .{});
        var stdin_fd: c_int = -1;
        var stdout_fd: c_int = out_file.handle;
        if (std.mem.eql(u8, kind, "stdin_only")) {
            stdout_fd = -1;
        } else if (std.mem.eql(u8, kind, "stdout_only")) {
            stdin_fd = err_file.handle;
        }
        const code = runCli(allocator, .{
            .io = std.testing.io,
            .streams = .{ .stdin_fd = stdin_fd, .stdout_fd = stdout_fd, .stderr_fd = err_file.handle },
            .base_dir = tmp.dir,
            .env_editor = stub.editor(),
        }, &.{ "perithek", "edit" });
        try std.testing.expectEqual(@as(u8, 1), code);
        try std.testing.expectEqual(@as(usize, 0), stub.calls);
        out_file.close(std.testing.io);
        err_file.close(std.testing.io);
        const out_text = try tmp.dir.readFileAlloc(std.testing.io, "out.txt", allocator, .limited(4096));
        defer allocator.free(out_text);
        const err_text = try tmp.dir.readFileAlloc(std.testing.io, "err.txt", allocator, .limited(4096));
        defer allocator.free(err_text);
        try std.testing.expectEqual(@as(usize, 0), out_text.len);
        try std.testing.expect(std.mem.indexOf(u8, err_text, "TTY on both stdin and stdout") != null);
        try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    }
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "TRM-CLI-004.I1 I2 I3 I5 edit resolves directory target, invokes hook, and exits without sandbox" {
    // @test(TRM-CLI-004.I1#b9bb4c09)
    // @test(TRM-CLI-004.I2#3b5ee5cf)
    // @test(TRM-CLI-004.I3#e77dd263)
    // @test(TRM-CLI-004.I5#0812e101)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "proj");
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const proj_dir = try std.fmt.allocPrint(allocator, "{s}/proj", .{root_buf[0..root_n]});
    defer allocator.free(proj_dir);
    const expected_target = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{proj_dir});
    defer allocator.free(expected_target);

    var host = try HostPty.open();
    defer host.deinit();
    var stub = EditEditorStub{};
    var fake_backend = FakeListBackend{};
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .env_editor = stub.editor(),
        .backend = fake_backend.asBackend(),
        .config_loader = config.config.load,
    }, &.{ "perithek", "edit", proj_dir });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), stub.calls);
    try std.testing.expectEqualStrings(expected_target, stub.lastPath());
    try std.testing.expectEqual(@as(usize, 0), fake_backend.unexpected_calls);
    try std.testing.expectEqual(@as(usize, 0), fake_backend.list_calls);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "proj/sbxenv.yaml", .{}));

    // Explicit file path validation bypasses directory join.
    var host2 = try HostPty.open();
    defer host2.deinit();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "proj/custom.yaml", .data = "schemaVersion: 1\n" });
    const custom_path = try std.fmt.allocPrint(allocator, "{s}/custom.yaml", .{proj_dir});
    defer allocator.free(custom_path);
    stub.calls = 0;
    const code2 = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host2.slave, .stdout_fd = host2.slave, .stderr_fd = host2.slave },
        .base_dir = tmp.dir,
        .env_editor = stub.editor(),
    }, &.{ "perithek", "edit", custom_path });
    try std.testing.expectEqual(@as(u8, 0), code2);
    try std.testing.expectEqualStrings(custom_path, stub.lastPath());
}

test "TRM-CLI-004.I4 Ctrl+R save-and-run outcome launches same-process run session" {
    // @test(TRM-CLI-004.I4#430c57f0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const local = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{root_buf[0..root_n]});
    defer allocator.free(local);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var host = try HostPty.open();
    defer host.deinit();
    var stub = EditEditorStub{ .outcome = .run };
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("demo");
    store.setEnvPaths(&.{local});
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .local_path = local,
        .env_editor = stub.editor(),
        .env_store = store.asStore(),
        .session_runner = runner.runner(),
        .workdir_basename_override = "demo",
    }, &.{ "perithek", "edit", local });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), stub.calls);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expectEqualStrings(local, runner.localPath());
}

test "TRM-CLI-004.I4 Ctrl+R on edit <dir> derives workdir basename from target directory" {
    // @test(TRM-CLI-004.I4#430c57f0)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "proj");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "proj/sbxenv.yaml", .data = "schemaVersion: 1\nname: proj\nagent: claude\nworkspace: .\n" });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root_n = try tmp.dir.realPath(std.testing.io, &root_buf);
    const proj_dir = try std.fmt.allocPrint(allocator, "{s}/proj", .{root_buf[0..root_n]});
    defer allocator.free(proj_dir);
    const target = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{proj_dir});
    defer allocator.free(target);
    var host = try HostPty.open();
    defer host.deinit();
    var stub = EditEditorStub{ .outcome = .run };
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("proj");
    store.setEnvPaths(&.{target});
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .env_editor = stub.editor(),
        .env_store = store.asStore(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "edit", proj_dir });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expectEqualStrings("proj", runner.workdirBasename());
    try std.testing.expectEqualStrings(target, runner.localPath());
}

test "TRM-CLI-004 fresh-sandbox policy sync hook runs only when sandbox is absent" {
    // @test(FLD-POL-001.I6#55163b78)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n" });
    var host = try HostPty.open();
    defer host.deinit();
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = true };
    store.setAgent("claude");
    store.setName("demo");
    store.setEnvPaths(&.{"./sbxenv.yaml"});

    var fresh_backend = FakeListBackend{ .ls_json = "[]" };
    var sync_stub = PolicySyncStub{};
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = fresh_backend.asBackend(),
        .policy_syncer = sync_stub.syncer(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expect(runner.fresh_sandbox_seen);
    try std.testing.expect(runner.had_policy_syncer);
    try std.testing.expectEqualStrings("./sbxenv.yaml", runner.last_policy_local_buf[0..runner.last_policy_local_len]);
    try std.testing.expectEqual(@as(usize, 0), sync_stub.calls);

    // Existing sandbox present: request marks fresh_sandbox=false.
    var existing_backend = FakeListBackend{ .ls_json = "[{\"name\":\"demo\",\"id\":\"sbx-1\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":[]}]" };
    var sync_second = PolicySyncStub{};
    var host2 = try HostPty.open();
    defer host2.deinit();
    const code2 = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host2.slave, .stdout_fd = host2.slave, .stderr_fd = host2.slave },
        .base_dir = tmp.dir,
        .env_store = store.asStore(),
        .backend = existing_backend.asBackend(),
        .policy_syncer = sync_second.syncer(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code2);
    try std.testing.expect(!runner.fresh_sandbox_seen);
    try std.testing.expectEqual(@as(usize, 2), runner.calls);
    try std.testing.expectEqual(@as(usize, 0), sync_second.calls);
}

test "REVIEW-BUG terminal fresh_sandbox skips backend check when local sbxenv is missing" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var host = try HostPty.open();
    defer host.deinit();
    var runner = EditRunnerStub{};
    var store = FakeEnvStore{ .local_exists = false };
    var backend = FakeListBackend{ .ls_json = "[{\"name\":\"claude-demo\",\"id\":\"sbx-1\",\"agent\":\"claude\",\"status\":\"running\",\"workspaces\":[]}]" };
    var sync_stub = PolicySyncStub{};
    const code = runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = host.slave },
        .base_dir = tmp.dir,
        .workdir_basename_override = "demo",
        .env_store = store.asStore(),
        .backend = backend.asBackend(),
        .policy_syncer = sync_stub.syncer(),
        .session_runner = runner.runner(),
    }, &.{ "perithek", "run", "--agent", "claude" });
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expectEqual(@as(usize, 1), runner.calls);
    try std.testing.expectEqual(@as(usize, 1), backend.list_calls);
    try std.testing.expect(!runner.fresh_sandbox_seen);
}
