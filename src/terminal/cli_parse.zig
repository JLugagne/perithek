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

pub fn mountsIdentical(a: WorkspaceMount, b: WorkspaceMount) bool {
    if (a.read_only != b.read_only) return false;
    if (!std.mem.eql(u8, a.path, b.path)) return false;
    const ta: ?[]const u8 = if (a.target) |t| (if (t.len > 0) t else null) else null;
    const tb: ?[]const u8 = if (b.target) |t| (if (t.len > 0) t else null) else null;
    if (ta == null or tb == null) return ta == null and tb == null;
    return std.mem.eql(u8, ta.?, tb.?);
}
