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
const parse_mod = @import("cli_parse.zig");
const Shell = parse_mod.Shell;
const validateAgentName = parse_mod.validateAgentName;
const InitCommand = parse_mod.InitCommand;
const RunCommand = parse_mod.RunCommand;
const EditCommand = parse_mod.EditCommand;
const Command = parse_mod.Command;
const ParseError = parse_mod.ParseError;
const Parsed = parse_mod.Parsed;
const help_text = parse_mod.help_text;
const usage_text = parse_mod.usage_text;
const parse = parse_mod.parse;
const WorkspaceMount = parse_mod.WorkspaceMount;
const FolderSpec = parse_mod.FolderSpec;
const FolderError = parse_mod.FolderError;
const parseFolderSpec = parse_mod.parseFolderSpec;
const ResolvedMounts = parse_mod.ResolvedMounts;
const resolveFolderMounts = parse_mod.resolveFolderMounts;
const mountsIdentical = parse_mod.mountsIdentical;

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

pub fn defaultReadMerged(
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

pub fn defaultWriteLocal(
    _: ?*anyopaque,
    _: std.Io,
    _: std.mem.Allocator,
    _: WriteLocalRequest,
) EnvStoreError!void {
    return error.Unsupported;
}

pub const default_env_store_vtable = EnvStore.VTable{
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

pub fn unlinkPath(path: []const u8) void {
    if (path.len == 0 or path.len >= std.fs.max_path_bytes) return;
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const z: [:0]const u8 = buf[0..path.len :0];
    _ = std.c.unlink(z.ptr);
}

var overlay_counter: std.atomic.Value(u64) = .init(0);

pub fn sanitizeTempDir(candidate: []const u8) ?[]const u8 {
    if (candidate.len == 0) return null;
    if (candidate[0] != '/') return null;
    const trimmed = std.mem.trimEnd(u8, candidate, "/");
    if (trimmed.len == 0) return null;
    security.input.validateHostPath(candidate) catch return null;
    return trimmed;
}

pub fn resolveOverlayTempDir(explicit_dir: ?[]const u8, env_map: ?*const std.process.Environ.Map) []const u8 {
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

pub fn createOverlayFile(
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

pub fn writeFdAll(fd: c_int, bytes: []const u8) SessionError!void {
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
pub fn writeFdBestEffort(fd: c_int, bytes: []const u8) void {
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

pub fn writeDiag(stderr_fd: ?c_int, text: []const u8) void {
    if (stderr_fd) |fd| writeFdBestEffort(fd, text);
}

pub fn isBareAgentFolderName(host: []const u8) bool {
    if (host.len == 0) return false;
    if (std.mem.indexOfScalar(u8, host, '/') != null) return false;
    if (std.mem.indexOfScalar(u8, host, '.') != null) return false;
    return validateAgentName(host);
}

pub fn writeFolderResolutionDiag(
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

pub fn readMergedOrDiag(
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
