const std = @import("std");
const security = @import("security");
const terminal = @import("terminal");
const yaml_codec = @import("yaml_codec.zig");
const sidecar = @import("sidecar.zig");

/// Default project-local sbxenv path (`FLD-STR-001.I1`).
pub const default_local_path = "./sbxenv.yaml";

const max_file_bytes: usize = 1024 * 1024;

/// Fault-injection point for atomic write testing (`FLD-STR-001.E1`).
pub const Fault = sidecar.Fault;

/// Test hooks for simulating host filesystem write failures.
pub const Hooks = sidecar.Hooks;

/// Explicit domain error set for the sbxenv YAML store.
pub const Error = error{
    OutOfMemory,
    ReadFailed,
    MalformedEnvironment,
    WriteFailed,
    FsyncFailed,
    RenameFailed,
    Unsupported,
};

/// Host sbxenv store implementing `terminal.cli.EnvStore` with atomic writes.
pub const Store = struct {
    hooks: Hooks = .{},

    /// Reads local `sbxenv.yaml`, deep-merging a referenced template when present.
    /// @implements(FLD-STR-001#5de09ca8)
    /// @implements(FLD-STR-001.I2#ddf5179e)
    /// @implements(FLD-STR-001.I5#a175150d)
    pub fn readMerged(
        self: *const Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        local_path: []const u8,
        templates_dir: ?[]const u8,
    ) Error!terminal.cli.EnvSnapshot {
        _ = self;
        const local_bytes = std.Io.Dir.cwd().readFileAlloc(
            io,
            local_path,
            allocator,
            .limited(max_file_bytes),
        ) catch |err| switch (err) {
            error.FileNotFound => return .{ .local_exists = false },
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ReadFailed,
        };
        defer allocator.free(local_bytes);

        var local_doc = yaml_codec.Document.parse(allocator, local_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        defer local_doc.deinit(allocator);

        const resolved_template = sidecar.resolveTemplateFilename(
            allocator,
            io,
            local_path,
            local_doc.templateFilename(),
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ReadFailed => return error.ReadFailed,
            else => return error.MalformedEnvironment,
        };
        defer if (resolved_template) |value| allocator.free(value);
        const filename = resolved_template orelse {
            return buildSnapshot(allocator, &local_doc, local_path, null);
        };
        yaml_codec.validateTemplateFilename(filename) catch return error.MalformedEnvironment;
        const templates_dir_value = templates_dir orelse return error.ReadFailed;
        if (templates_dir_value.len == 0) return error.ReadFailed;
        const template_path = try joinTemplatePath(allocator, templates_dir_value, filename);
        defer allocator.free(template_path);

        const template_bytes = std.Io.Dir.cwd().readFileAlloc(
            io,
            template_path,
            allocator,
            .limited(max_file_bytes),
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ReadFailed,
        };
        defer allocator.free(template_bytes);

        var template_doc = yaml_codec.Document.parse(allocator, template_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        defer template_doc.deinit(allocator);

        template_doc.mergeOverlay(allocator, &local_doc) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        return buildSnapshot(allocator, &template_doc, local_path, template_path);
    }

    /// Atomically updates local `sbxenv.yaml`, preserving unrelated fields.
    /// @implements(FLD-STR-001.I1#be3ad2ba)
    /// @implements(FLD-STR-001.I2#ddf5179e)
    /// @implements(FLD-STR-001.I3#4a010857)
    /// @implements(FLD-STR-001.I4#4239a88c)
    /// @implements(FLD-STR-001.I5#a175150d)
    /// @implements(FLD-STR-001.I6#64748f7d)
    /// @implements(FLD-STR-001.I7#bf29ba59)
    /// @implements(FLD-STR-001.E1#7520aeac)
    /// @implements(FLD-STR-001.E2#a60cce5d)
    pub fn writeLocal(
        self: *const Store,
        io: std.Io,
        allocator: std.mem.Allocator,
        request: terminal.cli.WriteLocalRequest,
    ) Error!void {
        const canonical_mounts = try canonicalizeRequestMountsForLocal(allocator, io, request.local_path, request.additional_workspaces);
        defer {
            for (canonical_mounts) |*m| m.deinit(allocator);
            allocator.free(canonical_mounts);
        }

        var existing_doc: ?yaml_codec.Document = null;
        defer if (existing_doc) |*d| d.deinit(allocator);

        const existing_bytes = std.Io.Dir.cwd().readFileAlloc(
            io,
            request.local_path,
            allocator,
            .limited(max_file_bytes),
        ) catch |err| switch (err) {
            error.FileNotFound => null,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ReadFailed,
        };
        const is_fresh = existing_bytes == null;
        if (existing_bytes) |bytes| {
            defer allocator.free(bytes);
            existing_doc = yaml_codec.Document.parse(allocator, bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.MalformedEnvironment,
            };
        } else {
            if (!request.create_if_missing) return error.ReadFailed;
            existing_doc = yaml_codec.Document.initEmpty(allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.WriteFailed,
            };
        }

        const doc = &existing_doc.?;
        if (is_fresh) {
            doc.setSchemaVersionIfMissing(allocator) catch |err| return mapWriteCodecError(err);
            doc.setAgentIfMissing(allocator, request.agent) catch |err| return mapWriteCodecError(err);
            doc.setNameIfMissing(allocator, request.cli_name orelse request.derived_name) catch |err| return mapWriteCodecError(err);
            doc.setWorkspaceIfMissing(allocator, ".") catch |err| return mapWriteCodecError(err);
        }
        doc.addWorkspaces(allocator, canonical_mounts) catch |err| return mapWriteCodecError(err);
        doc.setWritableEnvFilesFalse(allocator) catch |err| return mapWriteCodecError(err);
        doc.scrubStaticSecretValues(allocator) catch |err| return mapWriteCodecError(err);

        const yaml_bytes = doc.serialize(allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.MalformedEnvironment,
        };
        defer allocator.free(yaml_bytes);

        try atomicWrite(io, allocator, request.local_path, yaml_bytes, self.hooks);
    }

    /// Returns a `terminal.cli.EnvStore` vtable adapter bound to this store.
    pub fn asEnvStore(self: *Store) terminal.cli.EnvStore {
        return .{ .ctx = self, .vtable = &env_store_vtable };
    }
};

const default_store = Store{};

/// Returns the production `terminal.cli.EnvStore` backed by this module.
/// @implements(FLD-STR-001.I1#be3ad2ba)
pub fn envStore() terminal.cli.EnvStore {
    return .{ .vtable = &env_store_vtable };
}

fn toEnvStoreError(err: Error) terminal.cli.EnvStoreError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ReadFailed => error.ReadFailed,
        error.MalformedEnvironment => error.MalformedEnvironment,
        error.WriteFailed, error.FsyncFailed, error.RenameFailed => error.WriteFailed,
        error.Unsupported => error.Unsupported,
    };
}

fn vtableReadMerged(
    ctx: ?*anyopaque,
    io: std.Io,
    allocator: std.mem.Allocator,
    local_path: []const u8,
    templates_dir: ?[]const u8,
) terminal.cli.EnvStoreError!terminal.cli.EnvSnapshot {
    const store: *const Store = if (ctx) |ptr| @ptrCast(@alignCast(ptr)) else &default_store;
    return store.readMerged(io, allocator, local_path, templates_dir) catch |err| return toEnvStoreError(err);
}

fn vtableWriteLocal(
    ctx: ?*anyopaque,
    io: std.Io,
    allocator: std.mem.Allocator,
    request: terminal.cli.WriteLocalRequest,
) terminal.cli.EnvStoreError!void {
    const store: *const Store = if (ctx) |ptr| @ptrCast(@alignCast(ptr)) else &default_store;
    return store.writeLocal(io, allocator, request) catch |err| return toEnvStoreError(err);
}

const env_store_vtable = terminal.cli.EnvStore.VTable{
    .readMerged = vtableReadMerged,
    .writeLocal = vtableWriteLocal,
};

fn mapWriteCodecError(err: yaml_codec.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.MalformedYaml,
        error.InvalidTemplateHeader,
        error.InvalidWorkspaceMount,
        error.InvalidSecret,
        error.InvalidSandboxOptions,
        error.InvalidPort,
        error.InvalidKit,
        error.InvalidMcpServer,
        => error.MalformedEnvironment,
        error.SerializationFailed => error.WriteFailed,
    };
}

fn joinTemplatePath(allocator: std.mem.Allocator, templates_dir: []const u8, filename: []const u8) Error![]u8 {
    const base = std.mem.trimEnd(u8, templates_dir, "/");
    if (base.len == 0) return std.fmt.allocPrint(allocator, "/{s}", .{filename}) catch return error.OutOfMemory;
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ base, filename }) catch return error.OutOfMemory;
}

fn buildSnapshot(
    allocator: std.mem.Allocator,
    doc: *const yaml_codec.Document,
    local_path: []const u8,
    template_path: ?[]const u8,
) Error!terminal.cli.EnvSnapshot {
    var snap = terminal.cli.EnvSnapshot{ .local_exists = true };
    errdefer snap.deinit(allocator);

    if (doc.agent()) |value| {
        snap.agent = allocator.dupe(u8, value) catch return error.OutOfMemory;
    }
    if (doc.name()) |value| {
        snap.name = allocator.dupe(u8, value) catch return error.OutOfMemory;
    }
    if (doc.primaryWorkspace()) |value| {
        snap.primary_workspace = allocator.dupe(u8, value) catch return error.OutOfMemory;
    }

    const mounts = doc.additionalWorkspaces(allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedEnvironment,
    };
    defer {
        for (mounts) |*m| m.deinit(allocator);
        allocator.free(mounts);
    }
    if (mounts.len > 0) {
        var list: std.ArrayList(terminal.cli.WorkspaceMount) = .empty;
        errdefer {
            for (list.items) |m| {
                allocator.free(m.path);
                if (m.target) |t| allocator.free(t);
            }
            list.deinit(allocator);
        }
        for (mounts) |m| {
            const converted = try convertSnapshotMount(allocator, m);
            list.append(allocator, converted) catch |err| {
                allocator.free(converted.path);
                if (converted.target) |t| allocator.free(t);
                return err;
            };
        }
        snap.additional_workspaces = list.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    const path_count: usize = if (template_path != null) 2 else 1;
    const paths = allocator.alloc([]const u8, path_count) catch return error.OutOfMemory;
    var filled: usize = 0;
    errdefer {
        for (paths[0..filled]) |p| allocator.free(p);
        allocator.free(paths);
    }
    if (template_path) |tp| {
        paths[filled] = allocator.dupe(u8, tp) catch return error.OutOfMemory;
        filled += 1;
    }
    paths[filled] = allocator.dupe(u8, local_path) catch return error.OutOfMemory;
    filled += 1;
    snap.env_paths = paths;
    return snap;
}

fn convertSnapshotMount(
    allocator: std.mem.Allocator,
    mount: yaml_codec.Mount,
) Error!terminal.cli.WorkspaceMount {
    const path_copy = allocator.dupe(u8, mount.path) catch return error.OutOfMemory;
    errdefer allocator.free(path_copy);
    const target_copy: ?[]u8 = if (mount.target) |t|
        (allocator.dupe(u8, t) catch return error.OutOfMemory)
    else
        null;
    return .{
        .path = path_copy,
        .target = target_copy,
        .read_only = mount.read_only,
    };
}

fn canonicalizeOneMount(
    allocator: std.mem.Allocator,
    io: std.Io,
    base_dir: []const u8,
    mount: terminal.cli.WorkspaceMount,
) Error!yaml_codec.Mount {
    // @implements(FLD-STR-001.I7#bf29ba59)
    security.input.validateCliFolderMountHostPath(mount.path) catch return error.WriteFailed;
    var resolved_path: ?[]u8 = null;
    defer if (resolved_path) |value| allocator.free(value);
    const path_to_resolve: []const u8 = if (std.fs.path.isAbsolute(mount.path))
        mount.path
    else blk: {
        const resolved = std.fs.path.resolveAlloc(allocator, &.{ base_dir, mount.path }) catch return error.OutOfMemory;
        resolved_path = resolved;
        break :blk resolved;
    };
    var real_buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = if (std.fs.path.isAbsolute(path_to_resolve))
        std.Io.Dir.realPathFileAbsolute(io, path_to_resolve, &real_buf) catch return error.WriteFailed
    else
        std.Io.Dir.cwd().realPathFile(io, path_to_resolve, &real_buf) catch return error.WriteFailed;
    const canonical = real_buf[0..n];
    security.input.validateCliFolderMountHostPath(canonical) catch return error.WriteFailed;

    const path_copy = allocator.dupe(u8, canonical) catch return error.OutOfMemory;
    errdefer allocator.free(path_copy);
    var target_copy: ?[]u8 = null;
    errdefer if (target_copy) |t| allocator.free(t);
    if (mount.target) |target| {
        if (target.len > 0) {
            security.input.validateContainerTargetPath(target) catch return error.WriteFailed;
            target_copy = allocator.dupe(u8, target) catch return error.OutOfMemory;
        }
    }
    return .{
        .path = path_copy,
        .target = target_copy,
        .read_only = mount.read_only,
    };
}

fn canonicalizeRequestMountsWithBase(
    allocator: std.mem.Allocator,
    io: std.Io,
    base_dir: []const u8,
    mounts: []const terminal.cli.WorkspaceMount,
) Error![]yaml_codec.Mount {
    var out: std.ArrayList(yaml_codec.Mount) = .empty;
    errdefer {
        for (out.items) |*m| m.deinit(allocator);
        out.deinit(allocator);
    }
    for (mounts) |mount| {
        var canonical = try canonicalizeOneMount(allocator, io, base_dir, mount);
        out.append(allocator, canonical) catch |err| {
            canonical.deinit(allocator);
            return err;
        };
    }
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

/// Canonicalizes CLI `additionalWorkspaces` mappings, resolving relative host
/// paths against the directory containing `local_path`.
pub fn canonicalizeRequestMountsForLocal(
    allocator: std.mem.Allocator,
    io: std.Io,
    local_path: []const u8,
    mounts: []const terminal.cli.WorkspaceMount,
) Error![]yaml_codec.Mount {
    const dirname = std.fs.path.dirname(local_path) orelse ".";
    const base_dir = if (dirname.len == 0) "." else dirname;
    return canonicalizeRequestMountsWithBase(allocator, io, base_dir, mounts);
}

/// Canonicalizes and validates CLI `additionalWorkspaces` mappings for atomic persistence.
pub fn canonicalizeRequestMounts(
    allocator: std.mem.Allocator,
    io: std.Io,
    mounts: []const terminal.cli.WorkspaceMount,
) Error![]yaml_codec.Mount {
    return canonicalizeRequestMountsWithBase(allocator, io, ".", mounts);
}

/// Writes `bytes` atomically (`tmp` + fsync + rename) honoring test fault hooks.
pub fn atomicWrite(
    io: std.Io,
    allocator: std.mem.Allocator,
    target_path: []const u8,
    bytes: []const u8,
    hooks: Hooks,
) Error!void {
    // @implements(FLD-STR-001.I4#4239a88c)
    // @implements(FLD-STR-001.E1#7520aeac)
    return sidecar.atomicWrite(io, allocator, target_path, bytes, hooks) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.WriteFailed => error.WriteFailed,
        error.FsyncFailed => error.FsyncFailed,
        error.RenameFailed => error.RenameFailed,
        else => error.WriteFailed,
    };
}

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

fn listHasTempFile(base: std.Io.Dir) !bool {
    var dir = try base.openDir(std.testing.io, ".", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var it = dir.iterate();
    while (try it.next(std.testing.io)) |entry| {
        if (std.mem.indexOf(u8, entry.name, ".tmp.") != null) return true;
    }
    return false;
}

test "FLD-STR-001.I1 default local path and envStore seam read missing" {
    // @test(FLD-STR-001.I1#be3ad2ba)
    const allocator = std.testing.allocator;
    try std.testing.expectEqualStrings("./sbxenv.yaml", default_local_path);
    const req = terminal.cli.WriteLocalRequest{
        .agent = "claude",
        .derived_name = "demo",
        .additional_workspaces = &.{},
    };
    try std.testing.expectEqualStrings(default_local_path, req.local_path);

    const es = envStore();
    var snap = try es.readMerged(std.testing.io, allocator, "/nonexistent-perithek-sbxenv/sbxenv.yaml", null);
    defer snap.deinit(allocator);
    try std.testing.expect(!snap.local_exists);
    try std.testing.expectEqual(@as(usize, 0), snap.env_paths.len);
}

test "FLD-STR-001.S1 adds mapping readOnly true into additionalWorkspaces and preserves kits" {
    // @test(FLD-STR-001.S1#98b300d6)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: repo
        \\agent: claude
        \\workspace: .
        \\kits:
        \\  - go
        \\  - zig
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
        ,
    });
    try tmp.dir.createDirPath(std.testing.io, "docs");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const docs_path = try testAbsPath(&tmp, allocator, "docs");
    defer allocator.free(docs_path);

    var store = Store{};
    try store.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .derived_name = "repo",
        .additional_workspaces = &.{.{ .path = docs_path, .read_only = true }},
    });

    const updated = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(updated);
    var doc = try yaml_codec.Document.parse(allocator, updated);
    defer doc.deinit(allocator);
    const mounts = try doc.additionalWorkspaces(allocator);
    defer {
        for (mounts) |*m| m.deinit(allocator);
        allocator.free(mounts);
    }
    try std.testing.expectEqual(@as(usize, 1), mounts.len);
    try std.testing.expectEqualStrings(docs_path, mounts[0].path);
    try std.testing.expect(mounts[0].read_only);
    try std.testing.expect(std.mem.indexOf(u8, updated, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "go") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "readOnly: true") != null);
}

test "FLD-STR-001.S2 readMerged loads local fields, header, template paths and mounts" {
    // @test(FLD-STR-001.S2#3a75468d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data =
        \\schemaVersion: 1
        \\name: from-template
        \\agent: claude
        \\workspace: .
        \\kits:
        \\  - go
        \\secrets:
        \\  api:
        \\    command: op read op://api
        \\
        ,
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\workspace: local-workspace
        \\additionalWorkspaces:
        \\  - "/host/a:ro"
        \\
        ,
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const expected_template = try std.fmt.allocPrint(allocator, "{s}/team.yaml", .{templates_dir});
    defer allocator.free(expected_template);

    const store = Store{};
    var snap = try store.readMerged(std.testing.io, allocator, local_path, templates_dir);
    defer snap.deinit(allocator);
    try std.testing.expect(snap.local_exists);
    try std.testing.expectEqualStrings("from-template", snap.name.?);
    try std.testing.expectEqualStrings("claude", snap.agent.?);
    try std.testing.expectEqualStrings("local-workspace", snap.primary_workspace.?);
    try std.testing.expectEqual(@as(usize, 2), snap.env_paths.len);
    try std.testing.expectEqualStrings(expected_template, snap.env_paths[0]);
    try std.testing.expectEqualStrings(local_path, snap.env_paths[1]);
    try std.testing.expectEqual(@as(usize, 1), snap.additional_workspaces.len);
    try std.testing.expectEqualStrings("/host/a", snap.additional_workspaces[0].path);
    try std.testing.expect(snap.additional_workspaces[0].read_only);
}

test "FLD-STR-001.E1 atomic write faults leave previous sbxenv intact with no stray temp file" {
    // @test(FLD-STR-001.E1#7520aeac)
    const allocator = std.testing.allocator;
    const original =
        \\schemaVersion: 1
        \\name: original
        \\agent: claude
        \\workspace: .
        \\
    ;
    const cases = [_]struct { fault: Fault, expected: anyerror }{
        .{ .fault = .temp_create, .expected = error.WriteFailed },
        .{ .fault = .write, .expected = error.WriteFailed },
        .{ .fault = .fsync, .expected = error.FsyncFailed },
        .{ .fault = .rename, .expected = error.RenameFailed },
    };
    for (cases) |case| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
        try tmp.dir.createDirPath(std.testing.io, "data");
        const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
        defer allocator.free(local_path);
        const data_path = try testAbsPath(&tmp, allocator, "data");
        defer allocator.free(data_path);

        var store = Store{ .hooks = .{ .fault = case.fault } };
        try std.testing.expectError(case.expected, store.writeLocal(std.testing.io, allocator, .{
            .local_path = local_path,
            .agent = "claude",
            .derived_name = "changed",
            .additional_workspaces = &.{.{ .path = data_path }},
        }));
        const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
        defer allocator.free(after);
        try std.testing.expectEqualStrings(original, after);
        try std.testing.expect(!try listHasTempFile(tmp.dir));

        // The vtable seam maps detailed write failures onto EnvStoreError.WriteFailed.
        var vtable_store = Store{ .hooks = .{ .fault = case.fault } };
        const es = vtable_store.asEnvStore();
        try std.testing.expectError(error.WriteFailed, es.writeLocal(std.testing.io, allocator, .{
            .local_path = local_path,
            .agent = "claude",
            .derived_name = "changed",
            .additional_workspaces = &.{.{ .path = data_path }},
        }));
    }
}

test "FLD-STR-001.E2 malformed local YAML is rejected leaving file untouched" {
    // @test(FLD-STR-001.E2#a60cce5d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const malformed = "schemaVersion: [unclosed\nagent: claude\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = malformed });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const store = Store{};
    try std.testing.expectError(error.MalformedEnvironment, store.readMerged(std.testing.io, allocator, local_path, null));
    try std.testing.expectError(error.MalformedEnvironment, store.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .derived_name = "demo",
        .additional_workspaces = &.{},
    }));
    const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(after);
    try std.testing.expectEqualStrings(malformed, after);
    try std.testing.expect(!try listHasTempFile(tmp.dir));
}

test "FLD-STR-001.I7 validates host, realpath canonical and container target paths before write" {
    // @test(FLD-STR-001.I7#bf29ba59)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const original = "schemaVersion: 1\nname: original\nagent: claude\nworkspace: .\n";
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    try tmp.dir.createDirPath(std.testing.io, "good");
    try tmp.dir.createDirPath(std.testing.io, "bad:target");
    try tmp.dir.symLink(std.testing.io, "bad:target", "link", .{});
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const good_path = try testAbsPath(&tmp, allocator, "good");
    defer allocator.free(good_path);
    const link_path = try testAbsPath(&tmp, allocator, "link");
    defer allocator.free(link_path);
    const missing_path = try testAbsPath(&tmp, allocator, "missing");
    defer allocator.free(missing_path);

    const store = Store{};
    const bad_mounts = [_]terminal.cli.WorkspaceMount{
        .{ .path = "-bad" },
        .{ .path = "/tmp/bad\x01path" },
        .{ .path = missing_path },
        .{ .path = link_path },
        .{ .path = good_path, .target = "/target/../etc" },
        .{ .path = good_path, .target = "relative" },
    };
    for (bad_mounts) |mount| {
        try std.testing.expectError(error.WriteFailed, store.writeLocal(std.testing.io, allocator, .{
            .local_path = local_path,
            .agent = "claude",
            .derived_name = "changed",
            .additional_workspaces = &.{mount},
        }));
        const after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
        defer allocator.free(after);
        try std.testing.expectEqualStrings(original, after);
    }

    try store.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .derived_name = "changed",
        .additional_workspaces = &.{.{ .path = good_path, .target = "/workspace/good" }},
    });
    const updated = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(updated);
    var doc = try yaml_codec.Document.parse(allocator, updated);
    defer doc.deinit(allocator);
    const saved = try doc.additionalWorkspaces(allocator);
    defer {
        for (saved) |*m| m.deinit(allocator);
        allocator.free(saved);
    }
    try std.testing.expectEqual(@as(usize, 1), saved.len);
    try std.testing.expectEqualStrings(good_path, saved[0].path);
    try std.testing.expectEqualStrings("/workspace/good", saved[0].target.?);
}

test "FLD-STR-001.I5 updates preserve header, file name, workspace clone, sections and writableEnvFiles false" {
    // @test(FLD-STR-001.I5#a175150d)
    // @test(FLD-STR-001.I6#64748f7d)
    // @test(FLD-STR-001.I4#4239a88c)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: declared-name
        \\agent: claude
        \\workspace:
        \\  path: .
        \\  clone: true
        \\kits:
        \\  - go
        \\sandboxOptions:
        \\  writableEnvFiles: true
        \\  profile: strict
        \\additionalWorkspaces:
        \\  - "/host/shorthand:ro"
        \\
        ,
    });
    try tmp.dir.createDirPath(std.testing.io, "extra");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const extra_path = try testAbsPath(&tmp, allocator, "extra");
    defer allocator.free(extra_path);

    const store = Store{};
    try store.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .cli_name = "temporary-cli-name",
        .derived_name = "derived-name",
        .additional_workspaces = &.{.{ .path = extra_path }},
    });
    const updated = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(updated);
    try std.testing.expect(std.mem.startsWith(u8, updated, "# perithek-template: team.yaml\n"));
    try std.testing.expect(std.mem.indexOf(u8, updated, "name: declared-name") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "temporary-cli-name") == null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "clone: true") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "profile: strict") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "writableEnvFiles: true") == null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "path: /host/shorthand") != null);

    var doc = try yaml_codec.Document.parse(allocator, updated);
    defer doc.deinit(allocator);
    const mounts = try doc.additionalWorkspaces(allocator);
    defer {
        for (mounts) |*m| m.deinit(allocator);
        allocator.free(mounts);
    }
    try std.testing.expectEqual(@as(usize, 2), mounts.len);
    try std.testing.expectEqualStrings("/host/shorthand", mounts[0].path);
    try std.testing.expect(mounts[0].read_only);
    try std.testing.expectEqualStrings(extra_path, mounts[1].path);
}

test "FLD-STR-001.I5 existing template overlay write preserves header and template-owned fields" {
    // @test(FLD-STR-001.I5#a175150d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: team.yaml\nkits:\n  - go\n",
    });
    try tmp.dir.createDirPath(std.testing.io, "extra");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const extra_path = try testAbsPath(&tmp, allocator, "extra");
    defer allocator.free(extra_path);

    const store = Store{};
    try store.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "opencode",
        .cli_name = "temporary-name",
        .derived_name = "derived-name",
        .additional_workspaces = &.{.{ .path = extra_path, .read_only = true }},
    });
    const updated = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(updated);
    try std.testing.expect(std.mem.startsWith(u8, updated, "# perithek-template: team.yaml\n"));
    try std.testing.expect(std.mem.indexOf(u8, updated, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "name:") == null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "agent:") == null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "workspace:") == null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "schemaVersion:") == null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "writableEnvFiles: false") != null);
    try std.testing.expect(std.mem.indexOf(u8, updated, "readOnly: true") != null);
}

test "FLD-STR-001 OOM: readMerged cleans up local and template allocations on failure" {
    // @test(FLD-STR-001.I5#a175150d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data =
        \\schemaVersion: 1
        \\name: from-template
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: /host/a
        \\    readOnly: true
        \\
        ,
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: team.yaml\nschemaVersion: 1\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    const Runner = struct {
        fn run(a: std.mem.Allocator, lp: []const u8, td: []const u8) !void {
            const store = Store{};
            var snap = try store.readMerged(std.testing.io, a, lp, td);
            defer snap.deinit(a);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{ local_path, templates_dir });
}

test "FLD-STR-001.I1 envStore seam writes fresh local file with defaults and reads merged snapshot" {
    // @test(FLD-STR-001.I1#be3ad2ba)
    // @test(FLD-STR-001.I4#4239a88c)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var store = Store{};
    const es = store.asEnvStore();
    try es.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .cli_name = "fresh-name",
        .derived_name = "derived",
        .additional_workspaces = &.{},
    });
    const written = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try std.testing.expect(std.mem.indexOf(u8, written, "schemaVersion: 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "name: fresh-name") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "agent: claude") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "workspace: .") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "writableEnvFiles: false") != null);

    var snap = try es.readMerged(std.testing.io, allocator, local_path, null);
    defer snap.deinit(allocator);
    try std.testing.expect(snap.local_exists);
    try std.testing.expectEqualStrings("fresh-name", snap.name.?);
    try std.testing.expectEqualStrings("claude", snap.agent.?);
    try std.testing.expectEqualStrings(".", snap.primary_workspace.?);
    try std.testing.expectEqual(@as(usize, 1), snap.env_paths.len);
    try std.testing.expectEqualStrings(local_path, snap.env_paths[0]);
}

test "FLD-STR-001.I2 readMerged merges template and local additionalWorkspaces with later-wins dedup" {
    // @test(FLD-STR-001.I2#ddf5179e)
    // @test(FLD-STR-001.I5#a175150d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data =
        \\schemaVersion: 1
        \\name: from-template
        \\agent: claude
        \\workspace: .
        \\additionalWorkspaces:
        \\  - path: /host/template-only
        \\  - path: /host/template-shared
        \\    target: /shared
        \\
        ,
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\additionalWorkspaces:
        \\  - path: /host/local-only
        \\  - path: /host/local-override
        \\    target: /shared
        \\  - path: /host/template-only
        \\
        ,
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    const store = Store{};
    var snap = try store.readMerged(std.testing.io, allocator, local_path, templates_dir);
    defer snap.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), snap.additional_workspaces.len);
    try std.testing.expectEqualStrings("/host/local-only", snap.additional_workspaces[0].path);
    try std.testing.expectEqualStrings("/host/local-override", snap.additional_workspaces[1].path);
    try std.testing.expectEqualStrings("/shared", snap.additional_workspaces[1].target.?);
    try std.testing.expectEqualStrings("/host/template-only", snap.additional_workspaces[2].path);
}

test "FLD-TPL-001.E1 readMerged returns typed errors for absent/malformed templates and null templates_dir" {
    // @test(FLD-TPL-001.E1#29556af3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: team.yaml\nschemaVersion: 1\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);

    const store = Store{};
    try std.testing.expectError(error.ReadFailed, store.readMerged(std.testing.io, allocator, local_path, null));
    try std.testing.expectError(error.ReadFailed, store.readMerged(std.testing.io, allocator, local_path, templates_dir));

    try tmp.dir.createDirPath(std.testing.io, "templates");
    try std.testing.expectError(error.ReadFailed, store.readMerged(std.testing.io, allocator, local_path, templates_dir));

    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: [unclosed\na: 1\n",
    });
    try std.testing.expectError(error.MalformedEnvironment, store.readMerged(std.testing.io, allocator, local_path, templates_dir));
}

test "FLD-STR-001.I5 FLD-POL-001.I3 readMerged prefers sidecar template and falls back to legacy header" {
    // @test(FLD-STR-001.I5#a175150d)
    // @test(FLD-POL-001.I3#74a2488c)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: sidecar-template\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/legacy.yaml",
        .data = "schemaVersion: 1\nname: legacy-template\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "# perithek-template: legacy.yaml\nschemaVersion: 1\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: \"team.yaml\"\npolicies:\n  allow:\n    - api.github.com\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const expected_team = try std.fmt.allocPrint(allocator, "{s}/team.yaml", .{templates_dir});
    defer allocator.free(expected_team);
    const expected_legacy = try std.fmt.allocPrint(allocator, "{s}/legacy.yaml", .{templates_dir});
    defer allocator.free(expected_legacy);

    const store = Store{};
    var snap = try store.readMerged(std.testing.io, allocator, local_path, templates_dir);
    defer snap.deinit(allocator);
    try std.testing.expectEqualStrings("sidecar-template", snap.name.?);
    try std.testing.expectEqual(@as(usize, 2), snap.env_paths.len);
    try std.testing.expectEqualStrings(expected_team, snap.env_paths[0]);
    try std.testing.expectEqualStrings(local_path, snap.env_paths[1]);

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: \"1\"\n" });
    var fallback = try store.readMerged(std.testing.io, allocator, local_path, templates_dir);
    defer fallback.deinit(allocator);
    try std.testing.expectEqualStrings("legacy-template", fallback.name.?);
    try std.testing.expectEqualStrings(expected_legacy, fallback.env_paths[0]);

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = "schemaVersion: [unclosed\n" });
    try std.testing.expectError(error.MalformedEnvironment, store.readMerged(std.testing.io, allocator, local_path, templates_dir));
}

test "FLD-POL-001.I4 writeLocal leaves sbxenv clean and does not touch sidecar policies" {
    // @test(FLD-POL-001.I4#067802ea)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data =
        \\schemaVersion: 1
        \\name: clean
        \\agent: claude
        \\workspace: .
        \\sandboxOptions:
        \\  writableEnvFiles: false
        \\
        ,
    });
    const sidecar_text =
        \\schemaVersion: "1"
        \\template: "team.yaml"
        \\policies:
        \\  allow:
        \\    - "api.github.com"
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = ".perithek.yaml", .data = sidecar_text });
    try tmp.dir.createDirPath(std.testing.io, "extra");
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const extra_path = try testAbsPath(&tmp, allocator, "extra");
    defer allocator.free(extra_path);

    const store = Store{};
    try store.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .derived_name = "clean",
        .additional_workspaces = &.{.{ .path = extra_path, .read_only = true }},
    });
    const sbxenv_after = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(sbxenv_after);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after, "policies:") == null);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after, "# perithek-policy:") == null);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after, "network:") == null);
    try std.testing.expect(std.mem.indexOf(u8, sbxenv_after, "writableEnvFiles: false") != null);
    const sidecar_after = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(sidecar_after);
    try std.testing.expectEqualStrings(sidecar_text, sidecar_after);
}

test "REVIEW-BUG folders relative mount resolves against process cwd instead of local_path directory" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "project/relmount_review");
    const local_path = try testAbsPath(&tmp, allocator, "project/sbxenv.yaml");
    defer allocator.free(local_path);
    const mount_path = try testAbsPath(&tmp, allocator, "project/relmount_review");
    defer allocator.free(mount_path);
    const store_inst = Store{};
    try store_inst.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .derived_name = "demo",
        .additional_workspaces = &.{.{ .path = "relmount_review" }},
    });
    const written = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, local_path, allocator, .limited(65536));
    defer allocator.free(written);
    try std.testing.expect(std.mem.indexOf(u8, written, mount_path) != null);
}

test "REVIEW-BUG folders writeLocal maps invalid schema serialization to WriteFailed" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\nports:\n  - sandbox: 99999\n",
    });
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const store_inst = Store{};
    try std.testing.expectError(error.MalformedEnvironment, store_inst.writeLocal(std.testing.io, allocator, .{
        .local_path = local_path,
        .agent = "claude",
        .derived_name = "demo",
        .additional_workspaces = &.{},
    }));
}
