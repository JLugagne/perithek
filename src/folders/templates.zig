const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const store = @import("store.zig");
const sidecar_mod = @import("sidecar.zig");
const yaml_codec = @import("yaml_codec.zig");

/// Materialization mode for a selected startup template candidate (`FLD-TPL-001`).
pub const Mode = enum {
    /// Inherit the templates-directory file via a `# perithek-template:` header.
    override,
    /// Write a standalone local `sbxenv.yaml` without a template header.
    copy,
};

/// Source category of a discovered startup template candidate.
pub const CandidateKind = enum {
    template_dir,
    home,
    minimal_blank,
};

/// Maximum sanitized bytes retained for a template YAML preview.
pub const max_preview_bytes: usize = 4096;
const max_preview_lines: usize = 128;
const max_template_bytes: usize = 1024 * 1024;
/// Display label for the host `~/.sbxenv.yaml` candidate.
pub const home_display_name = "~/.sbxenv.yaml";
/// Display label for the standalone minimal blank candidate.
pub const minimal_display_name = "Minimal blank";

/// Explicit error set for template discovery.
pub const DiscoveryError = error{OutOfMemory};

/// One startup template candidate with sanitized preview and declared agent.
pub const Candidate = struct {
    kind: CandidateKind,
    display_name: []u8,
    filename: ?[]u8 = null,
    source_path: ?[]u8 = null,
    preview: []u8 = &.{},
    declared_agent: ?[]u8 = null,
    read_failed: bool = false,

    /// Frees all owned candidate strings and preview bytes.
    pub fn deinit(self: *Candidate, allocator: std.mem.Allocator) void {
        if (self.filename) |f| allocator.free(f);
        if (self.source_path) |p| allocator.free(p);
        if (self.declared_agent) |a| allocator.free(a);
        allocator.free(self.preview);
        allocator.free(self.display_name);
        self.* = undefined;
    }
};

/// Ordered template discovery result plus absent-directory hint flag (`E2`).
pub const Discovery = struct {
    items: []Candidate = &.{},
    templates_dir_absent: bool = false,

    /// Frees every candidate in the discovery list.
    pub fn deinit(self: *Discovery, allocator: std.mem.Allocator) void {
        for (self.items) |*item| item.deinit(allocator);
        allocator.free(self.items);
        self.* = .{};
    }
};

fn isYamlFilename(name: []const u8) bool {
    return std.mem.endsWith(u8, name, ".yaml") or std.mem.endsWith(u8, name, ".yml");
}

fn joinSlashPath(allocator: std.mem.Allocator, base: []const u8, name: []const u8) DiscoveryError![]u8 {
    const trimmed = std.mem.trimEnd(u8, base, "/");
    if (trimmed.len == 0) {
        return std.fmt.allocPrint(allocator, "/{s}", .{name}) catch return error.OutOfMemory;
    }
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ trimmed, name }) catch return error.OutOfMemory;
}

fn utf8Prefix(text: []const u8, max_len: usize) []const u8 {
    var i: usize = 0;
    while (i < text.len) {
        const len = std.unicode.utf8ByteSequenceLength(text[i]) catch 1;
        const take = @min(len, text.len - i);
        if (i + take > max_len) break;
        i += take;
    }
    return text[0..i];
}

fn sanitizePreview(allocator: std.mem.Allocator, raw: []const u8) DiscoveryError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    var line_count: usize = 0;
    while (lines.next()) |raw_line| {
        if (line_count >= max_preview_lines or out.items.len >= max_preview_bytes) break;
        const line = if (raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;
        const clean = security.display.sanitizeUiText(allocator, line) catch return error.OutOfMemory;
        defer allocator.free(clean);
        if (line_count > 0) {
            if (out.items.len >= max_preview_bytes) break;
            out.append(allocator, '\n') catch return error.OutOfMemory;
        }
        const remaining = max_preview_bytes - out.items.len;
        const take = utf8Prefix(clean, remaining);
        out.appendSlice(allocator, take) catch return error.OutOfMemory;
        line_count += 1;
        if (take.len < clean.len) break;
    }
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn buildFileCandidate(
    allocator: std.mem.Allocator,
    io: std.Io,
    kind: CandidateKind,
    display_name: []const u8,
    source_path: []const u8,
    filename: ?[]const u8,
) DiscoveryError!Candidate {
    var candidate = Candidate{
        .kind = kind,
        .display_name = allocator.dupe(u8, display_name) catch return error.OutOfMemory,
    };
    errdefer candidate.deinit(allocator);
    if (filename) |name| {
        candidate.filename = allocator.dupe(u8, name) catch return error.OutOfMemory;
    }
    candidate.source_path = allocator.dupe(u8, source_path) catch return error.OutOfMemory;

    const bytes_opt: ?[]u8 = blk: {
        const bytes = std.Io.Dir.cwd().readFileAlloc(
            io,
            source_path,
            allocator,
            .limited(max_template_bytes),
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => break :blk null,
        };
        break :blk bytes;
    };
    if (bytes_opt) |bytes| {
        defer allocator.free(bytes);
        candidate.preview = try sanitizePreview(allocator, bytes);
        const doc_opt: ?yaml_codec.Document = blk: {
            const parsed = yaml_codec.Document.parse(allocator, bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => break :blk null,
            };
            break :blk parsed;
        };
        if (doc_opt) |doc_value| {
            var parsed = doc_value;
            defer parsed.deinit(allocator);
            if (parsed.agent()) |agent| {
                if (agent.len > 0) {
                    candidate.declared_agent = allocator.dupe(u8, agent) catch return error.OutOfMemory;
                }
            }
        }
    } else {
        candidate.read_failed = true;
        candidate.preview = allocator.dupe(u8, "") catch return error.OutOfMemory;
    }
    return candidate;
}

/// Discovers startup template candidates: sorted template-dir YAML files, then
/// host `~/.sbxenv.yaml` when present, then `Minimal blank`.
/// @implements(FLD-TPL-001#36e0f73f)
/// @implements(FLD-TPL-001.I2#bb73187e)
/// @implements(FLD-TPL-001.I4#523e4304)
/// @implements(FLD-TPL-001.E2#319b78e3)
pub fn discover(
    allocator: std.mem.Allocator,
    io: std.Io,
    templates_dir: ?[]const u8,
    home: []const u8,
) DiscoveryError!Discovery {
    var items: std.ArrayList(Candidate) = .empty;
    errdefer {
        for (items.items) |*item| item.deinit(allocator);
        items.deinit(allocator);
    }
    var templates_dir_absent = true;

    if (templates_dir) |dir_path| {
        if (dir_path.len > 0) {
            if (std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true })) |opened| {
                var dir = opened;
                defer dir.close(io);
                templates_dir_absent = false;

                var names: std.ArrayList([]u8) = .empty;
                defer {
                    for (names.items) |name| allocator.free(name);
                    names.deinit(allocator);
                }
                var iterator = dir.iterate();
                while (true) {
                    const entry_opt = iterator.next(io) catch break;
                    const entry = entry_opt orelse break;
                    if (!isYamlFilename(entry.name)) continue;
                    yaml_codec.validateTemplateFilename(entry.name) catch continue;
                    const stat = dir.statFile(io, entry.name, .{ .follow_symlinks = true }) catch continue;
                    if (stat.kind != .file) continue;
                    const copy = allocator.dupe(u8, entry.name) catch return error.OutOfMemory;
                    names.append(allocator, copy) catch {
                        allocator.free(copy);
                        return error.OutOfMemory;
                    };
                }
                std.mem.sort([]u8, names.items, {}, struct {
                    fn lessThan(_: void, a: []u8, b: []u8) bool {
                        return std.mem.lessThan(u8, a, b);
                    }
                }.lessThan);

                for (names.items) |name| {
                    const source_path = try joinSlashPath(allocator, dir_path, name);
                    defer allocator.free(source_path);
                    const candidate = try buildFileCandidate(
                        allocator,
                        io,
                        .template_dir,
                        name,
                        source_path,
                        name,
                    );
                    items.append(allocator, candidate) catch {
                        var owned = candidate;
                        owned.deinit(allocator);
                        return error.OutOfMemory;
                    };
                }
            } else |_| {
                templates_dir_absent = true;
            }
        }
    }

    if (home.len > 0) {
        const home_path = try joinSlashPath(allocator, home, ".sbxenv.yaml");
        defer allocator.free(home_path);
        const stat_result = std.Io.Dir.cwd().statFile(io, home_path, .{ .follow_symlinks = true }) catch null;
        if (stat_result) |stat| {
            if (stat.kind == .file) {
                const candidate = try buildFileCandidate(
                    allocator,
                    io,
                    .home,
                    home_display_name,
                    home_path,
                    null,
                );
                items.append(allocator, candidate) catch {
                    var owned = candidate;
                    owned.deinit(allocator);
                    return error.OutOfMemory;
                };
            }
        }
    }

    var minimal = Candidate{
        .kind = .minimal_blank,
        .display_name = allocator.dupe(u8, minimal_display_name) catch return error.OutOfMemory,
    };
    minimal.preview = allocator.dupe(u8, "schemaVersion: 1\nworkspace: .\n") catch {
        allocator.free(minimal.display_name);
        return error.OutOfMemory;
    };
    items.append(allocator, minimal) catch {
        var owned = minimal;
        owned.deinit(allocator);
        return error.OutOfMemory;
    };

    return .{
        .items = items.toOwnedSlice(allocator) catch return error.OutOfMemory,
        .templates_dir_absent = templates_dir_absent,
    };
}

/// Explicit error set for template materialization.
pub const MaterializeError = error{
    OutOfMemory,
    InvalidAgentName,
    InvalidTemplate,
    TemplateReadFailed,
    MalformedTemplate,
    InvalidSandboxName,
    InvalidWorkspaceMount,
    WriteFailed,
};

/// Inputs for atomic template materialization into a local `sbxenv.yaml`.
pub const MaterializeOptions = struct {
    local_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    candidate: *const Candidate,
    mode: Mode,
    agent: []const u8,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8,
    additional_workspaces: []const terminal.cli.WorkspaceMount = &.{},
    hooks: store.Hooks = .{},
};

/// Owned launch env paths returned by successful template materialization.
pub const Materialized = struct {
    env_paths: [][]u8 = &.{},

    /// Frees the returned environment path list.
    pub fn deinit(self: *Materialized, allocator: std.mem.Allocator) void {
        for (self.env_paths) |path| allocator.free(path);
        allocator.free(self.env_paths);
        self.* = .{};
    }
};

fn mapCodecError(err: yaml_codec.Error) MaterializeError {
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
        => error.MalformedTemplate,
        error.SerializationFailed => error.WriteFailed,
    };
}

fn mapSidecarUpdateError(err: sidecar_mod.Error) MaterializeError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidTemplate => error.InvalidTemplate,
        else => error.WriteFailed,
    };
}

const SidecarUpdate = struct {
    state: ?sidecar_mod.Sidecar = null,
    bytes: ?[]u8 = null,
    path: ?[]u8 = null,
    delete_file: bool = false,
    allocator: std.mem.Allocator,
    state_owned: bool = false,

    fn deinit(self: *SidecarUpdate) void {
        const allocator = self.allocator;
        if (self.bytes) |bytes| allocator.free(bytes);
        if (self.path) |path| allocator.free(path);
        self.bytes = null;
        self.path = null;
        self.delete_file = false;
        if (self.state_owned) {
            if (self.state) |*state| state.deinit(allocator);
            self.state = null;
            self.state_owned = false;
        }
    }
};

fn prepareSidecarUpdate(
    io: std.Io,
    allocator: std.mem.Allocator,
    local_path: []const u8,
    mode: Mode,
    template_filename: ?[]const u8,
) sidecar_mod.Error!SidecarUpdate {
    var update = SidecarUpdate{ .allocator = allocator };
    errdefer update.deinit();
    var loaded = try sidecar_mod.readLocal(io, allocator, local_path);
    if (loaded) |state| {
        update.state = state;
        loaded = null;
        update.state_owned = true;
    }
    if (mode == .override) {
        if (!update.state_owned) {
            update.state = sidecar_mod.Sidecar.initEmpty();
            update.state_owned = true;
        }
        try update.state.?.setTemplate(allocator, template_filename.?);
        update.bytes = try update.state.?.serialize(allocator);
        update.path = try sidecar_mod.sidecarPath(allocator, local_path);
    } else if (update.state_owned) {
        update.state.?.clearTemplate(allocator);
        if (update.state.?.isActive()) {
            update.bytes = try update.state.?.serialize(allocator);
        } else {
            update.delete_file = true;
        }
        update.path = try sidecar_mod.sidecarPath(allocator, local_path);
    }
    return update;
}

fn loadCopyDocument(
    allocator: std.mem.Allocator,
    io: std.Io,
    candidate: *const Candidate,
) MaterializeError!yaml_codec.Document {
    if (candidate.kind == .minimal_blank) {
        return yaml_codec.Document.initEmpty(allocator) catch return error.OutOfMemory;
    }
    const source_path = candidate.source_path orelse return error.TemplateReadFailed;
    const bytes = std.Io.Dir.cwd().readFileAlloc(
        io,
        source_path,
        allocator,
        .limited(max_template_bytes),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.TemplateReadFailed,
    };
    defer allocator.free(bytes);
    return yaml_codec.Document.parse(allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedTemplate,
    };
}

/// Atomically materializes the selected template candidate into `local_path`.
/// The same candidate metadata is used by the WYSIWYG editor initializer.
/// Returns the ordered launch environment paths (`[template, local]` for
/// override or `[local]` for copy/blank).
/// @implements(FLD-TPL-001.I4#523e4304)
/// @implements(FLD-TPL-001.I5#3fe56d76)
/// @implements(FLD-TPL-001.I6#9d49f10f)
/// @implements(FLD-TPL-001.I7#797b6dd9)
/// @implements(FLD-TPL-001.I8#d4422a23)
/// @implements(FLD-TPL-001.I9#d3f1003c)
/// @implements(FLD-TPL-001.E1#29556af3)
pub fn materialize(
    allocator: std.mem.Allocator,
    io: std.Io,
    options: MaterializeOptions,
) MaterializeError!Materialized {
    if (!terminal.cli.validateAgentName(options.agent)) return error.InvalidAgentName;

    const resolved_name = sandbox.naming.resolve(.{
        .cli_name = options.cli_name,
        .sbxenv_name = null,
        .agent = options.agent,
        .workdir_basename = options.workdir_basename,
    }) catch return error.InvalidSandboxName;

    var template_filename: ?[]const u8 = null;
    if (options.mode == .override) {
        if (options.candidate.kind != .template_dir) return error.InvalidTemplate;
        const filename = options.candidate.filename orelse options.candidate.display_name;
        yaml_codec.validateTemplateFilename(filename) catch return error.InvalidTemplate;
        const templates_dir = options.templates_dir orelse return error.InvalidTemplate;
        if (templates_dir.len == 0) return error.InvalidTemplate;
        template_filename = filename;
    }

    const canonical_mounts = store.canonicalizeRequestMountsForLocal(
        allocator,
        io,
        options.local_path,
        options.additional_workspaces,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidWorkspaceMount,
    };
    defer {
        for (canonical_mounts) |*mount| mount.deinit(allocator);
        allocator.free(canonical_mounts);
    }

    var doc = if (options.mode == .copy)
        try loadCopyDocument(allocator, io, options.candidate)
    else
        yaml_codec.Document.initEmpty(allocator) catch return error.OutOfMemory;
    defer doc.deinit(allocator);

    if (options.mode == .override) {
        doc.setTemplate(allocator, template_filename.?) catch |err| return mapCodecError(err);
    } else {
        // Copy/blank materialization is standalone: never inherit a template header.
        doc.clearTemplate(allocator);
    }
    doc.setSchemaVersion(allocator, "1") catch |err| return mapCodecError(err);
    doc.setAgent(allocator, options.agent) catch |err| return mapCodecError(err);
    doc.setName(allocator, resolved_name.slice()) catch |err| return mapCodecError(err);
    if (doc.workspaceClone()) {
        doc.setWorkspaceObject(allocator, ".", true) catch |err| return mapCodecError(err);
    } else {
        doc.setWorkspace(allocator, ".") catch |err| return mapCodecError(err);
    }
    doc.addWorkspaces(allocator, canonical_mounts) catch |err| return mapCodecError(err);
    doc.setWritableEnvFilesFalse(allocator) catch |err| return mapCodecError(err);

    const yaml_bytes = doc.serialize(allocator) catch |err| return mapCodecError(err);
    defer allocator.free(yaml_bytes);

    const path_count: usize = if (options.mode == .override) 2 else 1;
    const env_paths = allocator.alloc([]u8, path_count) catch return error.OutOfMemory;
    var filled_paths: usize = 0;
    errdefer {
        for (env_paths[0..filled_paths]) |path| allocator.free(path);
        allocator.free(env_paths);
    }
    if (options.mode == .override) {
        const templates_dir = options.templates_dir.?;
        env_paths[0] = joinSlashPath(allocator, templates_dir, template_filename.?) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        };
        filled_paths = 1;
        env_paths[1] = allocator.dupe(u8, options.local_path) catch return error.OutOfMemory;
        filled_paths = 2;
    } else {
        env_paths[0] = allocator.dupe(u8, options.local_path) catch return error.OutOfMemory;
        filled_paths = 1;
    }

    var sidecar_scratch: [256 * 1024]u8 = undefined;
    var scratch_fba = std.heap.FixedBufferAllocator.init(&sidecar_scratch);
    var sidecar_update: SidecarUpdate = undefined;
    if (options.mode == .override) {
        sidecar_update = prepareSidecarUpdate(io, allocator, options.local_path, .override, template_filename.?) catch |err| return mapSidecarUpdateError(err);
    } else {
        if (prepareSidecarUpdate(io, scratch_fba.allocator(), options.local_path, .copy, null)) |update| {
            sidecar_update = update;
        } else |err| switch (err) {
            error.OutOfMemory => {
                sidecar_update = prepareSidecarUpdate(io, allocator, options.local_path, .copy, null) catch |err2| return mapSidecarUpdateError(err2);
            },
            else => return mapSidecarUpdateError(err),
        }
    }
    defer sidecar_update.deinit();

    store.atomicWrite(io, allocator, options.local_path, yaml_bytes, options.hooks) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.WriteFailed,
    };

    if (sidecar_update.bytes) |bytes| {
        sidecar_mod.atomicWrite(io, allocator, sidecar_update.path.?, bytes, options.hooks) catch |err| return mapSidecarUpdateError(err);
    } else if (sidecar_update.delete_file) {
        std.Io.Dir.cwd().deleteFile(io, sidecar_update.path.?) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return error.WriteFailed,
        };
    }

    return .{ .env_paths = env_paths };
}

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

test "FLD-TPL-001.I2 discovery sorts yaml/yml regular files and symlinks, skips bad entries, then home and minimal blank" {
    // @test(FLD-TPL-001.I2#bb73187e)
    // @test(FLD-TPL-001.I8#d4422a23)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "templates/dir.yaml");
    try tmp.dir.createDirPath(std.testing.io, "home");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/b.yaml", .data = "agent: claude\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/a.yml", .data = "schemaVersion: 1\nagent: opencode\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/c.txt", .data = "not yaml\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/-bad.yaml", .data = "agent: claude\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/bad..name.yaml", .data = "agent: claude\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "home/.sbxenv.yaml", .data = "agent: claude\nkits: [go]\n" });
    try tmp.dir.symLink(std.testing.io, "a.yml", "templates/link.yaml", .{});
    try tmp.dir.symLink(std.testing.io, "missing.yaml", "templates/dead.yaml", .{});
    try tmp.dir.symLink(std.testing.io, "dir.yaml", "templates/dir-link.yaml", .{});

    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const home = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home);

    var discovery = try discover(allocator, std.testing.io, templates_dir, home);
    defer discovery.deinit(allocator);
    try std.testing.expect(!discovery.templates_dir_absent);
    try std.testing.expectEqual(@as(usize, 5), discovery.items.len);
    try std.testing.expectEqualStrings("a.yml", discovery.items[0].display_name);
    try std.testing.expectEqual(CandidateKind.template_dir, discovery.items[0].kind);
    try std.testing.expectEqualStrings("b.yaml", discovery.items[1].display_name);
    try std.testing.expectEqualStrings("link.yaml", discovery.items[2].display_name);
    try std.testing.expectEqualStrings("~/.sbxenv.yaml", discovery.items[3].display_name);
    try std.testing.expectEqual(CandidateKind.home, discovery.items[3].kind);
    try std.testing.expectEqualStrings("Minimal blank", discovery.items[4].display_name);
    try std.testing.expectEqual(CandidateKind.minimal_blank, discovery.items[4].kind);

    // Symlink resolves to the regular file and previews its content.
    try std.testing.expect(std.mem.indexOf(u8, discovery.items[2].preview, "agent: opencode") != null);
    try std.testing.expectEqualStrings("opencode", discovery.items[0].declared_agent.?);
    try std.testing.expectEqualStrings("claude", discovery.items[1].declared_agent.?);
}

test "FLD-TPL-001.I2 discovery includes only home and minimal blank with absent dir and sanitizes bounded preview" {
    // @test(FLD-TPL-001.I2#bb73187e)
    // @test(FLD-TPL-001.E2#319b78e3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "home");
    const home = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home);
    const missing_dir = try testAbsPath(&tmp, allocator, "no-such-templates");
    defer allocator.free(missing_dir);

    var absent = try discover(allocator, std.testing.io, missing_dir, home);
    defer absent.deinit(allocator);
    try std.testing.expect(absent.templates_dir_absent);
    try std.testing.expectEqual(@as(usize, 1), absent.items.len);
    try std.testing.expectEqualStrings("Minimal blank", absent.items[0].display_name);

    // Present ~/.sbxenv.yaml appears before minimal blank.
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "home/.sbxenv.yaml", .data = "agent: claude\n" });
    var with_home = try discover(allocator, std.testing.io, null, home);
    defer with_home.deinit(allocator);
    try std.testing.expect(with_home.templates_dir_absent);
    try std.testing.expectEqual(@as(usize, 2), with_home.items.len);
    try std.testing.expectEqualStrings("~/.sbxenv.yaml", with_home.items[0].display_name);
    try std.testing.expectEqualStrings("Minimal blank", with_home.items[1].display_name);

    // Adversarial preview payloads are stripped and oversized previews are bounded.
    try tmp.dir.createDirPath(std.testing.io, "templates");
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const big = try allocator.alloc(u8, 20000);
    defer allocator.free(big);
    @memset(big, 'x');
    const payload = try std.fmt.allocPrint(
        allocator,
        "# \x1b]2;HIDDEN-TITLE\x07\xe2\x80\xae\ncomment: {s}\n",
        .{big},
    );
    defer allocator.free(payload);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/hostile.yaml", .data = payload });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/agent.yaml", .data = "agent: vibe\nname: demo\n" });
    var hostile = try discover(allocator, std.testing.io, templates_dir, home);
    defer hostile.deinit(allocator);
    try std.testing.expectEqualStrings("agent.yaml", hostile.items[0].display_name);
    try std.testing.expectEqualStrings("vibe", hostile.items[0].declared_agent.?);
    const item = hostile.items[1];
    try std.testing.expectEqualStrings("hostile.yaml", item.display_name);
    try std.testing.expect(item.preview.len <= max_preview_bytes);
    try std.testing.expect(std.mem.indexOf(u8, item.preview, "HIDDEN-TITLE") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, item.preview, 0x1b) == null);
    try std.testing.expect(std.mem.indexOf(u8, item.preview, "\xe2\x80\xae") == null);
}

test "FLD-TPL-001.I8 property: template filename validation rejects separators, dotdot, controls and initial hyphen" {
    // @test(FLD-TPL-001.I8#d4422a23)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const raw = try testutil.randomAdversarialString(allocator, rng, 5);
            defer allocator.free(raw);
            const has_control = containsControl(raw);
            const invalid = raw.len == 0 or std.mem.eql(u8, raw, ".") or raw[0] == '-' or
                std.mem.indexOfScalar(u8, raw, '/') != null or
                std.mem.indexOfScalar(u8, raw, '\\') != null or
                std.mem.indexOf(u8, raw, "..") != null or has_control;
            const result = yaml_codec.validateTemplateFilename(raw);
            if (invalid) {
                try std.testing.expectError(error.InvalidTemplateHeader, result);
            } else {
                try result;
            }

            // Valid generated bare filenames always pass.
            var name_buf: [32]u8 = undefined;
            const stem_len = rng.intRangeAtMost(usize, 1, 12);
            const first_alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
            const rest_alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_-";
            for (0..stem_len) |i| {
                name_buf[i] = if (i == 0)
                    first_alphabet[rng.uintLessThan(usize, first_alphabet.len)]
                else
                    rest_alphabet[rng.uintLessThan(usize, rest_alphabet.len)];
            }
            const ext = if (rng.boolean()) ".yaml" else ".yml";
            @memcpy(name_buf[stem_len..][0..ext.len], ext);
            const candidate = name_buf[0 .. stem_len + ext.len];
            try yaml_codec.validateTemplateFilename(candidate);
        }

        fn containsControl(text: []const u8) bool {
            var i: usize = 0;
            while (i < text.len) : (i += 1) {
                const b = text[i];
                if (b < 0x20 or b == 0x7F) return true;
                if (b == 0xC2 and i + 1 < text.len and text[i + 1] >= 0x80 and text[i + 1] <= 0x9F) return true;
            }
            return false;
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "FLD-TPL-001.S1 I5 override materializes header, resolved fields, CLI name and additionalWorkspaces atomically" {
    // @integration(FLD-TPL-001.S1#b44c0a23)
    // @test(FLD-TPL-001.I5#3fe56d76)
    // @test(FLD-TPL-001.I6#9d49f10f)
    // @test(FLD-TPL-001.I9#d3f1003c)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "extra");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/zig.yaml",
        .data =
        \\schemaVersion: 1
        \\name: from-template-name
        \\agent: claude
        \\workspace: template-ws
        \\kits:
        \\  - zig
        \\
        ,
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const extra_path = try testAbsPath(&tmp, allocator, "extra");
    defer allocator.free(extra_path);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var discovery = try discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    const candidate = &discovery.items[0];
    try std.testing.expectEqualStrings("zig.yaml", candidate.display_name);

    const mounts = [_]terminal.cli.WorkspaceMount{
        .{ .path = extra_path, .read_only = true, .target = "/workspace/extra" },
    };
    var result = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .templates_dir = templates_dir,
        .candidate = candidate,
        .mode = .override,
        .agent = "claude",
        .cli_name = "api-box",
        .workdir_basename = "api",
        .additional_workspaces = &mounts,
    });
    defer result.deinit(allocator);

    const written = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try std.testing.expect(std.mem.startsWith(u8, written, "# perithek-template: zig.yaml\n"));
    var doc = try yaml_codec.Document.parse(allocator, written);
    defer doc.deinit(allocator);
    try std.testing.expectEqualStrings("zig.yaml", doc.templateFilename().?);
    try std.testing.expectEqualStrings("claude", doc.agent().?);
    try std.testing.expectEqualStrings("api-box", doc.name().?);
    try std.testing.expectEqualStrings(".", doc.primaryWorkspace().?);
    try std.testing.expect(std.mem.indexOf(u8, written, "from-template-name") == null);
    try std.testing.expect(std.mem.indexOf(u8, written, "template-ws") == null);
    try std.testing.expect(std.mem.indexOf(u8, written, "kits:") == null);
    try std.testing.expect(std.mem.indexOf(u8, written, "writableEnvFiles: false") != null);
    const parsed_mounts = try doc.additionalWorkspaces(allocator);
    defer {
        for (parsed_mounts) |*m| m.deinit(allocator);
        allocator.free(parsed_mounts);
    }
    try std.testing.expectEqual(@as(usize, 1), parsed_mounts.len);
    try std.testing.expectEqualStrings(extra_path, parsed_mounts[0].path);
    try std.testing.expect(parsed_mounts[0].read_only);
    try std.testing.expectEqualStrings("/workspace/extra", parsed_mounts[0].target.?);

    try std.testing.expectEqual(@as(usize, 2), result.env_paths.len);
    const expected_template = try std.fmt.allocPrint(allocator, "{s}/zig.yaml", .{templates_dir});
    defer allocator.free(expected_template);
    try std.testing.expectEqualStrings(expected_template, result.env_paths[0]);
    try std.testing.expectEqualStrings(local_path, result.env_paths[1]);
}

test "FLD-TPL-001.I5 override derives name from agent and workdir basename and supports open-ended agents" {
    // @test(FLD-TPL-001.I5#3fe56d76)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: never-use-agent-name\nagent: claude\nworkspace: /bad\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var discovery = try discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);

    for ([_][]const u8{ "vibe", "pi", "claude", "opencode" }) |agent_name| {
        var result = try materialize(allocator, std.testing.io, .{
            .local_path = local_path,
            .templates_dir = templates_dir,
            .candidate = &discovery.items[0],
            .mode = .override,
            .agent = agent_name,
            .workdir_basename = "My__App",
        });
        result.deinit(allocator);
        const written = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
        defer allocator.free(written);
        var doc = try yaml_codec.Document.parse(allocator, written);
        defer doc.deinit(allocator);
        try std.testing.expectEqualStrings(agent_name, doc.agent().?);
        const expected_name = try std.fmt.allocPrint(allocator, "{s}-my-app", .{agent_name});
        defer allocator.free(expected_name);
        try std.testing.expectEqualStrings(expected_name, doc.name().?);
        try std.testing.expect(!std.mem.eql(u8, "never-use-agent-name", doc.name().?));
        const mounts = try doc.additionalWorkspaces(allocator);
        defer allocator.free(mounts);
        try std.testing.expectEqual(@as(usize, 0), mounts.len);

        // Rewind local file each iteration by removing it.
        try tmp.dir.deleteFile(std.testing.io, "sbxenv.yaml");
    }
}

test "FLD-TPL-001.S2 I4 I7 I9 copy home sbxenv preserves sections, overrides identity fields, skips static secrets and env paths" {
    // @integration(FLD-TPL-001.S2#72fbac2c)
    // @test(FLD-TPL-001.I4#523e4304)
    // @test(FLD-TPL-001.I7#797b6dd9)
    // @test(FLD-TPL-001.I9#d3f1003c)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "home");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "home/.sbxenv.yaml",
        .data =
        \\# perithek-template: should-not-leak.yaml
        \\schemaVersion: 1
        \\name: source-name
        \\agent: source-agent
        \\workspace:
        \\  path: source-ws
        \\  clone: true
        \\kits:
        \\  - go
        \\env:
        \\  FOO: bar
        \\ports:
        \\  - sandbox: 80
        \\    host: 8080
        \\    protocol: tcp
        \\args:
        \\  - --verbose
        \\secrets:
        \\  api:
        \\    command: op read op://api
        \\  legacy:
        \\    value: super-secret-value
        \\
        ,
    });
    const home = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var discovery = try discover(allocator, std.testing.io, null, home);
    defer discovery.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), discovery.items.len);
    const home_candidate = &discovery.items[0];
    try std.testing.expectEqual(CandidateKind.home, home_candidate.kind);

    // I4: override mode is rejected for ~/.sbxenv.yaml and writes nothing.
    try std.testing.expectError(error.InvalidTemplate, materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .candidate = home_candidate,
        .mode = .override,
        .agent = "claude",
        .workdir_basename = "api",
    }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024)));

    var result = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .candidate = home_candidate,
        .mode = .copy,
        .agent = "claude",
        .workdir_basename = "api",
    });
    defer result.deinit(allocator);

    const written = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try std.testing.expect(!std.mem.startsWith(u8, written, "# perithek-template:"));
    try std.testing.expect(std.mem.indexOf(u8, written, "should-not-leak") == null);
    try std.testing.expect(std.mem.indexOf(u8, written, "super-secret-value") == null);
    try std.testing.expect(std.mem.indexOf(u8, written, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "FOO: bar") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "sandbox: 80") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "host: 8080") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "--verbose") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "command: op read op://api") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "writableEnvFiles: false") != null);

    var doc = try yaml_codec.Document.parse(allocator, written);
    defer doc.deinit(allocator);
    try std.testing.expect(doc.templateFilename() == null);
    try std.testing.expectEqualStrings("claude", doc.agent().?);
    try std.testing.expectEqualStrings("claude-api", doc.name().?);
    try std.testing.expectEqualStrings(".", doc.primaryWorkspace().?);
    try std.testing.expectEqual(@as(usize, 1), result.env_paths.len);
    try std.testing.expectEqualStrings(local_path, result.env_paths[0]);

    // Source home file remains untouched.
    const home_still = try tmp.dir.readFileAlloc(std.testing.io, "home/.sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(home_still);
    try std.testing.expect(std.mem.indexOf(u8, home_still, "source-name") != null);
    try std.testing.expect(std.mem.indexOf(u8, home_still, "super-secret-value") != null);
}

test "FLD-TPL-001.I7 minimal blank copy and template-dir copy modes write standalone files with CLI mounts" {
    // @test(FLD-TPL-001.I7#797b6dd9)
    // @test(FLD-TPL-001.I9#d3f1003c)
    // @test(FLD-TPL-001.I4#523e4304)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "extra");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: template-name\nkits:\n  - go\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const extra_path = try testAbsPath(&tmp, allocator, "extra");
    defer allocator.free(extra_path);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const mounts = [_]terminal.cli.WorkspaceMount{.{ .path = extra_path }};

    var discovery = try discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    const minimal = &discovery.items[discovery.items.len - 1];
    try std.testing.expectEqual(CandidateKind.minimal_blank, minimal.kind);

    try std.testing.expectError(error.InvalidTemplate, materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .candidate = minimal,
        .mode = .override,
        .agent = "claude",
        .workdir_basename = "api",
    }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024)));

    var blank = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .candidate = minimal,
        .mode = .copy,
        .agent = "vibe",
        .cli_name = "dev-box",
        .workdir_basename = "api",
        .additional_workspaces = &mounts,
    });
    defer blank.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), blank.env_paths.len);
    try std.testing.expectEqualStrings(local_path, blank.env_paths[0]);
    const blank_bytes = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(blank_bytes);
    try std.testing.expect(!std.mem.startsWith(u8, blank_bytes, "# perithek-template:"));
    var blank_doc = try yaml_codec.Document.parse(allocator, blank_bytes);
    defer blank_doc.deinit(allocator);
    try std.testing.expectEqualStrings("vibe", blank_doc.agent().?);
    try std.testing.expectEqualStrings("dev-box", blank_doc.name().?);
    try std.testing.expectEqualStrings(".", blank_doc.primaryWorkspace().?);
    try std.testing.expect(blank_doc.templateFilename() == null);
    const blank_mounts = try blank_doc.additionalWorkspaces(allocator);
    defer {
        for (blank_mounts) |*m| m.deinit(allocator);
        allocator.free(blank_mounts);
    }
    try std.testing.expectEqual(@as(usize, 1), blank_mounts.len);
    try std.testing.expectEqualStrings(extra_path, blank_mounts[0].path);

    // Copying a template-dir item is standalone copy (no header, only local env path).
    try tmp.dir.deleteFile(std.testing.io, "sbxenv.yaml");
    var copied = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .templates_dir = templates_dir,
        .candidate = &discovery.items[0],
        .mode = .copy,
        .agent = "opencode",
        .workdir_basename = "api",
    });
    defer copied.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), copied.env_paths.len);
    try std.testing.expectEqualStrings(local_path, copied.env_paths[0]);
    const copied_bytes = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(copied_bytes);
    try std.testing.expect(!std.mem.startsWith(u8, copied_bytes, "# perithek-template:"));
    var copied_doc = try yaml_codec.Document.parse(allocator, copied_bytes);
    defer copied_doc.deinit(allocator);
    try std.testing.expectEqualStrings("opencode", copied_doc.agent().?);
    try std.testing.expectEqualStrings("opencode-api", copied_doc.name().?);
    try std.testing.expect(std.mem.indexOf(u8, copied_bytes, "template-name") == null);
    try std.testing.expect(std.mem.indexOf(u8, copied_bytes, "kits:") != null);
}

test "FLD-TPL-001.E1 copy-mode malformed or missing template returns error and writes zero files" {
    // @test(FLD-TPL-001.E1#29556af3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/broken.yaml",
        .data = "schemaVersion: [unclosed\nagent: claude\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var discovery = try discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    const broken = &discovery.items[0];
    try std.testing.expectEqualStrings("broken.yaml", broken.display_name);

    try std.testing.expectError(error.MalformedTemplate, materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .templates_dir = templates_dir,
        .candidate = broken,
        .mode = .copy,
        .agent = "claude",
        .workdir_basename = "api",
    }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024)));

    // Source disappearing after discovery is also an inline error with zero writes.
    try tmp.dir.deleteFile(std.testing.io, "templates/broken.yaml");
    try std.testing.expectError(error.TemplateReadFailed, materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .templates_dir = templates_dir,
        .candidate = broken,
        .mode = .copy,
        .agent = "claude",
        .workdir_basename = "api",
    }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024)));

    // Invalid agent and invalid mount also fail before writing anything.
    try std.testing.expectError(error.InvalidAgentName, materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .candidate = &discovery.items[1],
        .mode = .copy,
        .agent = "bad agent",
        .workdir_basename = "api",
    }));
    try std.testing.expectError(error.InvalidWorkspaceMount, materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .candidate = &discovery.items[1],
        .mode = .copy,
        .agent = "claude",
        .workdir_basename = "api",
        .additional_workspaces = &.{.{ .path = "-bad-leading" }},
    }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024)));
}

test "FLD-TPL-001 OOM: discovery and materialization clean up on allocation failure" {
    // @test(FLD-TPL-001.I2#bb73187e)
    // @test(FLD-TPL-001.I5#3fe56d76)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "home");
    try tmp.dir.createDirPath(std.testing.io, "extra");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/a.yaml", .data = "schemaVersion: 1\nagent: claude\nkits: [go]\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "home/.sbxenv.yaml", .data = "agent: claude\n" });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const home = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const extra_path = try testAbsPath(&tmp, allocator, "extra");
    defer allocator.free(extra_path);
    const mounts = [_]terminal.cli.WorkspaceMount{.{ .path = extra_path }};

    const Runner = struct {
        fn discoverFn(a: std.mem.Allocator, td: []const u8, hm: []const u8) !void {
            var d = try discover(a, std.testing.io, td, hm);
            defer d.deinit(a);
        }
        fn overrideFn(a: std.mem.Allocator, lp: []const u8, td: []const u8, mounts_slice: []const terminal.cli.WorkspaceMount) !void {
            var d = try discover(a, std.testing.io, td, "");
            defer d.deinit(a);
            var r = try materialize(a, std.testing.io, .{
                .local_path = lp,
                .templates_dir = td,
                .candidate = &d.items[0],
                .mode = .override,
                .agent = "claude",
                .workdir_basename = "api",
                .additional_workspaces = mounts_slice,
            });
            r.deinit(a);
        }
        fn copyMinimalFn(a: std.mem.Allocator, lp: []const u8, td: []const u8) !void {
            var d = try discover(a, std.testing.io, td, "");
            defer d.deinit(a);
            var r = try materialize(a, std.testing.io, .{
                .local_path = lp,
                .candidate = &d.items[d.items.len - 1],
                .mode = .copy,
                .agent = "claude",
                .workdir_basename = "api",
            });
            r.deinit(a);
        }
    };

    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.discoverFn, .{ templates_dir, home });
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.overrideFn, .{ local_path, templates_dir, &mounts });
    tmp.dir.deleteFile(std.testing.io, "sbxenv.yaml") catch {};
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.copyMinimalFn, .{ local_path, templates_dir });
}

test "REVIEW-BUG folders override materialize does not persist sidecar template link" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace: .\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var discovery = try discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    var candidate: ?*const Candidate = null;
    for (discovery.items) |*item| {
        if (item.kind == .template_dir) candidate = item;
    }
    const chosen = candidate orelse return error.TestUnexpectedResult;
    var materialized = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .templates_dir = templates_dir,
        .candidate = chosen,
        .mode = .override,
        .agent = "claude",
        .workdir_basename = "demo",
    });
    defer materialized.deinit(allocator);
    tmp.dir.access(std.testing.io, ".perithek.yaml", .{}) catch return error.TestUnexpectedResult;
    const side_text = try tmp.dir.readFileAlloc(std.testing.io, ".perithek.yaml", allocator, .limited(65536));
    defer allocator.free(side_text);
    try std.testing.expect(std.mem.indexOf(u8, side_text, "team.yaml") != null);
}

test "REVIEW-BUG folders override materialize ignores stale sidecar template link" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/team.yaml",
        .data = "schemaVersion: 1\nname: new-name\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/old.yaml",
        .data = "schemaVersion: 1\nname: old-name\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: \"old.yaml\"\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var discovery = try discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    var candidate: ?*const Candidate = null;
    for (discovery.items) |*item| {
        if (item.kind == .template_dir and std.mem.eql(u8, item.display_name, "team.yaml")) candidate = item;
    }
    const chosen = candidate orelse return error.TestUnexpectedResult;
    var materialized = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .templates_dir = templates_dir,
        .candidate = chosen,
        .mode = .override,
        .agent = "claude",
        .workdir_basename = "demo",
    });
    defer materialized.deinit(allocator);
    const store_inst = store.Store{};
    var snap = try store_inst.readMerged(std.testing.io, allocator, local_path, templates_dir);
    defer snap.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), snap.env_paths.len);
    try std.testing.expect(std.mem.endsWith(u8, snap.env_paths[0], "/team.yaml"));
}

test "REVIEW-BUG folders copy materialize leaves stale sidecar template link" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/old.yaml",
        .data = "schemaVersion: 1\nname: old-name\nagent: claude\nworkspace: .\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = ".perithek.yaml",
        .data = "schemaVersion: \"1\"\ntemplate: \"old.yaml\"\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var discovery = try discover(allocator, std.testing.io, templates_dir, "");
    defer discovery.deinit(allocator);
    var candidate: ?*const Candidate = null;
    for (discovery.items) |*item| {
        if (item.kind == .minimal_blank) candidate = item;
    }
    const chosen = candidate orelse return error.TestUnexpectedResult;
    var materialized = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .templates_dir = templates_dir,
        .candidate = chosen,
        .mode = .copy,
        .agent = "claude",
        .workdir_basename = "demo",
    });
    defer materialized.deinit(allocator);
    const store_inst = store.Store{};
    var snap = try store_inst.readMerged(std.testing.io, allocator, local_path, templates_dir);
    defer snap.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), snap.env_paths.len);
}

test "REVIEW-BUG folders copy materialize destroys object-form workspace.clone" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "home");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "home/.sbxenv.yaml",
        .data = "schemaVersion: 1\nname: demo\nagent: claude\nworkspace:\n  path: source-ws\n  clone: true\n",
    });
    const home = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var discovery = try discover(allocator, std.testing.io, null, home);
    defer discovery.deinit(allocator);
    var candidate: ?*const Candidate = null;
    for (discovery.items) |*item| {
        if (item.kind == .home) candidate = item;
    }
    const chosen = candidate orelse return error.TestUnexpectedResult;
    var materialized = try materialize(allocator, std.testing.io, .{
        .local_path = local_path,
        .candidate = chosen,
        .mode = .copy,
        .agent = "claude",
        .workdir_basename = "app",
    });
    defer materialized.deinit(allocator);
    const bytes = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(65536));
    defer allocator.free(bytes);
    var doc = try yaml_codec.Document.parse(allocator, bytes);
    defer doc.deinit(allocator);
    try std.testing.expect(std.mem.eql(u8, doc.primaryWorkspace() orelse "", "."));
    try std.testing.expect(doc.workspaceClone());
}
