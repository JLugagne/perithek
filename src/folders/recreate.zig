const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const branch_store = @import("store.zig");
const yaml_codec = @import("yaml_codec.zig");

const max_file_bytes: usize = 1024 * 1024;

/// Ordered hot sandbox recreation steps (`FLD-REC-001.I5..I8`).
pub const Step = enum(u8) {
    step_1_close_vm = 1,
    step_2_detach_agent = 2,
    step_3_remove_environment = 3,
    step_4_write_local = 4,
    step_5_launch_agent = 5,
    step_6_resync = 6,

    pub fn number(self: Step) u8 {
        return @backingInt(self);
    }

    pub fn label(self: Step) []const u8 {
        return switch (self) {
            .step_1_close_vm => "1. close VM console PTY",
            .step_2_detach_agent => "2. detach and reap agent PTY",
            .step_3_remove_environment => "3. sbx env rm --no-input --force",
            .step_4_write_local => "4. write ./sbxenv.yaml atomically",
            .step_5_launch_agent => "5. launch replacement agent PTY",
            .step_6_resync => "6. resynchronize events and approvals",
        };
    }

    pub fn next(self: Step) ?Step {
        return switch (self) {
            .step_1_close_vm => .step_2_detach_agent,
            .step_2_detach_agent => .step_3_remove_environment,
            .step_3_remove_environment => .step_4_write_local,
            .step_4_write_local => .step_5_launch_agent,
            .step_5_launch_agent => .step_6_resync,
            .step_6_resync => null,
        };
    }

    pub fn first() Step {
        return .step_1_close_vm;
    }
};

/// Typed error set for the recreation helpers.
pub const Error = error{OutOfMemory};

/// Typed error set for atomic local `sbxenv.yaml` mount persistence.
pub const WriteError = error{
    OutOfMemory,
    ReadFailed,
    MalformedEnvironment,
    WriteFailed,
    FsyncFailed,
    RenameFailed,
};

/// Optional step-4 writer hook. When null, `writeLocalMounts` is used.
pub const WriteLocalFn = *const fn (
    ctx: ?*anyopaque,
    allocator: std.mem.Allocator,
    io: std.Io,
    local_path: []const u8,
) WriteError!void;

/// Everything the six recreation steps need. Built by the Folders and Editor
/// dialogs from
/// `DialogHost` and live session configuration.
pub const Context = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    backend: sandbox.backend.SbxBackend,
    worker: *sandbox.events.EventWorker,
    manager: ?*terminal.manager.Manager = null,
    sandbox_name: []const u8,
    env_paths: []const []const u8 = &.{},
    cli_name: ?[]const u8 = null,
    sbxenv_name: ?[]const u8 = null,
    local_path: []const u8 = "./sbxenv.yaml",
    mounts: []const terminal.cli.WorkspaceMount = &.{},
    hooks: branch_store.Hooks = .{},
    write_local_fn: ?WriteLocalFn = null,
    write_local_ctx: ?*anyopaque = null,
};

/// Step-tracking state across a recreation attempt and its idempotent retries.
pub const State = struct {
    allocator: std.mem.Allocator,
    last_completed_step: ?Step = null,
    failed_step: ?Step = null,
    error_text: ?[]u8 = null,

    pub fn init(allocator: std.mem.Allocator) State {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *State) void {
        self.clearError();
        self.* = undefined;
    }

    pub fn clearError(self: *State) void {
        if (self.error_text) |text| self.allocator.free(text);
        self.error_text = null;
    }

    pub fn setErrorText(self: *State, text: []const u8) void {
        self.clearError();
        const clean = security.display.sanitizeUiText(self.allocator, text) catch return;
        self.error_text = clean;
    }

    pub fn setErrorFmt(self: *State, comptime fmt: []const u8, args: anytype) void {
        self.clearError();
        const raw = std.fmt.allocPrint(self.allocator, fmt, args) catch return;
        defer self.allocator.free(raw);
        self.setErrorText(raw);
    }

    /// The next step to execute: the failed step on retry, else the successor
    /// of the last completed step, or the first step.
    pub fn nextStep(self: *const State) ?Step {
        if (self.failed_step) |step| return step;
        if (self.last_completed_step) |completed| return completed.next();
        return Step.first();
    }

    pub fn isComplete(self: *const State) bool {
        return self.failed_step == null and self.last_completed_step == .step_6_resync;
    }

    pub fn reset(self: *State) void {
        self.clearError();
        self.last_completed_step = null;
        self.failed_step = null;
    }
};

fn markFailed(state: *State, step: Step, message: []const u8) bool {
    state.failed_step = step;
    state.setErrorText(message);
    return false;
}

fn sandboxAbsent(ctx: *const Context) bool {
    switch (ctx.backend.listSandboxes(ctx.allocator)) {
        .ok => |items| {
            defer sandbox.backend.freeItems(sandbox.backend.SandboxInfo, ctx.allocator, items);
            for (items) |info| {
                if (std.mem.eql(u8, info.name, ctx.sandbox_name)) return false;
            }
            return true;
        },
        .err => |be_val| {
            var be = be_val;
            be.deinit(ctx.allocator);
            return false;
        },
    }
}

fn stderrIndicatesMissingSandbox(text: []const u8) bool {
    const needles = [_][]const u8{ "not found", "does not exist", "no such sandbox", "already removed" };
    for (needles) |needle| {
        if (containsAsciiIgnoreCase(text, needle)) return true;
    }
    return false;
}

fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or needle.len > haystack.len) return false;
    var start: usize = 0;
    while (start + needle.len <= haystack.len) : (start += 1) {
        var matched = true;
        for (needle, 0..) |ch, i| {
            if (std.ascii.toLower(haystack[start + i]) != std.ascii.toLower(ch)) {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

fn runRemoveEnvironment(ctx: *const Context, state: *State, retrying: bool) bool {
    if (retrying and sandboxAbsent(ctx)) {
        // The previous attempt already removed the sandbox (or a user removed it
        // out of band); resume idempotently from step 4 without failing.
        return true;
    }
    const has_sbxenv_name = if (ctx.sbxenv_name) |value| value.len > 0 else false;
    const name: ?[]const u8 = if (ctx.cli_name != null or !has_sbxenv_name) ctx.sandbox_name else null;
    const paths: []const []const u8 = if (ctx.env_paths.len > 0) ctx.env_paths else &[_][]const u8{ctx.local_path};
    switch (ctx.backend.removeEnvironmentNamed(ctx.allocator, paths, name)) {
        .ok => return true,
        .err => |be_val| {
            var be = be_val;
            defer be.deinit(ctx.allocator);
            if (retrying and (sandboxAbsent(ctx) or stderrIndicatesMissingSandbox(be.sanitizedStderr()))) {
                return true;
            }
            const stderr = be.sanitizedStderr();
            if (stderr.len > 0) {
                state.setErrorFmt("sbx env rm failed: {s}: {s}", .{ be.summary(), stderr });
            } else {
                state.setErrorFmt("sbx env rm failed: {s}", .{be.summary()});
            }
            state.failed_step = .step_3_remove_environment;
            return false;
        },
    }
}

fn executeStep(ctx: *const Context, step: Step, state: *State, retrying: bool) bool {
    switch (step) {
        .step_1_close_vm => {
            if (ctx.manager) |manager| manager.closeVmForRecreation();
            return true;
        },
        .step_2_detach_agent => {
            if (ctx.manager) |manager| manager.detachAndReapAgentForRecreation();
            return true;
        },
        .step_3_remove_environment => return runRemoveEnvironment(ctx, state, retrying),
        .step_4_write_local => {
            const write_result = if (ctx.write_local_fn) |write_fn|
                write_fn(ctx.write_local_ctx, ctx.allocator, ctx.io, ctx.local_path)
            else
                writeLocalMounts(ctx.io, ctx.allocator, ctx.local_path, ctx.mounts, ctx.hooks);
            write_result catch |err| {
                state.setErrorFmt("writing {s} failed: {s}", .{ ctx.local_path, @errorName(err) });
                state.failed_step = .step_4_write_local;
                return false;
            };
            return true;
        },
        .step_5_launch_agent => {
            const manager = ctx.manager orelse {
                state.failed_step = .step_5_launch_agent;
                state.setErrorText("replacement agent PTY launch failed: manager unavailable");
                return false;
            };
            manager.relaunchAgentForRecreation() catch |err| {
                state.setErrorFmt("replacement agent PTY launch failed: {s}", .{@errorName(err)});
                state.failed_step = .step_5_launch_agent;
                return false;
            };
            return true;
        },
        .step_6_resync => {
            ctx.worker.requestResync(.recreation);
            return true;
        },
    }
}

/// Execute exactly one recreation step from the current state, resuming the
/// failed step on retry. Returns true when the step succeeds (including when
/// already complete) and false when it fails.
/// @implements(FLD-REC-001#d70ea160)
/// @implements(FLD-REC-001.I5#f6e28d80)
/// @implements(FLD-REC-001.I6#38d831ed)
/// @implements(FLD-REC-001.I7#d51cac22)
pub fn runOneStep(ctx: *const Context, state: *State) bool {
    const step = state.nextStep() orelse return true;
    const retrying = state.failed_step != null;
    if (!executeStep(ctx, step, state, retrying)) {
        if (state.failed_step == null) state.failed_step = step;
        return false;
    }
    state.last_completed_step = step;
    state.failed_step = null;
    state.clearError();
    return true;
}

/// Run the remaining recreation steps from the current state, resuming the
/// failed step on retry. Returns true when step 6 completes.
/// @implements(FLD-REC-001#d70ea160)
/// @implements(FLD-REC-001.I5#f6e28d80)
/// @implements(FLD-REC-001.I6#38d831ed)
/// @implements(FLD-REC-001.I7#d51cac22)
pub fn run(ctx: *const Context, state: *State) bool {
    while (!state.isComplete()) {
        if (!runOneStep(ctx, state)) return false;
    }
    return true;
}

fn mapStoreError(err: branch_store.Error) WriteError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ReadFailed => error.ReadFailed,
        error.MalformedEnvironment => error.MalformedEnvironment,
        error.WriteFailed => error.WriteFailed,
        error.FsyncFailed => error.FsyncFailed,
        error.RenameFailed => error.RenameFailed,
        error.Unsupported => error.WriteFailed,
    };
}

fn mapCodecError(err: yaml_codec.Error) WriteError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.MalformedYaml,
        error.InvalidWorkspaceMount,
        error.InvalidSecret,
        error.InvalidSandboxOptions,
        error.InvalidPort,
        error.InvalidKit,
        error.InvalidMcpServer,
        => error.MalformedEnvironment,
        error.InvalidTemplateHeader, error.SerializationFailed => error.WriteFailed,
    };
}

const default_scalar_tag = "tag:yaml.org,2002:str";
const default_sequence_tag = "tag:yaml.org,2002:seq";
const default_mapping_tag = "tag:yaml.org,2002:map";

fn newMappingValue(allocator: std.mem.Allocator) !yaml_codec.Value {
    const tag = allocator.dupeSentinel(u8, default_mapping_tag, 0) catch return error.OutOfMemory;
    return .{ .mapping = .{ .tag = tag } };
}

fn newSequenceValue(allocator: std.mem.Allocator) !yaml_codec.Value {
    const tag = allocator.dupeSentinel(u8, default_sequence_tag, 0) catch return error.OutOfMemory;
    return .{ .sequence = .{ .tag = tag } };
}

fn newPlainScalarValue(allocator: std.mem.Allocator, text: []const u8) !yaml_codec.Value {
    const text_copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    errdefer allocator.free(text_copy);
    const tag = allocator.dupeSentinel(u8, default_scalar_tag, 0) catch return error.OutOfMemory;
    return .{ .scalar = .{ .text = text_copy, .tag = tag, .style = .plain } };
}

fn lookupStringNeedsQuoting(text: []const u8) bool {
    if (text.len == 0) return true;
    const lower_tokens = [_][]const u8{
        "null", "~", "true", "false", "yes", "no", "on", "off", ".nan", ".inf", "-.inf", "+.inf",
    };
    for (lower_tokens) |tok| {
        if (std.ascii.eqlIgnoreCase(text, tok)) return true;
    }
    if (std.fmt.parseInt(i64, text, 0)) |_| return true else |_| {}
    if (std.fmt.parseFloat(f64, text)) |_| return true else |_| {}
    return false;
}

fn newStringScalarValue(allocator: std.mem.Allocator, text: []const u8) !yaml_codec.Value {
    const text_copy = allocator.dupe(u8, text) catch return error.OutOfMemory;
    errdefer allocator.free(text_copy);
    const tag = allocator.dupeSentinel(u8, default_scalar_tag, 0) catch return error.OutOfMemory;
    return .{ .scalar = .{
        .text = text_copy,
        .tag = tag,
        .style = if (lookupStringNeedsQuoting(text)) .single_quoted else .plain,
    } };
}

/// Append a key/value pair to `map`, taking ownership of `value` on both
/// success and failure. The pair is freed exactly once if allocation fails
/// before `map.pairs.append` succeeds, then ownership transfers to `map`.
fn appendPair(
    allocator: std.mem.Allocator,
    map: *yaml_codec.Mapping,
    key_text: []const u8,
    value: yaml_codec.Value,
) error{OutOfMemory}!void {
    var owned_value = value;
    errdefer owned_value.deinit(allocator);
    var key = newPlainScalarValue(allocator, key_text) catch return error.OutOfMemory;
    errdefer key.deinit(allocator);
    map.pairs.append(allocator, .{ .key = key, .value = owned_value }) catch return error.OutOfMemory;
}

fn buildMountItem(allocator: std.mem.Allocator, mount: yaml_codec.Mount) !yaml_codec.Value {
    var item = try newMappingValue(allocator);
    errdefer item.deinit(allocator);
    const map = &item.mapping;

    const path_value = newStringScalarValue(allocator, mount.path) catch return error.OutOfMemory;
    try appendPair(allocator, map, "path", path_value);

    if (mount.target) |target| {
        if (target.len > 0) {
            const target_value = newStringScalarValue(allocator, target) catch return error.OutOfMemory;
            try appendPair(allocator, map, "target", target_value);
        }
    }
    if (mount.read_only) {
        const ro_value = newPlainScalarValue(allocator, "true") catch return error.OutOfMemory;
        try appendPair(allocator, map, "readOnly", ro_value);
    }
    return item;
}

fn buildMountsSequence(allocator: std.mem.Allocator, mounts: []const yaml_codec.Mount) !yaml_codec.Value {
    var seq = try newSequenceValue(allocator);
    errdefer seq.deinit(allocator);
    for (mounts) |mount| {
        var item = try buildMountItem(allocator, mount);
        seq.sequence.items.append(allocator, item) catch {
            item.deinit(allocator);
            return error.OutOfMemory;
        };
    }
    return seq;
}

fn replaceAdditionalWorkspaces(
    allocator: std.mem.Allocator,
    doc: *yaml_codec.Document,
    mounts: []const yaml_codec.Mount,
) !void {
    const root_map = switch (doc.root) {
        .mapping => |*m| m,
        else => return error.MalformedYaml,
    };
    var pending: ?yaml_codec.Value = if (mounts.len > 0) try buildMountsSequence(allocator, mounts) else null;
    errdefer if (pending) |*value| value.deinit(allocator);

    var existing_index: ?usize = null;
    for (root_map.pairs.items, 0..) |*pair, idx| {
        switch (pair.key) {
            .scalar => |s| if (std.mem.eql(u8, s.text, "additionalWorkspaces")) {
                existing_index = idx;
                break;
            },
            else => {},
        }
    }

    if (existing_index) |idx| {
        if (pending) |value| {
            root_map.pairs.items[idx].value.deinit(allocator);
            root_map.pairs.items[idx].value = value;
            pending = null;
        } else {
            var removed = root_map.pairs.orderedRemove(idx);
            removed.key.deinit(allocator);
            removed.value.deinit(allocator);
        }
    } else if (pending) |value| {
        var key = try newPlainScalarValue(allocator, "additionalWorkspaces");
        errdefer key.deinit(allocator);
        try root_map.pairs.append(allocator, .{ .key = key, .value = value });
        pending = null;
    }
}

/// Atomically replace the local `additionalWorkspaces` list, preserving all
/// unrelated fields, template header, and enforcing `writableEnvFiles: false`.
/// @implements(FLD-REC-001.I6#38d831ed)
/// @implements(FLD-STR-001.I2#ddf5179e)
pub fn writeLocalMounts(
    io: std.Io,
    allocator: std.mem.Allocator,
    local_path: []const u8,
    mounts: []const terminal.cli.WorkspaceMount,
    hooks: branch_store.Hooks,
) WriteError!void {
    if (local_path.len == 0) return error.WriteFailed;
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, local_path, allocator, .limited(max_file_bytes)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.ReadFailed,
    };
    defer allocator.free(bytes);

    var doc = yaml_codec.Document.parse(allocator, bytes) catch |err| return mapCodecError(err);
    defer doc.deinit(allocator);

    const canonical = branch_store.canonicalizeRequestMountsForLocal(allocator, io, local_path, mounts) catch |err| return mapStoreError(err);
    defer {
        for (canonical) |*mount| mount.deinit(allocator);
        if (canonical.len > 0) allocator.free(canonical);
    }

    replaceAdditionalWorkspaces(allocator, &doc, canonical) catch |err| return mapCodecError(err);
    doc.setWritableEnvFilesFalse(allocator) catch |err| return mapCodecError(err);
    const out = doc.serialize(allocator) catch |err| return mapCodecError(err);
    defer allocator.free(out);
    branch_store.atomicWrite(io, allocator, local_path, out, hooks) catch |err| return mapStoreError(err);
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

test "FLD-REC-001.I6 writeLocalMounts preserves unrelated fields, template header, and enforces writableEnvFiles false" {
    // @test(FLD-REC-001.I6#38d831ed)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const original =
        \\# perithek-template: team.yaml
        \\schemaVersion: 1
        \\name: claude-demo
        \\agent: claude
        \\workspace: .
        \\kits:
        \\  - go
        \\sandboxOptions:
        \\  writableEnvFiles: true
        \\  profile: strict
        \\additionalWorkspaces:
        \\  - /old/mount
        \\secrets:
        \\  api:
        \\    command: /usr/bin/op read op://api
        \\    value: must-not-persist
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    const dir_path = try testAbsPath(&tmp, allocator, "data");
    defer allocator.free(dir_path);
    try tmp.dir.createDirPath(std.testing.io, "data");
    const ro_path = try testAbsPath(&tmp, allocator, "shared");
    defer allocator.free(ro_path);
    try tmp.dir.createDirPath(std.testing.io, "shared");

    const mounts = [_]terminal.cli.WorkspaceMount{
        .{ .path = dir_path, .target = "/workspace/data" },
        .{ .path = ro_path, .read_only = true },
    };
    try writeLocalMounts(std.testing.io, allocator, local_path, &mounts, .{});
    const written = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, local_path, allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try expect(std.mem.startsWith(u8, written, "# perithek-template: team.yaml\n"));
    try expect(std.mem.indexOf(u8, written, "kits:") != null);
    try expect(std.mem.indexOf(u8, written, "profile: strict") != null);
    try expect(std.mem.indexOf(u8, written, "writableEnvFiles: false") != null);
    try expect(std.mem.indexOf(u8, written, "writableEnvFiles: true") == null);
    try expect(std.mem.indexOf(u8, written, "/old/mount") == null);
    try expect(std.mem.indexOf(u8, written, "must-not-persist") == null);
    try expect(std.mem.indexOf(u8, written, "command: /usr/bin/op read op://api") != null);
    try expect(std.mem.indexOf(u8, written, "- /old/mount") == null);
    try expect(std.mem.indexOf(u8, written, "path: ") != null);
    try expect(std.mem.indexOf(u8, written, "target: /workspace/data") != null);
    try expect(std.mem.indexOf(u8, written, "readOnly: true") != null);

    var doc = try yaml_codec.Document.parse(allocator, written);
    defer doc.deinit(allocator);
    const parsed = try doc.additionalWorkspaces(allocator);
    defer {
        for (parsed) |*m| m.deinit(allocator);
        if (parsed.len > 0) allocator.free(parsed);
    }
    try expectEqual(@as(usize, 2), parsed.len);
    try expectEqualStrings(dir_path, parsed[0].path);
    try expectEqualStrings("/workspace/data", parsed[0].target.?);
    try expect(!parsed[0].read_only);
    try expectEqualStrings(ro_path, parsed[1].path);
    try expect(parsed[1].read_only);

    // Removing all local mounts drops the key entirely.
    try writeLocalMounts(std.testing.io, allocator, local_path, &.{}, .{});
    const emptied = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, local_path, allocator, .limited(1024 * 1024));
    defer allocator.free(emptied);
    try expect(std.mem.indexOf(u8, emptied, "additionalWorkspaces") == null);
    try expect(std.mem.indexOf(u8, emptied, "kits:") != null);
}

test "FLD-REC-001.I5 runOneStep advances exactly one recreation step per call" {
    // @test(FLD-REC-001.I5#f6e28d80)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    var state = State.init(allocator);
    defer state.deinit();
    const ctx = Context{
        .allocator = allocator,
        .io = std.testing.io,
        .backend = fake.asBackend(),
        .worker = undefined,
        .sandbox_name = "demo",
        .env_paths = &.{"./sbxenv.yaml"},
        .sbxenv_name = "demo",
    };
    try expect(runOneStep(&ctx, &state));
    try expectEqual(Step.step_1_close_vm, state.last_completed_step.?);
    try expectEqual(Step.step_2_detach_agent, state.nextStep().?);
    try expect(!state.isComplete());
    try expect(runOneStep(&ctx, &state));
    try expectEqual(Step.step_2_detach_agent, state.last_completed_step.?);
    try expect(runOneStep(&ctx, &state));
    try expectEqual(Step.step_3_remove_environment, state.last_completed_step.?);
    try expectEqual(Step.step_4_write_local, state.nextStep().?);
    try expectEqual(@as(usize, 1), fake.environment_removals);
}

test "FLD-REC-001.I7 empty sbxenv_name is treated exactly like null for sbx env rm --name" {
    // @test(FLD-REC-001.I7#d51cac22)
    const allocator = std.testing.allocator;
    const Case = struct {
        cli_name: ?[]const u8,
        sbxenv_name: ?[]const u8,
        expected_name: []const u8,
    };
    const cases = [_]Case{
        .{ .cli_name = null, .sbxenv_name = "", .expected_name = "resolved-name" },
        .{ .cli_name = null, .sbxenv_name = null, .expected_name = "resolved-name" },
        .{ .cli_name = null, .sbxenv_name = "yaml-name", .expected_name = "" },
        .{ .cli_name = "cli-name", .sbxenv_name = "yaml-name", .expected_name = "resolved-name" },
        .{ .cli_name = "cli-name", .sbxenv_name = "", .expected_name = "resolved-name" },
    };
    for (cases) |case| {
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
        var state = State.init(allocator);
        defer state.deinit();
        const ctx = Context{
            .allocator = allocator,
            .io = std.testing.io,
            .backend = fake.asBackend(),
            .worker = undefined,
            .sandbox_name = "resolved-name",
            .env_paths = &.{"./sbxenv.yaml"},
            .cli_name = case.cli_name,
            .sbxenv_name = case.sbxenv_name,
        };
        try expect(runRemoveEnvironment(&ctx, &state, false));
        try expectEqualStrings(case.expected_name, fake.lastEnvironmentName());
    }
}

test "FLD-REC-001.I6 writeLocalMounts is OOM-safe with multiple mounts under checkAllAllocationFailures" {
    // @test(FLD-REC-001.I6#38d831ed)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const dir_path = try testAbsPath(&tmp, allocator, "data");
    defer allocator.free(dir_path);
    const ro_path = try testAbsPath(&tmp, allocator, "shared");
    defer allocator.free(ro_path);
    try tmp.dir.createDirPath(std.testing.io, "data");
    try tmp.dir.createDirPath(std.testing.io, "shared");
    const mounts = [_]terminal.cli.WorkspaceMount{
        .{ .path = dir_path, .target = "/workspace/data" },
        .{ .path = ro_path, .read_only = true },
    };
    const Runner = struct {
        const original =
            \\# perithek-template: team.yaml
            \\schemaVersion: 1
            \\name: demo
            \\agent: claude
            \\workspace: .
            \\sandboxOptions:
            \\  writableEnvFiles: true
            \\
        ;

        fn run(
            alloc: std.mem.Allocator,
            io: std.Io,
            dir: std.Io.Dir,
            local: []const u8,
            workspace_mounts: []const terminal.cli.WorkspaceMount,
        ) !void {
            try dir.writeFile(io, .{ .sub_path = "sbxenv.yaml", .data = original });
            writeLocalMounts(io, alloc, local, workspace_mounts, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.TestUnexpectedResult,
            };
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{
        std.testing.io,
        tmp.dir,
        local_path,
        &mounts,
    });
    try writeLocalMounts(std.testing.io, allocator, local_path, &mounts, .{});
    const written = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, local_path, allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try expect(std.mem.startsWith(u8, written, "# perithek-template: team.yaml\n"));
    try expect(std.mem.indexOf(u8, written, "target: /workspace/data") != null);
    try expect(std.mem.indexOf(u8, written, "readOnly: true") != null);
    try expect(std.mem.indexOf(u8, written, "path: ") != null);
    try expect(std.mem.indexOf(u8, written, "writableEnvFiles: false") != null);
}

test "FLD-REC-001.E2 writeLocalMounts surfaces injected atomic write faults" {
    // @test(FLD-REC-001.E2#67917890)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const original =
        \\schemaVersion: 1
        \\name: demo
        \\agent: claude
        \\workspace: .
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "sbxenv.yaml", .data = original });
    try std.testing.expectError(error.RenameFailed, writeLocalMounts(std.testing.io, allocator, local_path, &.{}, .{ .fault = .rename }));
    const after = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, local_path, allocator, .limited(1024 * 1024));
    defer allocator.free(after);
    try expectEqualStrings(original, after);
}

test "REVIEW-BUG folders recreate setErrorFmt keeps stale error text on OOM" {
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    state.setErrorText("old error");
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    state.allocator = failing.allocator();
    state.setErrorFmt("new {d}", .{2});
    if (state.error_text) |text| {
        try std.testing.expect(!std.mem.eql(u8, text, "old error"));
    }
}
