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
const env_mod = @import("cli_env.zig");
const run_mod = @import("cli_runtime.zig");
const setNonblockFd = run_mod.setNonblockFd;
const WorkspaceMount = parse_mod.WorkspaceMount;
const EnvSnapshot = env_mod.EnvSnapshot;
const WriteLocalRequest = env_mod.WriteLocalRequest;
const EnvStoreError = env_mod.EnvStoreError;
const EnvStore = env_mod.EnvStore;
const tcGetAttr = run_mod.tcGetAttr;
const tcSetAttr = run_mod.tcSetAttr;
const RunContext = run_mod.RunContext;
const runCli = run_mod.runCli;

pub fn FixedStr(comptime N: usize) type {
    return struct {
        buf: [N]u8 = @splat(0),
        len: usize = 0,

        const Self = @This();

        pub fn fromSlice(s: []const u8) error{Overflow}!Self {
            if (s.len > N) return error.Overflow;
            var out: Self = .{};
            out.set(s);
            return out;
        }

        pub fn set(self: *Self, s: []const u8) void {
            std.debug.assert(s.len <= N);
            @memcpy(self.buf[0..s.len], s);
            self.len = s.len;
        }

        pub fn slice(self: *const Self) []const u8 {
            return self.buf[0..self.len];
        }
    };
}

pub const TraceEvent = enum { config_load, store_read, store_write, list_sandboxes, pty_spawn, term_enter };

pub const TestTrace = struct {
    events: [512]TraceEvent = undefined,
    len: usize = 0,

    pub fn record(self: *TestTrace, ev: TraceEvent) void {
        if (self.len < self.events.len) {
            self.events[self.len] = ev;
            self.len += 1;
        }
    }

    pub fn count(self: *const TestTrace, ev: TraceEvent) usize {
        var n: usize = 0;
        for (self.events[0..self.len]) |e| if (e == ev) {
            n += 1;
        };
        return n;
    }

    pub fn firstIndex(self: *const TestTrace, ev: TraceEvent) ?usize {
        for (self.events[0..self.len], 0..) |e, i| if (e == ev) return i;
        return null;
    }

    pub fn lastIndex(self: *const TestTrace, ev: TraceEvent) ?usize {
        var found: ?usize = null;
        for (self.events[0..self.len], 0..) |e, i| if (e == ev) {
            found = i;
        };
        return found;
    }
};

pub const ModelMount = struct {
    path: FixedStr(256) = .{},
    target: FixedStr(128) = .{},
    has_target: bool = false,
    read_only: bool = false,

    pub fn targetSlice(self: *const ModelMount) ?[]const u8 {
        return if (self.has_target) self.target.slice() else null;
    }

    pub fn toMount(self: *const ModelMount) WorkspaceMount {
        return .{ .path = self.path.slice(), .target = self.targetSlice(), .read_only = self.read_only };
    }

    pub fn fromMount(m: WorkspaceMount) error{Overflow}!ModelMount {
        return .{
            .path = try FixedStr(256).fromSlice(m.path),
            .target = if (m.target) |t| try FixedStr(128).fromSlice(t) else .{},
            .has_target = if (m.target) |t| t.len > 0 else false,
            .read_only = m.read_only,
        };
    }
};

pub fn normTarget(t: ?[]const u8) ?[]const u8 {
    if (t) |s| if (s.len > 0) return s;
    return null;
}

pub fn sameMount(a: WorkspaceMount, b: WorkspaceMount) bool {
    if (a.read_only != b.read_only) return false;
    if (!std.mem.eql(u8, a.path, b.path)) return false;
    const ta = normTarget(a.target);
    const tb = normTarget(b.target);
    if (ta == null or tb == null) return ta == null and tb == null;
    return std.mem.eql(u8, ta.?, tb.?);
}

pub const SnapshotInit = struct {
    local_exists: bool = false,
    agent: ?[]const u8 = null,
    name: ?[]const u8 = null,
    primary_workspace: ?[]const u8 = null,
    env_paths: []const []const u8 = &.{},
    mounts: []const WorkspaceMount = &.{},
};

pub fn makeOwnedSnapshot(allocator: std.mem.Allocator, init: SnapshotInit) EnvStoreError!EnvSnapshot {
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

pub const FakeEnvStore = struct {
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

    pub fn asStore(self: *FakeEnvStore) EnvStore {
        return .{ .ctx = self, .vtable = &vtable };
    }

    pub fn setAgent(self: *FakeEnvStore, value: ?[]const u8) void {
        self.has_agent = value != null;
        if (value) |v| self.agent.set(v);
    }

    pub fn setName(self: *FakeEnvStore, value: ?[]const u8) void {
        self.has_name = value != null;
        if (value) |v| self.name.set(v);
    }

    pub fn setEnvPaths(self: *FakeEnvStore, paths: []const []const u8) void {
        self.env_paths_len = @min(paths.len, self.env_paths_buf.len);
        for (paths[0..self.env_paths_len], 0..) |p, i| self.env_paths_buf[i].set(p);
    }

    pub fn clearStoredMounts(self: *FakeEnvStore) void {
        self.stored_mounts_len = 0;
    }

    pub fn addStoredMount(self: *FakeEnvStore, m: WorkspaceMount) !void {
        self.stored_mounts[self.stored_mounts_len] = try ModelMount.fromMount(m);
        self.stored_mounts_len += 1;
    }

    pub fn readMergedFn(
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

    pub fn writeLocalFn(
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

pub const FakeListBackend = struct {
    trace: ?*TestTrace = null,
    ls_json: ?[]const u8 = null,
    list_error_kind: ?sandbox.backend.ErrorKind = null,
    list_calls: usize = 0,
    unexpected_calls: usize = 0,
    ls_stderr_text: ?[]const u8 = null,

    pub fn asBackend(self: *FakeListBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    pub fn listSandboxesFn(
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

    pub fn unexpected(ctx: *anyopaque) sandbox.backend.BackendError {
        const self: *FakeListBackend = @ptrCast(@alignCast(ctx));
        self.unexpected_calls += 1;
        return .{ .kind = .invalid_argument };
    }

    pub fn loadNetworkLogFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn listPoliciesFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn listApprovalsFn(ctx: *anyopaque, _: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn respondApprovalFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn listSecretsFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn setSecretFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.SetSecretOptions, _: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn removeSecretFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn allowNetworkFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn denyNetworkFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn removeNetworkRuleFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn removeEnvironmentFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn runEnvironmentFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn execEnvironmentFn(ctx: *anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .err = unexpected(ctx) };
    }
    pub fn streamEventsFn(ctx: *anyopaque, _: std.mem.Allocator, _: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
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

pub const PipePair = struct {
    fds: [2]c_int = .{ -1, -1 },

    pub fn init() !PipePair {
        var p = PipePair{};
        if (std.c.pipe(&p.fds) != 0) return error.PipeFailed;
        return p;
    }

    pub fn closeWrite(self: *PipePair) void {
        if (self.fds[1] >= 0) {
            _ = std.c.close(self.fds[1]);
            self.fds[1] = -1;
        }
    }

    pub fn deinit(self: *PipePair) void {
        self.closeWrite();
        if (self.fds[0] >= 0) {
            _ = std.c.close(self.fds[0]);
            self.fds[0] = -1;
        }
    }

    pub fn readAll(self: *PipePair, buf: []u8) ![]u8 {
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

pub const RunCapture = struct {
    in_pipe: PipePair,
    out_pipe: PipePair,
    err_pipe: PipePair,
    out_storage: [32768]u8 = undefined,
    err_storage: [16384]u8 = undefined,
    out: []const u8 = "",
    err: []const u8 = "",

    pub fn init() !RunCapture {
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

    pub fn deinit(self: *RunCapture) void {
        self.in_pipe.deinit();
        self.out_pipe.deinit();
        self.err_pipe.deinit();
    }

    pub fn run(self: *RunCapture, allocator: std.mem.Allocator, ctx: RunContext, argv: []const []const u8) u8 {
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

pub const HostPty = struct {
    master: c_int,
    slave: c_int,

    pub fn open() !HostPty {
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

    pub fn deinit(self: *HostPty) void {
        _ = std.c.close(self.master);
        _ = std.c.close(self.slave);
        self.master = -1;
        self.slave = -1;
    }

    pub fn termiosNow(self: *HostPty) !std.posix.termios {
        var t: std.posix.termios = undefined;
        if (!tcGetAttr(self.slave, &t)) return error.TermiosGetFailed;
        return t;
    }

    pub fn readMaster(self: *HostPty, buf: []u8) usize {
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

pub fn expectSameTermios(expected: std.posix.termios, actual: std.posix.termios) !void {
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

pub fn writeAllFdBlocking(fd: c_int, bytes: []const u8) void {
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

pub fn sleepMsLocal(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
}

pub fn expectArgvEquals(actual: []const []const u8, expected: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, 0..) |e, i| try std.testing.expectEqualStrings(e, actual[i]);
}

// ---------------------------------------------------------------------------
// Parser tests (TRM-CLI-001.I1, I5, I6, E2; TRM-CLI-002.I1, E1)
// ---------------------------------------------------------------------------

pub const TestSpawner = struct {
    mode: enum { cat, printf, fail_openpty, fake_exit_7 } = .cat,
    spawned_flag: std.atomic.Value(bool) = .init(false),
    spawn_count: usize = 0,
    argc: usize = 0,
    argv: [24]FixedStr(512) = @splat(.{}),
    last_pid: std.posix.pid_t = 0,

    pub fn spawn(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: manager.SpawnRequest) manager.Error!*pty.PtyHandle {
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

    pub fn spawner(self: *TestSpawner) manager.Spawner {
        return .{ .ctx = self, .spawnFn = spawn };
    }
};

pub fn countToken(argv: []const []const u8, needle: []const u8) usize {
    var n: usize = 0;
    for (argv) |item| if (std.mem.eql(u8, item, needle)) {
        n += 1;
    };
    return n;
}
