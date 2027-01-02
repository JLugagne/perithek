const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");
const vaxis = @import("vaxis");
const policy = @import("policy.zig");
const approvals = @import("approvals.zig");
const notifications = @import("notifications.zig");
const notifs_dialog = @import("notifs_dialog.zig");
const state_mod = @import("network_dialog_state.zig");
const render_mod = @import("network_dialog_renderer.zig");
const session_mod = @import("network_dialog_session.zig");

pub fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

pub fn rootWindow(screen: *vaxis.Screen) vaxis.Window {
    return .{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = screen.width,
        .height = screen.height,
        .screen = screen,
    };
}

pub fn gatherScreen(allocator: std.mem.Allocator, screen: *vaxis.Screen) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (0..screen.height) |row| {
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            if (cell.char.grapheme.len > 0) try out.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

pub fn screenRowContaining(allocator: std.mem.Allocator, screen: *vaxis.Screen, needle: []const u8) !?u16 {
    var row_buf: std.ArrayList(u8) = .empty;
    defer row_buf.deinit(allocator);
    for (0..screen.height) |row| {
        row_buf.clearRetainingCapacity();
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            if (cell.char.grapheme.len > 0) try row_buf.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        if (std.mem.indexOf(u8, row_buf.items, needle) != null) return @intCast(row);
    }
    return null;
}

pub fn screenRowText(allocator: std.mem.Allocator, screen: *vaxis.Screen, row: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var col: u16 = 0;
    while (col < screen.width) : (col += 1) {
        const cell = screen.readCell(col, row).?;
        if (cell.char.grapheme.len > 0) try out.appendSlice(allocator, cell.char.grapheme);
        if (cell.char.width == 2) col += 1;
    }
    return out.toOwnedSlice(allocator);
}

pub fn screenRowHasStyledAscii(screen: *vaxis.Screen, row: u16, needle: []const u8, fg: tui.tokens.Rgb) bool {
    if (needle.len == 0 or needle.len > screen.width) return false;
    var start_col: u16 = 0;
    while (start_col + needle.len <= screen.width) : (start_col += 1) {
        var matched = true;
        for (needle, 0..) |byte, i| {
            const cell = screen.readCell(start_col + @as(u16, @intCast(i)), row) orelse {
                matched = false;
                break;
            };
            if (cell.char.width != 1 or cell.char.grapheme.len != 1 or cell.char.grapheme[0] != byte or
                !cell.style.fg.eql(fg.toVaxis()))
            {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

pub fn expectCellSafe(grapheme: []const u8) !void {
    try std.testing.expect(std.unicode.utf8ValidateSlice(grapheme));
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, 0x07) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, '\n') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, '\r') == null);
    try std.testing.expect(std.mem.indexOf(u8, grapheme, "\u{202E}") == null);
    try std.testing.expect(std.mem.indexOf(u8, grapheme, "hijack") == null);
}

pub const TestPort = struct {
    pub fn writeInput(_: ?*anyopaque, _: []const u8) tui.router.PortError!void {}
    pub fn writePaste(_: ?*anyopaque, _: []const u8) tui.router.PortError!void {}
    pub fn mouse(_: ?*anyopaque, _: tui.router.PtyMouseEvent) tui.router.PortError!tui.router.MouseResult {
        return .ignored;
    }
    pub fn scrollShortcut(_: ?*anyopaque, _: tui.router.ScrollKey, _: bool) bool {
        return false;
    }
    pub fn toggleGuest(_: ?*anyopaque) tui.router.PortError!void {}
    pub fn syncFocus(_: ?*anyopaque, _: tui.router.FocusStateView) tui.router.PortError!void {}
    pub fn pollLifecycle(_: ?*anyopaque) tui.router.PortError!tui.router.LifecycleResult {
        return .{ .kind = .none };
    }
    pub fn hasVm(_: ?*anyopaque) bool {
        return false;
    }
    pub fn hasAgent(_: ?*anyopaque) bool {
        return true;
    }
    pub const vtable = tui.router.TerminalPort.VTable{
        .writeInput = writeInput,
        .writePaste = writePaste,
        .mouse = mouse,
        .scrollShortcut = scrollShortcut,
        .toggleGuest = toggleGuest,
        .syncFocus = syncFocus,
        .pollLifecycle = pollLifecycle,
        .hasVm = hasVm,
        .hasAgent = hasAgent,
    };
};

pub const DummyOscWriter = struct {
    pub fn write(_: ?*anyopaque, _: []const u8) tui.osc2.WriteError!void {}
};

pub const ConflictBackend = struct {
    fake: *sandbox.fake_backend.FakeSbxBackend,
    conflicts_left: usize = 1,
    allow_attempts: usize = 0,
    deny_attempts: usize = 0,
    removed_resource: [128]u8 = @splat(0),
    removed_resource_len: usize = 0,
    removed_was_resource: bool = false,
    late_fake: ?*sandbox.fake_backend.FakeSbxBackend = null,
    use_late: bool = false,
    remove_failure_stderr: ?[]const u8 = null,
    fail_allow_host: ?[]const u8 = null,
    fail_deny_host: ?[]const u8 = null,
    conflict_host: ?[]const u8 = null,
    allow_updates_policy_ls: ?[]const u8 = null,
    allow_updates_policy_log: ?[]const u8 = null,
    allow_hosts: [8][80]u8 = @splat(@splat(0)),
    allow_host_lens: [8]usize = @splat(0),
    allow_host_count: usize = 0,
    deny_hosts: [8][80]u8 = @splat(@splat(0)),
    deny_host_lens: [8]usize = @splat(0),
    deny_host_count: usize = 0,

    pub fn recordHost(bufs: *[8][80]u8, lens: *[8]usize, count: *usize, host: []const u8) void {
        if (count.* >= bufs.len) return;
        const index = count.*;
        const n = @min(host.len, bufs[index].len);
        @memcpy(bufs[index][0..n], host[0..n]);
        lens[index] = n;
        count.* += 1;
    }

    pub fn recordedHost(bufs: *const [8][80]u8, lens: *const [8]usize, count: usize, index: usize) []const u8 {
        if (index >= count) return "";
        return bufs[index][0..lens[index]];
    }

    pub fn asBackend(self: *ConflictBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    pub fn listSandboxes(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSandboxes(allocator);
    }
    pub fn loadNetworkLog(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().loadNetworkLog(allocator, sandbox_name);
    }
    pub fn listPolicies(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        if (self.use_late) {
            if (self.late_fake) |late| return late.asBackend().listPolicies(allocator, sandbox_name);
        }
        return self.fake.asBackend().listPolicies(allocator, sandbox_name);
    }
    pub fn listApprovals(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listApprovals(allocator);
    }
    pub fn respondApproval(ctx: *anyopaque, allocator: std.mem.Allocator, id: []const u8, option_id: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().respondApproval(allocator, id, option_id);
    }
    pub fn listSecrets(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSecrets(allocator, sandbox_name);
    }
    pub fn setSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().setSecret(allocator, service, options, secret);
    }
    pub fn removeSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, sandbox_name: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeSecret(allocator, service, sandbox_name);
    }
    pub fn allowNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        self.allow_attempts += 1;
        recordHost(&self.allow_hosts, &self.allow_host_lens, &self.allow_host_count, host);
        if (self.fail_allow_host) |target| {
            if (std.mem.eql(u8, host, target)) {
                const stderr = allocator.dupe(u8, "allow denied by daemon\x1b[31m!\x1b[0m \x1b]2;hijack\x07") catch return .{ .err = .{ .kind = .io_failed } };
                return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
            }
        }
        if (self.conflicts_left > 0 and (self.conflict_host == null or std.mem.eql(u8, host, self.conflict_host.?))) {
            self.conflicts_left -= 1;
            self.use_late = true;
            const stderr = allocator.dupe(u8, "\x1b]2;hijack\x07 conflict: opposite sandbox rule exists") catch return .{ .err = .{ .kind = .io_failed } };
            return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
        }
        const out = self.fake.asBackend().allowNetwork(allocator, sandbox_name, host);
        switch (out) {
            .ok => {
                if (self.allow_updates_policy_ls) |json| self.fake.fixtures.policy_ls_json = json;
                if (self.allow_updates_policy_log) |json| self.fake.fixtures.policy_log_json = json;
            },
            .err => {},
        }
        return out;
    }
    pub fn denyNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        self.deny_attempts += 1;
        recordHost(&self.deny_hosts, &self.deny_host_lens, &self.deny_host_count, host);
        if (self.fail_deny_host) |target| {
            if (std.mem.eql(u8, host, target)) {
                const stderr = allocator.dupe(u8, "deny denied by daemon\x1b[31m!\x1b[0m \x1b]2;hijack\x07") catch return .{ .err = .{ .kind = .io_failed } };
                return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
            }
        }
        return self.fake.asBackend().denyNetwork(allocator, sandbox_name, host);
    }
    pub fn removeNetworkRule(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        if (self.remove_failure_stderr) |text| {
            const stderr = allocator.dupe(u8, text) catch return .{ .err = .{ .kind = .io_failed } };
            return .{ .err = .{ .kind = .non_zero_exit, .stderr = stderr } };
        }
        switch (selector) {
            .id => |id| {
                self.removed_was_resource = false;
                const n = @min(id.len, self.removed_resource.len);
                @memcpy(self.removed_resource[0..n], id[0..n]);
                self.removed_resource_len = n;
            },
            .resource => |resource| {
                self.removed_was_resource = true;
                const n = @min(resource.len, self.removed_resource.len);
                @memcpy(self.removed_resource[0..n], resource[0..n]);
                self.removed_resource_len = n;
            },
        }
        return self.fake.asBackend().removeNetworkRule(allocator, sandbox_name, selector);
    }
    pub fn removeEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeEnvironment(allocator, paths);
    }
    pub fn runEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().runEnvironment(allocator, paths, args);
    }
    pub fn execEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().execEnvironment(allocator, paths, command);
    }
    pub fn streamEvents(ctx: *anyopaque, allocator: std.mem.Allocator, callback: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        const self: *ConflictBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().streamEvents(allocator, callback);
    }

    pub const vtable = sandbox.backend.SbxBackend.VTable{
        .listSandboxes = listSandboxes,
        .loadNetworkLog = loadNetworkLog,
        .listPolicies = listPolicies,
        .listApprovals = listApprovals,
        .respondApproval = respondApproval,
        .listSecrets = listSecrets,
        .setSecret = setSecret,
        .removeSecret = removeSecret,
        .allowNetwork = allowNetwork,
        .denyNetwork = denyNetwork,
        .removeNetworkRule = removeNetworkRule,
        .removeEnvironment = removeEnvironment,
        .runEnvironment = runEnvironment,
        .execEnvironment = execEnvironment,
        .streamEvents = streamEvents,
    };
};
