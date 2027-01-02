const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");

/// Error set for the OSC 2 writer port.
pub const WriteError = error{ WouldBlock, WriteFailed };

/// Output port for OSC 2 sequence and BEL bytes.
pub const Writer = struct {
    ctx: ?*anyopaque = null,
    writeFn: ?*const fn (ctx: ?*anyopaque, bytes: []const u8) WriteError!void = null,

    /// Write a complete OSC 2 or BEL byte sequence.
    pub fn write(self: Writer, bytes: []const u8) WriteError!void {
        if (self.writeFn) |f| return f(self.ctx, bytes);
        return;
    }
};

/// Explicit domain error set for `Osc2Controller` operations.
pub const Error = error{
    OutOfMemory,
    WouldBlock,
    WriteFailed,
};

/// Options for constructing `Osc2Controller`.
pub const Options = struct {
    agent: []const u8 = "",
    sandbox: []const u8 = "",
    bell_alert: bool = false,
    writer: Writer = .{},
};

/// Formatting, lazy emission, unread reset, BEL gating and cleanup state for `TUI-OSC-001`.
/// @implements(TUI-OSC-001#e155e832)
pub const Osc2Controller = struct {
    allocator: std.mem.Allocator,
    writer: Writer,
    agent_name: []u8 = &.{},
    sandbox_name: []u8 = &.{},
    open_approvals: u64 = 0,
    unread_count: u64 = 0,
    bell_alert: bool = false,
    startup_complete: bool = false,
    dialog_open: bool = false,
    title_dirty: bool = true,
    bell_pending: bool = false,
    clear_pending: bool = false,
    last_title: []u8 = &.{},
    seen_approval_ids: std.StringHashMapUnmanaged(u8) = .empty,

    /// Initialize controller state and sanitized labels.
    /// @implements(TUI-OSC-001#e155e832)
    /// @implements(TUI-OSC-001.I2#6aaca3f2)
    /// @implements(TUI-OSC-001.I6#8573e8ed)
    pub fn init(allocator: std.mem.Allocator, options: Options) Error!Osc2Controller {
        const clean_agent = security.display.sanitizeWindowTitle(allocator, options.agent) catch return error.OutOfMemory;
        errdefer if (clean_agent.len > 0) allocator.free(clean_agent);
        const clean_sandbox = security.display.sanitizeWindowTitle(allocator, options.sandbox) catch return error.OutOfMemory;
        errdefer if (clean_sandbox.len > 0) allocator.free(clean_sandbox);
        return .{
            .allocator = allocator,
            .writer = options.writer,
            .agent_name = clean_agent,
            .sandbox_name = clean_sandbox,
            .bell_alert = options.bell_alert,
        };
    }

    /// Release labels, seen approval IDs and last emitted title.
    pub fn deinit(self: *Osc2Controller) void {
        self.freeSeenIds();
        if (self.agent_name.len > 0) self.allocator.free(self.agent_name);
        if (self.sandbox_name.len > 0) self.allocator.free(self.sandbox_name);
        if (self.last_title.len > 0) self.allocator.free(self.last_title);
        self.agent_name = &.{};
        self.sandbox_name = &.{};
        self.last_title = &.{};
        self.* = undefined;
    }

    fn freeSeenIds(self: *Osc2Controller) void {
        var it = self.seen_approval_ids.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.seen_approval_ids.deinit(self.allocator);
        self.seen_approval_ids = .empty;
    }

    /// Update displayed labels (sanitized through SEC-DSP-001).
    /// @implements(TUI-OSC-001.I6#8573e8ed)
    pub fn setLabels(self: *Osc2Controller, agent: []const u8, sandbox_name: []const u8) Error!void {
        const clean_agent = security.display.sanitizeWindowTitle(self.allocator, agent) catch return error.OutOfMemory;
        errdefer if (clean_agent.len > 0) self.allocator.free(clean_agent);
        const clean_sandbox = security.display.sanitizeWindowTitle(self.allocator, sandbox_name) catch return error.OutOfMemory;
        errdefer if (clean_sandbox.len > 0) self.allocator.free(clean_sandbox);
        const changed = !std.mem.eql(u8, self.agent_name, clean_agent) or
            !std.mem.eql(u8, self.sandbox_name, clean_sandbox);
        if (self.agent_name.len > 0) self.allocator.free(self.agent_name);
        if (self.sandbox_name.len > 0) self.allocator.free(self.sandbox_name);
        self.agent_name = clean_agent;
        self.sandbox_name = clean_sandbox;
        if (changed) self.title_dirty = true;
    }

    /// Enable or disable ASCII BEL on unseen post-startup approvals.
    pub fn setBellAlert(self: *Osc2Controller, enabled: bool) void {
        self.bell_alert = enabled;
    }

    /// Replace open-approval and unread counters, enforcing zero unread while the
    /// Notifications & Approvals dialog is open.
    /// @implements(TUI-OSC-001.I1#36a2020f)
    /// @implements(TUI-OSC-001.I4#b4f510a2)
    pub fn setCounters(self: *Osc2Controller, open_approvals: u64, unread_count: u64) void {
        const effective_unread: u64 = if (self.dialog_open) 0 else unread_count;
        if (self.open_approvals == open_approvals and self.unread_count == effective_unread) return;
        self.open_approvals = open_approvals;
        self.unread_count = effective_unread;
        self.title_dirty = true;
    }

    /// Saturating sum of open approvals and unread alerts.
    /// @implements(TUI-OSC-001.I1#36a2020f)
    pub fn totalAlerts(self: *const Osc2Controller) u64 {
        return self.open_approvals +| self.unread_count;
    }

    /// True after initial startup resynchronization has been observed.
    pub fn startupComplete(self: *const Osc2Controller) bool {
        return self.startup_complete;
    }

    fn ingestApprovals(self: *Osc2Controller, approvals: []const sandbox.backend.ApprovalRequest, is_startup: bool) Error!void {
        for (approvals) |ap| {
            if (ap.id.len == 0) continue;
            if (self.seen_approval_ids.contains(ap.id)) continue;
            const key = self.allocator.dupe(u8, ap.id) catch return error.OutOfMemory;
            self.seen_approval_ids.put(self.allocator, key, 0) catch {
                self.allocator.free(key);
                return error.OutOfMemory;
            };
            if (!is_startup and self.startup_complete and self.bell_alert) {
                self.bell_pending = true;
            }
        }
    }

    /// Record startup resync approvals as already seen and arm post-startup gating.
    /// @implements(TUI-OSC-001.I5#d241b464)
    /// @implements(TUI-OSC-001.I4#b4f510a2)
    pub fn completeStartupResync(self: *Osc2Controller, approvals: []const sandbox.backend.ApprovalRequest) Error!void {
        try self.ingestApprovals(approvals, true);
        self.startup_complete = true;
        const open_approvals: u64 = @intCast(approvals.len);
        if (self.open_approvals != open_approvals) {
            self.open_approvals = open_approvals;
            self.title_dirty = true;
        }
    }

    /// Record observed open approval IDs; unseen post-startup IDs may queue BEL.
    /// @implements(TUI-OSC-001.I5#d241b464)
    pub fn observeApprovals(self: *Osc2Controller, approvals: []const sandbox.backend.ApprovalRequest) Error!void {
        try self.ingestApprovals(approvals, false);
    }

    /// Enter Notifications & Approvals: reset unread to 0 and immediately flush OSC 2.
    /// @implements(TUI-OSC-001.I4#b4f510a2)
    /// @implements(TUI-OSC-001.S2#c56a8191)
    pub fn enterApprovalsDialog(self: *Osc2Controller) Error!void {
        self.dialog_open = true;
        self.unread_count = 0;
        self.title_dirty = true;
        return self.flush();
    }

    /// Leave Notifications & Approvals without resetting unread.
    pub fn leaveApprovalsDialog(self: *Osc2Controller) void {
        self.dialog_open = false;
    }

    fn formatTitle(self: *const Osc2Controller, allocator: std.mem.Allocator) Error![]u8 {
        const total = self.totalAlerts();
        if (total > 0) {
            return std.fmt.allocPrint(
                allocator,
                "[!{d}] perithek · {s}",
                .{ total, self.sandbox_name },
            ) catch return error.OutOfMemory;
        }
        return std.fmt.allocPrint(
            allocator,
            "perithek · {s}",
            .{self.sandbox_name},
        ) catch return error.OutOfMemory;
    }

    /// Emit pending OSC 2 title and/or BEL, preserving dirty state on WouldBlock.
    /// @implements(TUI-OSC-001.I2#6aaca3f2)
    /// @implements(TUI-OSC-001.I3#18f9f1d2)
    /// @implements(TUI-OSC-001.E1#c3db2c34)
    pub fn flush(self: *Osc2Controller) Error!void {
        if (!self.clear_pending and !self.title_dirty and !self.bell_pending) return;
        if (self.clear_pending) {
            self.writer.write("\x1b]2;\x07") catch |err| {
                return switch (err) {
                    error.WouldBlock => error.WouldBlock,
                    error.WriteFailed => error.WriteFailed,
                };
            };
            self.clear_pending = false;
            if (self.last_title.len > 0) self.allocator.free(self.last_title);
            self.last_title = &.{};
        }
        if (self.title_dirty) {
            const title = try self.formatTitle(self.allocator);
            defer self.allocator.free(title);
            if (!std.mem.eql(u8, title, self.last_title)) {
                const new_last = self.allocator.dupe(u8, title) catch return error.OutOfMemory;
                const osc = std.fmt.allocPrint(self.allocator, "\x1b]2;{s}\x07", .{title}) catch {
                    self.allocator.free(new_last);
                    return error.OutOfMemory;
                };
                defer self.allocator.free(osc);
                self.writer.write(osc) catch |err| {
                    self.allocator.free(new_last);
                    self.title_dirty = true;
                    return switch (err) {
                        error.WouldBlock => error.WouldBlock,
                        error.WriteFailed => error.WriteFailed,
                    };
                };
                if (self.last_title.len > 0) self.allocator.free(self.last_title);
                self.last_title = new_last;
            }
            self.title_dirty = false;
        }
        if (self.bell_pending) {
            self.writer.write(&[_]u8{0x07}) catch |err| {
                self.bell_pending = true;
                return switch (err) {
                    error.WouldBlock => error.WouldBlock,
                    error.WriteFailed => error.WriteFailed,
                };
            };
            self.bell_pending = false;
        }
    }

    /// Emit a clean empty OSC 2 title (`\x1b]2;\x07`) on exit.
    /// @implements(TUI-OSC-001.I7#1de2873b)
    pub fn clearTitle(self: *Osc2Controller) void {
        self.title_dirty = false;
        self.bell_pending = false;
        if (self.writer.write("\x1b]2;\x07")) |_| {
            self.clear_pending = false;
            if (self.last_title.len > 0) self.allocator.free(self.last_title);
            self.last_title = &.{};
        } else |_| {
            self.clear_pending = true;
        }
    }

    /// Alias for `clearTitle` used during terminal teardown.
    /// @implements(TUI-OSC-001.I7#1de2873b)
    pub fn restoreTitle(self: *Osc2Controller) void {
        self.clearTitle();
    }

    /// Reset seen approval IDs and startup gating on sandbox recreation.
    /// @implements(TUI-OSC-001.I5#d241b464)
    pub fn resetForRecreation(self: *Osc2Controller) void {
        self.freeSeenIds();
        self.startup_complete = false;
        self.bell_pending = false;
        self.open_approvals = 0;
        self.title_dirty = true;
    }
};

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

const FakeWriter = struct {
    allocator: std.mem.Allocator = std.testing.allocator,
    bytes: std.ArrayList(u8) = .empty,
    attempts: usize = 0,
    fail_at: ?usize = null,
    fail_code: WriteError = error.WouldBlock,

    fn deinit(self: *FakeWriter, allocator: std.mem.Allocator) void {
        self.bytes.deinit(allocator);
    }

    fn port(self: *FakeWriter) Writer {
        return .{ .ctx = self, .writeFn = write };
    }

    fn write(ctx: ?*anyopaque, data: []const u8) WriteError!void {
        const self: *FakeWriter = @ptrCast(@alignCast(ctx.?));
        self.attempts += 1;
        if (self.fail_at) |at| {
            if (self.attempts == at) return self.fail_code;
        }
        self.bytes.appendSlice(self.allocator, data) catch return error.WriteFailed;
    }

    fn take(self: *FakeWriter, allocator: std.mem.Allocator) ![]u8 {
        const out = try allocator.dupe(u8, self.bytes.items);
        self.bytes.clearRetainingCapacity();
        return out;
    }
};

fn makeApproval(id_buf: []u8, title_buf: []u8) sandbox.backend.ApprovalRequest {
    return .{
        .id = id_buf,
        .title = title_buf,
        .options = &.{},
    };
}

fn makeApprovals(ids: []const []const u8) ![]sandbox.backend.ApprovalRequest {
    const out = try std.testing.allocator.alloc(sandbox.backend.ApprovalRequest, ids.len);
    for (ids, 0..) |id, i| {
        const id_copy = try std.testing.allocator.dupe(u8, id);
        errdefer std.testing.allocator.free(id_copy);
        const title_copy = try std.testing.allocator.dupe(u8, "approval");
        errdefer std.testing.allocator.free(title_copy);
        out[i] = .{ .id = id_copy, .title = title_copy, .options = &.{} };
    }
    return out;
}

fn freeApprovals(items: []sandbox.backend.ApprovalRequest) void {
    for (items) |*item| {
        std.testing.allocator.free(item.id);
        std.testing.allocator.free(item.title);
    }
    if (items.len > 0) std.testing.allocator.free(items);
}

test "TUI-OSC-001.I1 saturating total equals open approvals plus unread alerts" {
    // @test(TUI-OSC-001.I1#36a2020f)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    ctl.setCounters(2, 5);
    try expectEqual(@as(u64, 7), ctl.totalAlerts());
    ctl.setCounters(std.math.maxInt(u64), 5);
    try expectEqual(std.math.maxInt(u64), ctl.totalAlerts());
    try ctl.flush();
    const out = try fw.take(allocator);
    defer allocator.free(out);
    try expect(std.mem.startsWith(u8, out, "\x1b]2;[!18446744073709551615] perithek · my-box\x07"));
}

test "TUI-OSC-001.I2 exact title format for positive and zero totals" {
    // @test(TUI-OSC-001.I2#6aaca3f2)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();

    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;perithek · my-box\x07", out);
    }
    ctl.setCounters(1, 3);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;[!4] perithek · my-box\x07", out);
    }
    ctl.setCounters(0, 0);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;perithek · my-box\x07", out);
    }
}

test "TUI-OSC-001.I3 lazy delta emission only writes when title changes" {
    // @test(TUI-OSC-001.I3#18f9f1d2)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "claude",
        .sandbox = "claude-demo",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    try ctl.flush();
    const first = try fw.take(allocator);
    defer allocator.free(first);
    try expect(std.mem.indexOf(u8, first, "perithek · claude-demo") != null);
    try expectEqual(@as(usize, 1), fw.attempts);

    try ctl.flush();
    ctl.setCounters(0, 0);
    try ctl.flush();
    try expectEqual(@as(usize, 0), fw.bytes.items.len);
    try expectEqual(@as(usize, 1), fw.attempts);

    ctl.setCounters(0, 2);
    try ctl.flush();
    const second = try fw.take(allocator);
    defer allocator.free(second);
    try expectEqualStrings("\x1b]2;[!2] perithek · claude-demo\x07", second);
    try expectEqual(@as(usize, 2), fw.attempts);

    try ctl.flush();
    try expectEqual(@as(usize, 2), fw.attempts);
}

test "TUI-OSC-001.I4 entering dialog resets unread and immediately updates OSC 2" {
    // @test(TUI-OSC-001.I4#b4f510a2)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    ctl.setCounters(1, 3);
    try ctl.flush();
    {
        const drained = try fw.take(allocator);
        allocator.free(drained);
    }

    try ctl.enterApprovalsDialog();
    try expectEqual(@as(u64, 0), ctl.unread_count);
    try expectEqual(@as(u64, 1), ctl.totalAlerts());
    const out = try fw.take(allocator);
    defer allocator.free(out);
    try expectEqualStrings("\x1b]2;[!1] perithek · my-box\x07", out);
    ctl.leaveApprovalsDialog();
}

test "TUI-OSC-001.S2 opening approvals resets unread from 3 to 0 and immediately updates OSC 2" {
    // @test(TUI-OSC-001.S2#c56a8191)
    // @test(TUI-OSC-001.I4#b4f510a2)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    ctl.setCounters(1, 3);
    try ctl.flush();
    {
        const initial = try fw.take(allocator);
        defer allocator.free(initial);
        try expectEqualStrings("\x1b]2;[!4] perithek · my-box\x07", initial);
    }
    try ctl.enterApprovalsDialog();
    const updated = try fw.take(allocator);
    defer allocator.free(updated);
    try expectEqualStrings("\x1b]2;[!1] perithek · my-box\x07", updated);
}

test "TUI-OSC-001.I4 setCounters enforces zero unread while approvals dialog is open" {
    // @test(TUI-OSC-001.I4#b4f510a2)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    ctl.setCounters(0, 4);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;[!4] perithek · my-box\x07", out);
    }

    try ctl.enterApprovalsDialog();
    try expect(ctl.dialog_open);
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;perithek · my-box\x07", out);
    }
    // Standalone caller cannot re-inflate unread while dialog remains open.
    ctl.setCounters(2, 9);
    try expectEqual(@as(u64, 0), ctl.unread_count);
    try expectEqual(@as(u64, 2), ctl.totalAlerts());
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;[!2] perithek · my-box\x07", out);
    }
    // Leaving the dialog allows unread counts again.
    ctl.leaveApprovalsDialog();
    ctl.setCounters(2, 9);
    try expectEqual(@as(u64, 9), ctl.unread_count);
    try expectEqual(@as(u64, 11), ctl.totalAlerts());
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;[!11] perithek · my-box\x07", out);
    }
}

test "TUI-OSC-001.I4 ResyncState integration suppresses unread while dialog open and counts reconnect deltas" {
    // @test(TUI-OSC-001.I4#b4f510a2)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"my-box\",\"id\":\"sbx-1\",\"agent\":\"opencode\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":10}]}",
    });
    var state = try sandbox.resync.ResyncState.init(allocator, "my-box");
    defer state.deinit();

    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();

    try applyResync(allocator, fake.asBackend(), &state, .startup);
    var sum = state.summary();
    try expectEqual(@as(u64, 0), sum.unread_count);
    ctl.setCounters(@intCast(sum.open_approvals), sum.unread_count);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;perithek · my-box\x07", out);
    }

    // Live blocked alerts increment unread (2).
    try state.applyLiveBlocked("a.example.com");
    try state.applyLiveBlocked("a.example.com");
    sum = state.summary();
    try expectEqual(@as(u64, 2), sum.unread_count);
    ctl.setCounters(@intCast(sum.open_approvals), sum.unread_count);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expect(std.mem.indexOf(u8, out, "[!2] perithek · my-box") != null);
    }

    // Entering dialog clears unread and suppresses alerts while open.
    state.setDialogOpen(true);
    try ctl.enterApprovalsDialog();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;perithek · my-box\x07", out);
    }
    try state.applyLiveBlocked("a.example.com");
    sum = state.summary();
    try expectEqual(@as(u64, 0), sum.unread_count);
    // Reconnect positive delta above advanced baseline is also suppressed while dialog open.
    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":16}]}";
    try applyResync(allocator, fake.asBackend(), &state, .reconnect);
    sum = state.summary();
    try expectEqual(@as(u64, 0), sum.unread_count);
    try expectEqual(@as(u64, 16), state.baselineForHost("a.example.com"));
    ctl.setCounters(@intCast(sum.open_approvals), sum.unread_count);
    try ctl.flush();
    try expectEqual(@as(usize, 0), fw.bytes.items.len);

    // Leaving dialog resumes counting reconnect positive deltas only.
    state.setDialogOpen(false);
    ctl.leaveApprovalsDialog();
    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":19}]}";
    try applyResync(allocator, fake.asBackend(), &state, .reconnect);
    sum = state.summary();
    try expectEqual(@as(u64, 3), sum.unread_count);
    ctl.setCounters(@intCast(sum.open_approvals), sum.unread_count);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;[!3] perithek · my-box\x07", out);
    }
}

fn applyResync(
    allocator: std.mem.Allocator,
    sx: sandbox.backend.SbxBackend,
    state: *sandbox.resync.ResyncState,
    reason: sandbox.resync.ResyncReason,
) !void {
    var cause: ?sandbox.resync.OfflineCause = null;
    var snap = try sandbox.resync.fetchSnapshot(allocator, sx, state.activeSandbox(), &cause);
    defer snap.deinit(allocator);
    var retired = state.applySnapshot(reason, &snap);
    retired.deinit(allocator);
}

test "TUI-OSC-001.I5 S1 BEL only for unseen post-startup approvals and never for blocked alerts" {
    // @test(TUI-OSC-001.I5#d241b464)
    // @test(TUI-OSC-001.S1#da40c220)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .bell_alert = true,
        .writer = fw.port(),
    });
    defer ctl.deinit();

    // Startup resync with an existing approval never emits BEL.
    const startup_approvals = try makeApprovals(&.{"apr-startup"});
    defer freeApprovals(startup_approvals);
    try ctl.completeStartupResync(startup_approvals);
    ctl.setCounters(1, 0);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expect(std.mem.indexOf(u8, out, "[!1] perithek · my-box") != null);
        try expect(std.mem.indexOfScalar(u8, out, 0x07) != null); // only OSC terminator
        try expectEqual(@as(usize, 1), std.mem.count(u8, out, &[_]u8{0x07}));
    }

    // New controller for S1: zero approvals/unread at startup, then two new approvals.
    var ctl2 = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .bell_alert = true,
        .writer = fw.port(),
    });
    defer ctl2.deinit();
    try ctl2.completeStartupResync(&.{});
    ctl2.setCounters(0, 0);
    try ctl2.flush();
    {
        const drained = try fw.take(allocator);
        allocator.free(drained);
    }

    const new_approvals = try makeApprovals(&.{ "apr-1", "apr-2" });
    defer freeApprovals(new_approvals);
    try ctl2.observeApprovals(new_approvals);
    ctl2.setCounters(2, 0);
    try ctl2.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expect(std.mem.startsWith(u8, out, "\x1b]2;[!2] perithek · my-box\x07"));
        try expect(std.mem.endsWith(u8, out, "\x07"));
        try expect(std.mem.count(u8, out, &[_]u8{0x07}) == 2);
    }
    // Duplicate/already-seen approval IDs never re-emit BEL.
    try ctl2.observeApprovals(new_approvals);
    ctl2.setCounters(2, 0);
    try ctl2.flush();
    try expectEqual(@as(usize, 0), fw.bytes.items.len);
    // Blocked-connection alerts change the title but never emit BEL.
    ctl2.setCounters(2, 1);
    try ctl2.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;[!3] perithek · my-box\x07", out);
        try expect(std.mem.indexOfScalar(u8, out, 0x07) != null);
        try expectEqual(@as(usize, 1), std.mem.count(u8, out, &[_]u8{0x07}));
    }

    // bell_alert false: unseen approval updates title but no extra BEL.
    var fw_off = FakeWriter{};
    defer fw_off.deinit(allocator);
    var ctl_off = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .bell_alert = false,
        .writer = fw_off.port(),
    });
    defer ctl_off.deinit();
    try ctl_off.completeStartupResync(&.{});
    try ctl_off.observeApprovals(new_approvals);
    ctl_off.setCounters(2, 0);
    try ctl_off.flush();
    const out_off = try fw_off.take(allocator);
    defer allocator.free(out_off);
    try expectEqual(@as(usize, 1), std.mem.count(u8, out_off, &[_]u8{0x07}));
}

test "TUI-OSC-001.I5 recreation reset clears seen IDs and startup gating without leaks" {
    // @test(TUI-OSC-001.I5#d241b464)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .bell_alert = true,
        .writer = fw.port(),
    });
    defer ctl.deinit();

    const old_ids = try makeApprovals(&.{"apr-old"});
    defer freeApprovals(old_ids);
    try ctl.completeStartupResync(old_ids);
    ctl.resetForRecreation();
    try expect(!ctl.startupComplete());
    ctl.resetForRecreation();
    const fresh = try makeApprovals(&.{"apr-old"});
    defer freeApprovals(fresh);
    try ctl.completeStartupResync(fresh);
    ctl.setCounters(1, 0);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqual(@as(usize, 1), std.mem.count(u8, out, &[_]u8{0x07}));
    }
    const newer = try makeApprovals(&.{"apr-new"});
    defer freeApprovals(newer);
    try ctl.observeApprovals(newer);
    try ctl.flush();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqual(@as(usize, 1), out.len);
        try expectEqual(@as(u8, 0x07), out[0]);
    }
}

test "TUI-OSC-001.I6 property: adversarial labels cannot terminate or hijack OSC 2" {
    // @test(TUI-OSC-001.I6#8573e8ed)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const agent = try testutil.randomAdversarialString(allocator, rng, 6);
            defer allocator.free(agent);
            const sandbox_text = try testutil.randomAdversarialString(allocator, rng, 6);
            defer allocator.free(sandbox_text);
            var fw = FakeWriter{};
            defer fw.deinit(allocator);
            var ctl = try Osc2Controller.init(allocator, .{
                .agent = agent,
                .sandbox = sandbox_text,
                .bell_alert = false,
                .writer = fw.port(),
            });
            defer ctl.deinit();
            ctl.setCounters(2, 0);
            try ctl.flush();
            const out = try fw.take(allocator);
            defer allocator.free(out);
            try expect(std.mem.startsWith(u8, out, "\x1b]2;"));
            try expect(std.mem.endsWith(u8, out, "\x07"));
            try expectEqual(@as(usize, 1), std.mem.count(u8, out, &[_]u8{0x07}));
            try expectEqual(@as(usize, 1), std.mem.count(u8, out, &[_]u8{0x1b}));
            try expect(std.mem.indexOf(u8, out, "hijack") == null);
            try expect(std.mem.indexOf(u8, out, "\x1b\\") == null);
            const inner = out[4 .. out.len - 1];
            try expect(std.unicode.utf8ValidateSlice(inner));
            var it = std.unicode.Utf8View.initUnchecked(inner).iterator();
            while (it.nextCodepoint()) |cp| {
                if (cp <= 0x1F or cp == 0x7F) return error.UnsafeTitle;
                if (cp >= 0x80 and cp <= 0x9F) return error.UnsafeTitle;
                if (cp >= 0x202A and cp <= 0x202E) return error.UnsafeTitle;
                if (cp >= 0x2066 and cp <= 0x2069) return error.UnsafeTitle;
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TUI-OSC-001.I7 clearTitle and restoreTitle emit clean empty OSC 2" {
    // @test(TUI-OSC-001.I7#1de2873b)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    ctl.setCounters(2, 3);
    try ctl.flush();
    {
        const drained = try fw.take(allocator);
        allocator.free(drained);
    }
    ctl.clearTitle();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;\x07", out);
    }
    ctl.restoreTitle();
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;\x07", out);
    }
}

test "TUI-OSC-001.E1 WouldBlock keeps counters and retries dirty title and BEL cleanly" {
    // @test(TUI-OSC-001.E1#c3db2c34)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{ .fail_at = 1 };
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    ctl.setCounters(1, 2);
    try expectError(error.WouldBlock, ctl.flush());
    try expectEqual(@as(u64, 3), ctl.totalAlerts());
    try expect(ctl.title_dirty);
    try expectEqual(@as(usize, 0), fw.bytes.items.len);
    try ctl.flush();
    try expect(!ctl.title_dirty);
    {
        const out = try fw.take(allocator);
        defer allocator.free(out);
        try expectEqualStrings("\x1b]2;[!3] perithek · my-box\x07", out);
    }

    // BEL write would-block: title already emitted, BEL retried alone next cycle.
    var fw2 = FakeWriter{ .fail_at = 2 };
    defer fw2.deinit(allocator);
    var ctl2 = try Osc2Controller.init(allocator, .{
        .agent = "opencode",
        .sandbox = "my-box",
        .bell_alert = true,
        .writer = fw2.port(),
    });
    defer ctl2.deinit();
    try ctl2.completeStartupResync(&.{});
    const new_ids = try makeApprovals(&.{"apr-1"});
    defer freeApprovals(new_ids);
    try ctl2.observeApprovals(new_ids);
    ctl2.setCounters(1, 0);
    try expectError(error.WouldBlock, ctl2.flush());
    try expect(ctl2.bell_pending);
    try expectEqual(@as(u64, 1), ctl2.totalAlerts());
    try ctl2.flush();
    try expect(!ctl2.bell_pending);
    {
        const out = try fw2.take(allocator);
        defer allocator.free(out);
        try expect(std.mem.startsWith(u8, out, "\x1b]2;[!1] perithek · my-box\x07"));
        try expect(std.mem.endsWith(u8, out, "\x07"));
        try expectEqual(@as(usize, 2), std.mem.count(u8, out, &[_]u8{0x07}));
    }
}

test "TUI-OSC-001 setLabels updates sanitized labels and suppresses unchanged emission" {
    // @test(TUI-OSC-001.I2#6aaca3f2)
    // @test(TUI-OSC-001.I6#8573e8ed)
    const allocator = std.testing.allocator;
    var fw = FakeWriter{};
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .agent = "claude",
        .sandbox = "box-a",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    try ctl.flush();
    {
        const drained = try fw.take(allocator);
        allocator.free(drained);
    }
    try ctl.setLabels("opencode\x1b]2;EVIL\x07", "box-b\x07");
    try ctl.flush();
    const out = try fw.take(allocator);
    defer allocator.free(out);
    try expectEqualStrings("\x1b]2;perithek · box-b\x07", out);
    try ctl.flush();
    try expectEqual(@as(usize, 0), fw.bytes.items.len);
}

test "TUI-OSC-001 controller OOM safety via checkAllAllocationFailures" {
    const Impl = struct {
        fn sinkWrite(_: ?*anyopaque, _: []const u8) WriteError!void {}

        fn run(allocator: std.mem.Allocator) !void {
            var ctl = try Osc2Controller.init(allocator, .{
                .agent = "opencode",
                .sandbox = "my-box",
                .bell_alert = true,
                .writer = .{ .writeFn = sinkWrite },
            });
            defer ctl.deinit();
            try ctl.setLabels("opencode-new", "my-box-new");
            var id1 = [_]u8{ 'a', 'p', 'r', '-', '1' };
            var title1 = [_]u8{ 't', '1' };
            var id2 = [_]u8{ 'a', 'p', 'r', '-', '2' };
            var title2 = [_]u8{ 't', '2' };
            const startup = [_]sandbox.backend.ApprovalRequest{makeApproval(&id1, &title1)};
            try ctl.completeStartupResync(&startup);
            ctl.setCounters(1, 0);
            try ctl.flush();
            const seen = [_]sandbox.backend.ApprovalRequest{makeApproval(&id1, &title1)};
            try ctl.observeApprovals(&seen);
            const fresh = [_]sandbox.backend.ApprovalRequest{makeApproval(&id2, &title2)};
            try ctl.observeApprovals(&fresh);
            ctl.setCounters(2, 1);
            try ctl.flush();
            try ctl.enterApprovalsDialog();
            ctl.leaveApprovalsDialog();
            ctl.resetForRecreation();
            try ctl.flush();
            ctl.clearTitle();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG tui osc2 clearTitle drops WouldBlock cleanup and leaves no retry pending" {
    const allocator = std.testing.allocator;
    var fw = FakeWriter{ .fail_at = 1, .fail_code = error.WouldBlock };
    defer fw.deinit(allocator);
    var ctl = try Osc2Controller.init(allocator, .{
        .sandbox = "box",
        .writer = fw.port(),
    });
    defer ctl.deinit();
    ctl.clearTitle();
    try std.testing.expectEqual(@as(usize, 0), fw.bytes.items.len);
    try ctl.flush();
    try std.testing.expectEqualStrings("\x1b]2;\x07", fw.bytes.items);
}
