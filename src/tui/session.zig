const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const vaxis = @import("vaxis");
const focus = @import("focus.zig");
const menu = @import("menu.zig");
const router_mod = @import("router.zig");
const status_bar = @import("status_bar.zig");
const osc2 = @import("osc2.zig");
const tokens = @import("tokens.zig");

/// Maximum number of sanitized agent lines printed after a non-zero exit.
pub const max_exit_lines: usize = 20;
/// Maximum total sanitized bytes captured for the exit diagnostic.
pub const max_exit_tail_bytes: usize = 4096;

/// Bounded sanitized tail of visible agent lines captured before PTY teardown.
pub const ExitTail = struct {
    data: [max_exit_tail_bytes]u8 = undefined,
    len: usize = 0,
    starts: [max_exit_lines]usize = @splat(0),
    ends: [max_exit_lines]usize = @splat(0),
    count: usize = 0,

    /// Return line `index` (0-based, oldest captured line first).
    pub fn line(self: *const ExitTail, index: usize) []const u8 {
        if (index >= self.count) return self.data[0..0];
        return self.data[self.starts[index]..self.ends[index]];
    }

    /// Return all captured lines packed contiguously (no separators).
    pub fn bytes(self: *const ExitTail) []const u8 {
        return self.data[0..self.len];
    }
};

const CapturedLine = struct {
    owned: []u8,
};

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

/// Capture up to the last 20 non-empty visible sanitized lines from `vt_state`.
pub fn captureExitTail(allocator: std.mem.Allocator, vt_state: *terminal.vt.VtState, out: *ExitTail) !void {
    out.* = .{};
    const rows = vt_state.rows();
    var collected: std.ArrayList(CapturedLine) = .empty;
    defer {
        for (collected.items) |item| {
            if (item.owned.len > 0) allocator.free(item.owned);
        }
        collected.deinit(allocator);
    }

    var total: usize = 0;
    var remaining_rows: usize = rows;
    while (remaining_rows > 0 and collected.items.len < max_exit_lines) {
        remaining_rows -= 1;
        const raw = vt_state.rowText(allocator, remaining_rows) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        defer allocator.free(raw);
        const cleaned = security.display.sanitizeUiText(allocator, raw) catch return error.OutOfMemory;
        const trimmed = std.mem.trim(u8, cleaned, " \t\r\n");
        if (trimmed.len == 0) {
            allocator.free(cleaned);
            continue;
        }
        const available = max_exit_tail_bytes - total;
        if (available == 0) {
            allocator.free(cleaned);
            break;
        }
        const take = if (trimmed.len > available) utf8Prefix(trimmed, available) else trimmed;
        if (take.len == 0) {
            allocator.free(cleaned);
            break;
        }
        const line_copy = allocator.dupe(u8, take) catch {
            allocator.free(cleaned);
            return error.OutOfMemory;
        };
        allocator.free(cleaned);
        collected.append(allocator, .{ .owned = line_copy }) catch {
            allocator.free(line_copy);
            return error.OutOfMemory;
        };
        total += line_copy.len;
        if (take.len < trimmed.len) break;
    }

    var pos: usize = 0;
    var idx: usize = collected.items.len;
    var out_index: usize = 0;
    while (idx > 0 and out_index < max_exit_lines) {
        idx -= 1;
        const line = collected.items[idx].owned;
        out.starts[out_index] = pos;
        @memcpy(out.data[pos..][0..line.len], line);
        pos += line.len;
        out.ends[out_index] = pos;
        out_index += 1;
    }
    out.count = out_index;
    out.len = pos;
}

fn writeFdRawOnce(fd: c_int, bytes: []const u8) osc2.WriteError!void {
    if (fd < 0) return error.WriteFailed;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = std.c.write(fd, bytes[offset..].ptr, bytes.len - offset);
        if (rc > 0) {
            offset += @intCast(rc);
            continue;
        }
        if (rc == 0) return error.WriteFailed;
        const err = std.posix.errno(rc);
        if (err == .INTR) continue;
        if (err == .AGAIN) return error.WouldBlock;
        return error.WriteFailed;
    }
}

fn writeFdBestEffort(fd: c_int, bytes: []const u8) void {
    if (fd < 0) return;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = std.c.write(fd, bytes[offset..].ptr, bytes.len - offset);
        if (rc > 0) {
            offset += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return;
    }
}

/// Emit the post-alt-screen diagnostic for a non-zero agent exit.
pub fn emitExitDiagnostic(
    allocator: std.mem.Allocator,
    stderr_fd: c_int,
    agent_name: []const u8,
    code: u8,
    tail: *const ExitTail,
) void {
    if (stderr_fd < 0) return;
    const clean_agent = security.display.sanitizeUiText(allocator, agent_name) catch null;
    defer if (clean_agent) |a| allocator.free(a);
    const agent_text = if (clean_agent) |a| (if (a.len > 0) a else "agent") else "agent";
    const header_agent = if (agent_text.len > 128) utf8Prefix(agent_text, 128) else agent_text;
    var header_buf: [256]u8 = undefined;
    const header = std.fmt.bufPrint(
        &header_buf,
        "perithek: {s} exited with status {d}\n",
        .{ header_agent, code },
    ) catch "perithek: agent exited with non-zero status\n";
    writeFdBestEffort(stderr_fd, header);
    for (0..tail.count) |i| {
        const sanitized = security.display.sanitizeUiText(allocator, tail.line(i)) catch null;
        defer if (sanitized) |s| allocator.free(s);
        const line = sanitized orelse continue;
        if (line.len == 0) continue;
        writeFdBestEffort(stderr_fd, line);
        writeFdBestEffort(stderr_fd, "\n");
    }
}

/// Session runner vtable entry wired into `terminal.cli.SessionRunner`.
pub fn runner() terminal.cli.SessionRunner {
    return .{ .ctx = null, .vtable = &runner_vtable };
}

fn runnerRun(_: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.cli.SessionRequest) u8 {
    return run(allocator, request);
}

const runner_vtable = terminal.cli.SessionRunner.VTable{ .run = runnerRun };

const LoopError = error{ OutOfMemory, Failed };

const SessionResult = struct {
    exit_code: u8 = 0,
    agent_failed: bool = false,
    agent_name: []const u8 = "",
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

fn mapRouterError(err: router_mod.Error) LoopError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Failed,
    };
}

const OscWriter = struct {
    fd: c_int,

    fn write(ctx: ?*anyopaque, bytes: []const u8) osc2.WriteError!void {
        const self: *OscWriter = @ptrCast(@alignCast(ctx.?));
        return writeFdRawOnce(self.fd, bytes);
    }

    fn port(self: *OscWriter) osc2.Writer {
        return .{ .ctx = self, .writeFn = write };
    }
};

const OverlayState = struct {
    worker: *sandbox.events.EventWorker,
    osc2_ctl: *osc2.Osc2Controller,
    menu_open: bool = false,

    fn sink(self: *OverlayState) router_mod.OverlaySink {
        return .{ .ctx = self, .vtable = &overlay_vtable };
    }

    fn dialogKey(_: ?*anyopaque, _: vaxis.Key) void {}
    fn dialogPaste(_: ?*anyopaque, _: []const u8) void {}
    fn overlayMouse(_: ?*anyopaque, _: focus.Focus, _: terminal.vt.MouseEvent) void {}

    fn notice(ctx: ?*anyopaque, note: router_mod.Notice) void {
        const self: *OverlayState = @ptrCast(@alignCast(ctx.?));
        switch (note.kind) {
            .dialog_opened => {
                self.worker.setDialogOpen(true);
                if (note.dialog_kind) |kind| {
                    if (kind == .approvals) {
                        self.worker.clearUnread();
                        self.osc2_ctl.enterApprovalsDialog() catch {};
                    }
                }
            },
            .dialog_closed => {
                self.worker.setDialogOpen(false);
                self.osc2_ctl.leaveApprovalsDialog();
            },
            .recreation_started => {
                self.osc2_ctl.resetForRecreation();
            },
            else => {},
        }
    }

    const overlay_vtable = router_mod.OverlaySink.VTable{
        .dialogKey = dialogKey,
        .dialogPaste = dialogPaste,
        .overlayMouse = overlayMouse,
        .notice = notice,
    };
};

const ascii_session: [95][1]u8 = blk: {
    var table: [95][1]u8 = undefined;
    for (0..95) |i| table[i][0] = @intCast(32 + i);
    break :blk table;
};

fn staticAscii(byte: u8) []const u8 {
    if (byte >= 32 and byte < 127) return ascii_session[byte - 32][0..];
    return " ";
}

fn drawDialogPlaceholder(root_win: vaxis.Window, layout: menu.ChromeLayout, focus_mode: focus.Focus) void {
    if (focus_mode != .dialog) return;
    const box = layout.dialog_box orelse return;
    if (box.width < 2 or box.height < 2) return;
    const child = root_win.child(.{
        .x_off = @intCast(box.x),
        .y_off = @intCast(box.y),
        .width = box.width,
        .height = box.height,
    });
    const border_color = layout.dialog_border.toVaxis();
    const bg = tokens.dialog_bg_color.toVaxis();
    var row: u16 = 0;
    while (row < child.height) : (row += 1) {
        var col: u16 = 0;
        while (col < child.width) : (col += 1) {
            const is_border = row == 0 or row == child.height - 1 or col == 0 or col == child.width - 1;
            const glyph: []const u8 = if (is_border) (if (row == 0 or row == child.height - 1) staticAscii('-') else staticAscii('|')) else staticAscii(' ');
            child.writeCell(col, row, .{
                .char = .{ .grapheme = glyph, .width = 1 },
                .style = .{
                    .fg = if (is_border) border_color else tokens.text_primary.toVaxis(),
                    .bg = bg,
                },
            });
        }
    }
    const title = "DIALOG  (Esc to close)";
    var col: u16 = 2;
    while (col < child.width - 1 and col - 2 < title.len) : (col += 1) {
        child.writeCell(col, 1, .{
            .char = .{ .grapheme = staticAscii(title[col - 2]), .width = 1 },
            .style = .{ .fg = tokens.text_primary.toVaxis(), .bg = bg, .bold = true },
        });
    }
}

fn clampU32(value: anytype) u32 {
    if (value > std.math.maxInt(u32)) return std.math.maxInt(u32);
    return @intCast(value);
}

fn displayVt(mgr: *terminal.manager.Manager, router: *router_mod.Router) ?*terminal.vt.VtState {
    return switch (router.currentFocus()) {
        .vm => mgr.vmVt(),
        .agent => mgr.agentVt(),
        .menu, .dialog => switch (router.returnTarget()) {
            .vm => mgr.vmVt() orelse mgr.agentVt(),
            .agent => mgr.agentVt() orelse mgr.vmVt(),
        },
    };
}

fn runSessionLoop(
    allocator: std.mem.Allocator,
    request: terminal.cli.SessionRequest,
    sig_guard: *terminal.cli.SignalGuard,
    tail: *ExitTail,
) LoopError!SessionResult {
    const dims = queryTermSize(request.streams.stdin_fd, 24, 80);
    var result = SessionResult{};

    var mgr = terminal.manager.Manager.init(allocator, .{
        .context = request.plan.managerContext(request.command, request.workdir_basename, request.vm_shell),
        .rows = dims.rows,
        .cols = dims.cols,
        .spawner = request.spawner,
        .stderr_fd = request.streams.stderr_fd,
    });
    defer mgr.deinit();

    mgr.startup() catch return .{ .exit_code = 1 };

    var osc_writer = OscWriter{ .fd = request.streams.stdout_fd };
    var osc2_ctl = osc2.Osc2Controller.init(allocator, .{
        .agent = request.command.agent.literal(),
        .sandbox = request.plan.resolved_name.slice(),
        .bell_alert = request.host_config.bell_alert,
        .writer = osc_writer.port(),
    }) catch return .{ .exit_code = 1 };
    defer {
        osc2_ctl.restoreTitle();
        osc2_ctl.deinit();
    }

    var vp = terminal.viewport.Viewport.init(allocator, dims.cols, dims.rows) catch return .{ .exit_code = 1 };
    defer vp.deinit();

    var fallback_env_map = std.process.Environ.Map.init(allocator);
    defer fallback_env_map.deinit();
    const env_map_ptr = request.env_map orelse &fallback_env_map;
    var vx = vaxis.Vaxis.init(request.io, allocator, env_map_ptr, .{}) catch return .{ .exit_code = 1 };
    vx.state.alt_screen = true;
    var vx_scratch = std.Io.Writer.Allocating.init(allocator);
    var frame_aw = std.Io.Writer.Allocating.init(allocator);
    defer {
        vx.deinit(allocator, &vx_scratch.writer);
        frame_aw.deinit();
        vx_scratch.deinit();
    }
    vx.resize(allocator, &frame_aw.writer, .{
        .rows = dims.rows,
        .cols = dims.cols,
        .x_pixel = 0,
        .y_pixel = 0,
    }) catch return .{ .exit_code = 1 };
    vx.render(&frame_aw.writer) catch return .{ .exit_code = 1 };
    writeFdRawOnce(request.streams.stdout_fd, frame_aw.written()) catch return .{ .exit_code = 1 };
    frame_aw.writer.end = 0;

    const worker = sandbox.events.EventWorker.start(allocator, request.backend, .{
        .sandbox_name = request.plan.resolved_name.slice(),
        .io = request.io,
    }) catch return .{ .exit_code = 1 };
    defer {
        worker.stopAndJoin();
        worker.deinit();
    }

    var overlay_state = OverlayState{ .worker = worker, .osc2_ctl = &osc2_ctl };
    var router = router_mod.Router.initForManager(
        allocator,
        &mgr,
        request.host_config.*,
        overlay_state.sink(),
    ) catch |err| return mapRouterError(err);
    defer router.deinit();

    var bar_state = status_bar.StatusBarState{
        .sandbox_name = request.plan.resolved_name.slice(),
        .agent_name = request.command.agent.literal(),
        .template_name = null,
        .host_shortcut = request.host_config.host_shortcut,
        .guest_shortcut = request.host_config.guest_shortcut,
    };

    var last_approval_epoch: u64 = 0;
    var agent_exit_tail_captured = false;
    var iterations: usize = 0;

    while (true) {
        if (request.loop_budget) |budget| {
            if (iterations >= budget) return .{ .exit_code = 1 };
        }
        iterations += 1;

        var fds = [_]std.posix.pollfd{
            .{ .fd = request.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = sig_guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = std.posix.poll(&fds, request.poll_timeout_ms) catch return error.Failed;

        if (sig_guard.pendingSignal()) |sig| {
            const info = mgr.handleSignal(sig);
            result.exit_code = info.exitCode();
            return result;
        }

        if (sig_guard.takeResizePending()) {
            const new_dims = queryTermSize(request.streams.stdin_fd, mgr.options.rows, mgr.options.cols);
            mgr.resize(new_dims.rows, new_dims.cols) catch return error.Failed;
            vp.resize(new_dims.cols, new_dims.rows) catch return error.Failed;
            vx.resize(allocator, &frame_aw.writer, .{
                .rows = new_dims.rows,
                .cols = new_dims.cols,
                .x_pixel = 0,
                .y_pixel = 0,
            }) catch return error.Failed;
            vx.render(&frame_aw.writer) catch return error.Failed;
            writeFdRawOnce(request.streams.stdout_fd, frame_aw.written()) catch return error.Failed;
            frame_aw.writer.end = 0;
        }

        if ((fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            var in_buf: [4096]u8 = undefined;
            const rc = std.c.read(request.streams.stdin_fd, &in_buf, in_buf.len);
            if (rc > 0) {
                if (router.feedHostBytes(in_buf[0..@intCast(rc)])) |_| {} else |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => {},
                }
            } else if (rc == 0) {
                result.exit_code = 0;
                return result;
            } else {
                const err = std.posix.errno(rc);
                if (err != .INTR and err != .AGAIN) return error.Failed;
            }
        }

        if (mgr.agentHandle()) |handle| {
            if (handle.pollExit()) |info| {
                if (info.code != 0) {
                    if (mgr.agentVt()) |vt_state| {
                        captureExitTail(allocator, vt_state, tail) catch {};
                        agent_exit_tail_captured = true;
                    }
                }
            }
        }
        router.pollTick() catch |err| return mapRouterError(err);
        if (router.exitRequested()) {
            result.exit_code = router.exitCode();
            if (result.exit_code != 0) {
                result.agent_failed = true;
                result.agent_name = request.command.agent.literal();
                if (!agent_exit_tail_captured) tail.* = .{};
            }
            return result;
        }

        const sum = worker.summary();
        if (!osc2_ctl.startupComplete()) {
            if (sum.initialized and sum.resync_generation > 0) {
                if (worker.cloneApprovals(allocator)) |items| {
                    defer sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
                    osc2_ctl.completeStartupResync(items) catch {};
                    last_approval_epoch = sum.approval_epoch;
                } else |_| {}
            }
        } else if (sum.approval_epoch != last_approval_epoch) {
            if (worker.cloneApprovals(allocator)) |items| {
                defer sandbox.backend.freeItems(sandbox.backend.ApprovalRequest, allocator, items);
                osc2_ctl.observeApprovals(items) catch {};
                last_approval_epoch = sum.approval_epoch;
            } else |_| {}
        }
        osc2_ctl.setCounters(@intCast(sum.open_approvals), sum.unread_count);

        var counts = router.menu_model.counts;
        counts.open_approvals = clampU32(sum.open_approvals);
        counts.unread_count = clampU32(sum.unread_count);
        router.menu_model.setCounts(counts);

        var ev_buf: [32]sandbox.backend.Event = undefined;
        const ev_count = worker.drainEvents(&ev_buf);
        for (ev_buf[0..ev_count]) |*ev| worker.freeEvent(ev);

        const mode = router.currentFocus();
        bar_state.focus = mode;
        bar_state.offline = sum.offline;
        bar_state.open_approvals = clampU32(sum.open_approvals);
        bar_state.unread_count = clampU32(sum.unread_count);

        const root_win = vx.window();
        if (displayVt(&mgr, &router)) |vt_state| {
            const vp_win = if (vp.layout.paused) root_win else root_win.child(.{ .height = @min(root_win.height, vp.layout.rows) });
            vp.drawIntoWindow(vp_win, vt_state) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Failed,
            };
        } else {
            root_win.clear();
        }

        if (mode == .menu) {
            router.menu_model.drawAt(allocator, root_win, mode) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
            };
        }
        if (mode == .dialog) {
            const layout = router.chromeLayout(root_win.width, root_win.height);
            drawDialogPlaceholder(root_win, layout, mode);
        }

        status_bar.drawIntoWindow(allocator, root_win, &bar_state) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
        };
        vx.render(&frame_aw.writer) catch return error.Failed;
        writeFdRawOnce(request.streams.stdout_fd, frame_aw.written()) catch return error.Failed;
        frame_aw.writer.end = 0;

        osc2_ctl.flush() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.WouldBlock, error.WriteFailed => {},
        };
    }
}

/// Run the live interactive TUI session for `request`, returning the process exit code.
pub fn run(allocator: std.mem.Allocator, request: terminal.cli.SessionRequest) u8 {
    var session = terminal.cli.TerminalSession.init(request.streams);
    var sig_guard = terminal.cli.SignalGuard.init() catch {
        writeFdBestEffort(request.streams.stderr_fd, "perithek: failed to install signal handlers\n");
        return 1;
    };
    defer sig_guard.deinit();
    session.enter(allocator, "perithek") catch {
        writeFdBestEffort(request.streams.stderr_fd, "perithek: failed to enter host terminal session\n");
        return 1;
    };

    var tail = ExitTail{};
    var result = SessionResult{};
    {
        defer session.deinit();
        result = runSessionLoop(allocator, request, &sig_guard, &tail) catch |err| switch (err) {
            error.OutOfMemory => blk: {
                writeFdBestEffort(request.streams.stderr_fd, "perithek: out of memory in TUI session\n");
                break :blk SessionResult{ .exit_code = 1 };
            },
            error.Failed => SessionResult{ .exit_code = 1 },
        };
    }
    if (result.agent_failed) {
        emitExitDiagnostic(allocator, request.streams.stderr_fd, result.agent_name, result.exit_code, &tail);
    }
    return result.exit_code;
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

test "session exit tail captures last 20 non-empty sanitized visible lines" {
    const allocator = std.testing.allocator;
    var vt_state = try terminal.vt.VtState.init(allocator, 80, 32);
    defer vt_state.deinit();
    for (0..25) |i| {
        var line_buf: [96]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "\x1b[31mline-{d}\x1b[0m\r\n", .{i});
        try vt_state.feed(line);
    }
    try vt_state.feed("\x1b]2;hidden\x07red secret\r\n");
    // Add blank rows after content to prove blank lines are skipped.
    try vt_state.feed("\r\n\r\n");

    var tail = ExitTail{};
    try captureExitTail(allocator, vt_state, &tail);
    try expectEqual(@as(usize, 20), tail.count);
    try expect(tail.len <= max_exit_tail_bytes);
    const first = tail.line(0);
    try expect(std.mem.indexOf(u8, first, "line-6") != null);
    const last = tail.line(19);
    try expect(std.mem.indexOf(u8, last, "red secret") != null);
    try expect(std.mem.indexOf(u8, last, "hidden") == null);
    for (0..tail.count) |i| {
        const text = tail.line(i);
        try expect(text.len > 0);
        try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
        try expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    }
}

test "session exit tail bounds captured bytes to 4 KiB" {
    const allocator = std.testing.allocator;
    var vt_state = try terminal.vt.VtState.init(allocator, 400, 30);
    defer vt_state.deinit();
    var big: [300]u8 = @splat('A');
    for (0..30) |_| {
        try vt_state.feed(&big);
        try vt_state.feed("\r\n");
    }
    var tail = ExitTail{};
    try captureExitTail(allocator, vt_state, &tail);
    try expect(tail.count <= max_exit_lines);
    try expect(tail.count > 0);
    try expect(tail.len <= max_exit_tail_bytes);
    try expect(tail.bytes().len == tail.len);
}

test "session post-alt-screen diagnostic emits sanitized header and tail to stderr" {
    const allocator = std.testing.allocator;
    var vt_state = try terminal.vt.VtState.init(allocator, 80, 10);
    defer vt_state.deinit();
    try vt_state.feed("\x1b[31mboom \x1b]2;hijack\x07failed\x07\r\n");

    var tail = ExitTail{};
    try captureExitTail(allocator, vt_state, &tail);
    try expectEqual(@as(usize, 1), tail.count);

    var fds: [2]c_int = .{ -1, -1 };
    try expectEqual(@as(c_int, 0), std.c.pipe(&fds));
    defer {
        if (fds[0] >= 0) _ = std.c.close(fds[0]);
        if (fds[1] >= 0) _ = std.c.close(fds[1]);
    }
    emitExitDiagnostic(allocator, fds[1], "opencode", 7, &tail);
    _ = std.c.close(fds[1]);
    fds[1] = -1;
    var buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const rc = std.c.read(fds[0], buf[total..].ptr, buf.len - total);
        if (rc > 0) {
            total += @intCast(rc);
            continue;
        }
        break;
    }
    const text = buf[0..total];
    try expect(std.mem.startsWith(u8, text, "perithek: opencode exited with status 7\n"));
    try expect(std.mem.indexOf(u8, text, "boom ") != null);
    try expect(std.mem.indexOf(u8, text, "failed") != null);
    try expect(std.mem.indexOf(u8, text, "hijack") == null);
    try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try expect(std.mem.indexOf(u8, text, "\x07") == null);
}

test "SessionRunner hook dispatches via terminal.cli.runCli" {
    const allocator = std.testing.allocator;
    const Recording = struct {
        called: bool = false,
        code: u8 = 37,
        vm_shell_buf: [32]u8 = undefined,
        vm_shell_len: usize = 0,
        sandbox_buf: [64]u8 = undefined,
        sandbox_len: usize = 0,

        fn recordingRunFn(ctx: ?*anyopaque, _: std.mem.Allocator, request: terminal.cli.SessionRequest) u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.called = true;
            const shell = request.vm_shell;
            const n = @min(shell.len, self.vm_shell_buf.len);
            @memcpy(self.vm_shell_buf[0..n], shell[0..n]);
            self.vm_shell_len = n;
            const name = request.plan.resolved_name.slice();
            const m = @min(name.len, self.sandbox_buf.len);
            @memcpy(self.sandbox_buf[0..m], name[0..m]);
            self.sandbox_len = m;
            return self.code;
        }

        fn runner(self: *@This()) terminal.cli.SessionRunner {
            return .{ .ctx = self, .vtable = &recording_vtable };
        }

        const recording_vtable = terminal.cli.SessionRunner.VTable{ .run = recordingRunFn };
    };

    const TestEnvStore = struct {
        fn readMergedFn(
            _: ?*anyopaque,
            _: std.Io,
            alloc: std.mem.Allocator,
            _: []const u8,
            _: ?[]const u8,
        ) terminal.cli.EnvStoreError!terminal.cli.EnvSnapshot {
            const paths = try alloc.alloc([]const u8, 1);
            errdefer alloc.free(paths);
            paths[0] = try alloc.dupe(u8, "./sbxenv.yaml");
            return .{ .local_exists = true, .env_paths = paths };
        }

        fn writeLocalFn(
            _: ?*anyopaque,
            _: std.Io,
            _: std.mem.Allocator,
            _: terminal.cli.WriteLocalRequest,
        ) terminal.cli.EnvStoreError!void {
            return;
        }

        fn asStore() terminal.cli.EnvStore {
            return .{ .ctx = null, .vtable = &env_vtable };
        }

        const env_vtable = terminal.cli.EnvStore.VTable{
            .readMerged = readMergedFn,
            .writeLocal = writeLocalFn,
        };
    };

    const configLoader = struct {
        fn load(
            _: std.Io,
            alloc: std.mem.Allocator,
            env: config.config.Env,
        ) config.config.Error!config.HostConfig {
            return config.HostConfig.defaults(alloc, env);
        }
    }.load;

    const HostPty = struct {
        master: c_int,
        slave: c_int,

        fn open() !@This() {
            var master: c_int = -1;
            var slave: c_int = -1;
            var winsize = std.posix.winsize{ .row = 24, .col = 80, .xpixel = 0, .ypixel = 0 };
            if (openpty(&master, &slave, null, null, &winsize) != 0) return error.OpenPtyFailed;
            return .{ .master = master, .slave = slave };
        }

        fn deinit(self: *@This()) void {
            if (self.master >= 0) _ = std.c.close(self.master);
            if (self.slave >= 0) _ = std.c.close(self.slave);
            self.master = -1;
            self.slave = -1;
        }
    };

    var pty = try HostPty.open();
    defer pty.deinit();
    var rec = Recording{};
    const argv = [_][]const u8{ "perithek", "claude", "--name", "hook-box" };
    const code = terminal.cli.runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = pty.slave, .stdout_fd = pty.slave, .stderr_fd = pty.slave },
        .env_store = TestEnvStore.asStore(),
        .config_loader = configLoader,
        .session_runner = rec.runner(),
    }, &argv);
    try expectEqual(@as(u8, 37), code);
    try expect(rec.called);
    try expectEqualStrings("bash", rec.vm_shell_buf[0..rec.vm_shell_len]);
    try expectEqualStrings("hook-box", rec.sandbox_buf[0..rec.sandbox_len]);
}

extern "c" fn openpty(
    amaster: *c_int,
    aslave: *c_int,
    name: [*c]u8,
    termp: ?*anyopaque,
    winp: ?*anyopaque,
) c_int;

const expectEqualStrings = std.testing.expectEqualStrings;
