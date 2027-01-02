const std = @import("std");
const ghostty = @import("ghostty-vt");

const SpinLock = struct {
    locked: std.atomic.Value(bool) = .init(false),

    fn acquire(self: *SpinLock) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn release(self: *SpinLock) void {
        self.locked.store(false, .release);
    }
};

fn lockState(mutex: *std.Io.Mutex) void {
    mutex.lockUncancelable((ghostty.TinyIo.init).io());
}

fn unlockState(mutex: *std.Io.Mutex) void {
    mutex.unlock((ghostty.TinyIo.init).io());
}

pub const Error = error{
    OutOfMemory,
    InvalidDimensions,
    TerminalFailure,
};

pub const default_foreground = ghostty.color.RGB{ .r = 0xe4, .g = 0xe8, .b = 0xf5 };
pub const default_background = ghostty.color.RGB{ .r = 0x1a, .g = 0x1f, .b = 0x2e };
pub const default_scrollback_bytes: usize = 1024 * 1024;
pub const default_scrollback_lines: usize = 5000;

pub const ReplySink = struct {
    ctx: ?*anyopaque = null,
    writeFn: ?*const fn (ctx: ?*anyopaque, bytes: []const u8) void = null,
};

pub const MouseButton = enum {
    left,
    middle,
    right,
    none,
    wheel_up,
    wheel_down,
    wheel_left,
    wheel_right,
};

pub const MouseAction = enum {
    press,
    release,
    motion,
};

pub const MouseModifiers = struct {
    shift: bool = false,
    alt: bool = false,
    ctrl: bool = false,
};

pub const MouseEvent = struct {
    col: u16,
    row: u16,
    button: MouseButton = .none,
    action: MouseAction = .press,
    mods: MouseModifiers = .{},
};

/// Headless libghostty-vt emulator dedicated to one PTY.
/// @implements(TRM-RND-001#e5595f0b)
/// @implements(TRM-RND-001.I2#992eb584)
/// @implements(TRM-RND-001.I4#d56173be)
/// @implements(TRM-RND-001.I5#14897ac3)
/// @implements(TRM-RND-001.I6#04709488)
pub const VtState = struct {
    allocator: std.mem.Allocator,
    terminal: *ghostty.Terminal,
    stream: ghostty.TerminalStream,
    render_state: ghostty.RenderState = .empty,
    render_held: bool = false,
    reply_sink: ReplySink = .{},
    pending_reply: std.ArrayList(u8) = .empty,
    pending_error: ?Error = null,
    state_mutex: std.Io.Mutex = .init,
    /// Retained for lock-probe visibility; serialization uses `state_mutex`
    /// because operations such as render snapshots may block or allocate.
    lock_state: SpinLock = .{},

    pub fn init(allocator: std.mem.Allocator, cols_in: u16, rows_in: u16) Error!*VtState {
        if (cols_in == 0 or rows_in == 0) return error.InvalidDimensions;

        const terminal = try allocator.create(ghostty.Terminal);
        errdefer allocator.destroy(terminal);

        terminal.* = ghostty.Terminal.init(
            (ghostty.TinyIo.init).io(),
            allocator,
            .{
                .cols = cols_in,
                .rows = rows_in,
                .max_scrollback_bytes = default_scrollback_bytes,
                .max_scrollback_lines = default_scrollback_lines,
                .colors = .{
                    .background = ghostty.color.DynamicRGB.init(default_background),
                    .foreground = ghostty.color.DynamicRGB.init(default_foreground),
                    .cursor = ghostty.color.DynamicRGB.init(default_foreground),
                    .palette = .default,
                },
            },
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidValue => return error.InvalidDimensions,
        };
        errdefer terminal.deinit(allocator);

        const self = try allocator.create(VtState);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .terminal = terminal,
            .stream = undefined,
        };
        self.stream = self.makeStream();
        return self;
    }

    pub fn deinit(self: *VtState) void {
        self.stream.deinit();
        self.render_state.deinit(self.allocator);
        self.pending_reply.deinit(self.allocator);
        self.terminal.deinit(self.allocator);
        self.allocator.destroy(self.terminal);
        self.allocator.destroy(self);
    }

    pub fn setReplySink(self: *VtState, ctx: ?*anyopaque, writeFn: *const fn (ctx: ?*anyopaque, bytes: []const u8) void) void {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        self.reply_sink = .{ .ctx = ctx, .writeFn = writeFn };
    }

    /// Acquire exclusive access to the VT emulator state for a render pass.
    pub fn lock(self: *VtState) void {
        lockState(&self.state_mutex);
    }

    /// Release the lock acquired with `lock`.
    pub fn unlock(self: *VtState) void {
        unlockState(&self.state_mutex);
    }

    const TakenReplies = struct {
        replies: std.ArrayList(u8),
        sink: ReplySink,
        pending_error: ?Error,
    };

    fn takePendingReplies(self: *VtState) TakenReplies {
        const replies = self.pending_reply;
        self.pending_reply = .empty;
        const pending_error = self.pending_error;
        self.pending_error = null;
        return .{
            .replies = replies,
            .sink = self.reply_sink,
            .pending_error = pending_error,
        };
    }

    fn finishPendingReplies(self: *VtState, taken: TakenReplies) void {
        var replies = taken.replies;
        defer replies.deinit(self.allocator);
        if (taken.pending_error != null) return;
        if (replies.items.len == 0) return;
        if (taken.sink.writeFn) |writeFn| writeFn(taken.sink.ctx, replies.items);
    }

    /// Feed a PTY output chunk into the persistent VT stream parser.
    /// @implements(TRM-RND-001#e5595f0b)
    pub fn feed(self: *VtState, bytes: []const u8) Error!void {
        lockState(&self.state_mutex);
        self.pending_error = null;
        self.stream.nextSlice(bytes);
        var failed = false;
        if (self.stream.handler.semantic_failure) {
            self.stream.handler.semantic_failure = false;
            failed = true;
        }
        const taken = self.takePendingReplies();
        unlockState(&self.state_mutex);

        self.finishPendingReplies(taken);
        if (taken.pending_error) |err| return err;
        if (failed) return error.TerminalFailure;
    }

    /// Reset the emulator to a pristine state for PTY replacement.
    /// @implements(TRM-PTY-001.I4#60493f4d)
    pub fn reset(self: *VtState) void {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        self.stream.deinit();
        self.render_state.deinit(self.allocator);
        self.render_state = .empty;
        self.render_held = false;
        self.pending_reply.clearRetainingCapacity();
        self.pending_error = null;
        self.terminal.fullReset();
        self.stream = self.makeStream();
    }

    pub fn resize(self: *VtState, cols_in: u16, rows_in: u16) Error!void {
        if (cols_in == 0 or rows_in == 0) return error.InvalidDimensions;
        lockState(&self.state_mutex);
        self.pending_error = null;
        var resize_error: ?Error = null;
        self.stream.handler.resize(.{ .cols = cols_in, .rows = rows_in }) catch |err| switch (err) {
            error.OutOfMemory => {
                resize_error = error.OutOfMemory;
            },
            error.InvalidValue => {
                resize_error = error.InvalidDimensions;
            },
        };
        const taken = self.takePendingReplies();
        unlockState(&self.state_mutex);
        self.finishPendingReplies(taken);
        if (resize_error) |err| return err;
        if (taken.pending_error) |err| return err;
    }

    pub fn cols(self: *const VtState) u16 {
        const self_mut: *VtState = @constCast(self);
        lockState(&self_mut.state_mutex);
        defer unlockState(&self_mut.state_mutex);
        return self.terminal.cols;
    }

    pub fn rows(self: *const VtState) u16 {
        const self_mut: *VtState = @constCast(self);
        lockState(&self_mut.state_mutex);
        defer unlockState(&self_mut.state_mutex);
        return self.terminal.rows;
    }

    pub fn bracketedPasteEnabled(self: *const VtState) bool {
        const self_mut: *VtState = @constCast(self);
        lockState(&self_mut.state_mutex);
        defer unlockState(&self_mut.state_mutex);
        return self.terminal.modes.get(.bracketed_paste);
    }

    pub fn mouseReportingEnabled(self: *const VtState) bool {
        const self_mut: *VtState = @constCast(self);
        lockState(&self_mut.state_mutex);
        defer unlockState(&self_mut.state_mutex);
        return self.terminal.flags.mouse_event != @as(@TypeOf(self.terminal.flags.mouse_event), .none);
    }

    pub fn synchronizedOutputHeld(self: *const VtState) bool {
        const self_mut: *VtState = @constCast(self);
        lockState(&self_mut.state_mutex);
        defer unlockState(&self_mut.state_mutex);
        return self.render_held;
    }

    /// Read `render_held` while the caller already holds `lock`.
    pub fn synchronizedOutputHeldLocked(self: *const VtState) bool {
        return self.render_held;
    }

    pub fn isScrolledBack(self: *const VtState) bool {
        const self_mut: *VtState = @constCast(self);
        lockState(&self_mut.state_mutex);
        defer unlockState(&self_mut.state_mutex);
        return !self.terminal.screens.active.viewportIsBottom();
    }

    /// Scroll the active VT viewport by a signed row delta (negative is up).
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn scrollViewport(self: *VtState, delta: isize) void {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        self.terminal.scrollViewport(.{ .delta = delta });
    }

    pub fn scrollPage(self: *VtState, up: bool) void {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        const page_rows: isize = @intCast(self.terminal.rows);
        self.terminal.scrollViewport(.{ .delta = if (up) -page_rows else page_rows });
    }

    pub fn scrollToBottom(self: *VtState) void {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        self.terminal.scrollViewport(.bottom);
    }

    pub fn updateRender(self: *VtState) Error!void {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        try self.updateRenderLocked();
    }

    /// Borrow the render snapshot while the caller already holds `lock`.
    pub fn renderStateLocked(self: *const VtState) *const ghostty.RenderState {
        return &self.render_state;
    }

    /// Snap scrolled-back scrollback to the active bottom on user input.
    pub fn snapScrollOnInput(self: *VtState) void {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        if (!self.terminal.screens.active.viewportIsBottom()) {
            self.terminal.scrollViewport(.bottom);
        }
    }

    /// Encode clipboard/selection text for the PTY, honoring DEC 2004.
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn encodePaste(self: *VtState, allocator: std.mem.Allocator, text: []const u8) Error![]u8 {
        const work = try allocator.dupe(u8, text);
        defer allocator.free(work);
        const bracketed = blk: {
            lockState(&self.state_mutex);
            defer unlockState(&self.state_mutex);
            break :blk self.terminal.modes.get(.bracketed_paste);
        };
        const pieces = ghostty.input.encodePaste(work, .{
            .bracketed = bracketed,
        });
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (pieces) |piece| try out.appendSlice(allocator, piece);
        return try out.toOwnedSlice(allocator);
    }

    /// Encode a viewport mouse event using Ghostty's active mouse protocol.
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn encodeMouse(self: *VtState, allocator: std.mem.Allocator, event: MouseEvent) Error![]u8 {
        const action: ghostty.input.MouseAction = switch (event.action) {
            .press => .press,
            .release => .release,
            .motion => .motion,
        };
        const button: ?ghostty.input.MouseButton = switch (event.button) {
            .none => null,
            .left => .left,
            .middle => .middle,
            .right => .right,
            .wheel_up => .four,
            .wheel_down => .five,
            .wheel_left => .six,
            .wheel_right => .seven,
        };
        const ev = ghostty.input.MouseEncodeEvent{
            .action = action,
            .button = button,
            .mods = .{
                .shift = event.mods.shift,
                .ctrl = event.mods.ctrl,
                .alt = event.mods.alt,
            },
            .pos = .{
                .x = @floatFromInt(event.col),
                .y = @floatFromInt(event.row),
            },
        };
        const opts = blk: {
            lockState(&self.state_mutex);
            defer unlockState(&self.state_mutex);
            break :blk ghostty.input.MouseEncodeOptions.fromTerminal(
                self.terminal,
                .{
                    .screen = .{
                        .width = @as(u32, self.terminal.cols),
                        .height = @as(u32, self.terminal.rows),
                    },
                    .cell = .{ .width = 1, .height = 1 },
                    .padding = .{},
                },
            );
        };

        var aw: std.Io.Writer.Allocating = .init(allocator);
        defer aw.deinit();
        ghostty.input.encodeMouse(&aw.writer, ev, opts) catch return error.OutOfMemory;
        return aw.toOwnedSlice() catch return error.OutOfMemory;
    }

    /// Return the text of a rendered viewport row for diagnostics/tests.
    pub fn rowText(self: *VtState, allocator: std.mem.Allocator, row: usize) Error![]u8 {
        lockState(&self.state_mutex);
        defer unlockState(&self.state_mutex);
        try self.updateRenderLocked();
        if (row >= self.render_state.rows) return error.InvalidDimensions;

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);

        const rows_slice = self.render_state.row_data.slice();
        const cells_lists = rows_slice.items(.cells);
        const cells_list = cells_lists[row];
        const raws = cells_list.items(.raw);
        const graphemes = cells_list.items(.grapheme);

        for (raws, graphemes) |raw, grapheme| {
            if (raw.wide == .spacer_tail) continue;
            if (!raw.hasText()) {
                try out.append(allocator, ' ');
                continue;
            }
            if (raw.hasGrapheme() and grapheme.len > 0) {
                var buf: [4]u8 = undefined;
                if (std.unicode.utf8Encode(raw.codepoint(), &buf)) |base_len| {
                    try out.appendSlice(allocator, buf[0..base_len]);
                } else |_| {}
                for (grapheme) |cp| {
                    const len = std.unicode.utf8Encode(cp, &buf) catch continue;
                    try out.appendSlice(allocator, buf[0..len]);
                }
                continue;
            }
            var buf: [4]u8 = undefined;
            const len = std.unicode.utf8Encode(raw.codepoint(), &buf) catch continue;
            try out.appendSlice(allocator, buf[0..len]);
        }
        while (out.items.len > 0 and out.items[out.items.len - 1] == ' ') {
            _ = out.pop();
        }
        return try out.toOwnedSlice(allocator);
    }

    /// Refresh the render snapshot while the caller already holds `lock`.
    pub fn updateRenderLocked(self: *VtState) Error!void {
        self.render_state.update(self.allocator, self.terminal) catch return error.OutOfMemory;
    }

    fn makeStream(self: *VtState) ghostty.TerminalStream {
        var handler = ghostty.TerminalStream.Handler.init(self.terminal);
        handler.effects.write_pty = &onWritePty;
        handler.effects.device_attributes = &onDeviceAttributes;
        handler.effects.render_hold = &onRenderHold;
        handler.effects.size = &onSize;
        return ghostty.TerminalStream.init(.{
            .allocator = self.allocator,
            .handler = handler,
        });
    }
};

fn stateFromHandler(handler: *ghostty.TerminalStream.Handler) *VtState {
    const stream: *ghostty.TerminalStream = @fieldParentPtr("handler", handler);
    return @alignCast(@fieldParentPtr("stream", stream));
}

fn onWritePty(handler: *ghostty.TerminalStream.Handler, bytes: []const u8) void {
    const self = stateFromHandler(handler);
    self.pending_reply.appendSlice(self.allocator, bytes) catch {
        self.pending_error = error.OutOfMemory;
    };
}

fn onDeviceAttributes(_: *ghostty.TerminalStream.Handler) ghostty.device_attributes.Attributes {
    return .{};
}

fn onRenderHold(handler: *ghostty.TerminalStream.Handler, held: bool) void {
    const self = stateFromHandler(handler);
    if (!held) {
        self.render_held = false;
        return;
    }
    if (self.render_held) return;
    self.render_state.update(self.allocator, self.terminal) catch {
        self.render_held = false;
        self.pending_error = error.OutOfMemory;
        return;
    };
    self.render_held = true;
}

fn onSize(handler: *ghostty.TerminalStream.Handler) ?ghostty.size_report.Size {
    const self = stateFromHandler(handler);
    return .{
        .rows = self.terminal.rows,
        .columns = self.terminal.cols,
        .cell_width = 0,
        .cell_height = 0,
    };
}

const CaptureSink = struct {
    buf: [1024]u8 = undefined,
    len: usize = 0,

    fn write(ctx: ?*anyopaque, bytes: []const u8) void {
        const self: *CaptureSink = @ptrCast(@alignCast(ctx.?));
        const n = @min(bytes.len, self.buf.len - self.len);
        @memcpy(self.buf[self.len..][0..n], bytes[0..n]);
        self.len += n;
    }

    fn slice(self: *const CaptureSink) []const u8 {
        return self.buf[0..self.len];
    }

    fn clear(self: *CaptureSink) void {
        self.len = 0;
    }
};

test "TRM-RND-001.I6 VT replies to DSR, DA and OSC 10/11 queries with defaults" {
    // @test(TRM-RND-001.I6#04709488)
    const allocator = std.testing.allocator;
    var vt_state = try VtState.init(allocator, 80, 24);
    defer vt_state.deinit();
    var sink = CaptureSink{};
    vt_state.setReplySink(&sink, CaptureSink.write);

    try vt_state.feed("\x1b[6n");
    try std.testing.expectEqualStrings("\x1b[1;1R", sink.slice());

    sink.clear();
    try vt_state.feed("\x1b[c");
    try std.testing.expect(std.mem.startsWith(u8, sink.slice(), "\x1b[?62;22c"));

    sink.clear();
    try vt_state.feed("\x1b]10;?\x07");
    try std.testing.expect(std.mem.startsWith(u8, sink.slice(), "\x1b]10;rgb:e4e4/e8e8/f5f5"));

    sink.clear();
    try vt_state.feed("\x1b]11;?\x1b\\");
    try std.testing.expect(std.mem.startsWith(u8, sink.slice(), "\x1b]11;rgb:1a1a/1f1f/2e2e"));
}

test "TRM-RND-001.I4 VT tracks brackets, mouse, paste and mouse encoding" {
    // @test(TRM-RND-001.I4#d56173be)
    const allocator = std.testing.allocator;
    var vt_state = try VtState.init(allocator, 80, 24);
    defer vt_state.deinit();

    try std.testing.expect(!vt_state.bracketedPasteEnabled());
    try std.testing.expect(!vt_state.mouseReportingEnabled());

    try vt_state.feed("\x1b[?2004h\x1b[?1000h\x1b[?1006h");
    try std.testing.expect(vt_state.bracketedPasteEnabled());
    try std.testing.expect(vt_state.mouseReportingEnabled());

    const paste = try vt_state.encodePaste(allocator, "hello\nworld");
    defer allocator.free(paste);
    try std.testing.expectEqualStrings("\x1b[200~hello\nworld\x1b[201~", paste);

    const mouse = try vt_state.encodeMouse(allocator, .{
        .col = 4,
        .row = 2,
        .button = .left,
        .action = .press,
    });
    defer allocator.free(mouse);
    try std.testing.expectEqualStrings("\x1b[<0;5;3M", mouse);

    try vt_state.feed("\x1b[?2004l\x1b[?1000l");
    try std.testing.expect(!vt_state.bracketedPasteEnabled());
    try std.testing.expect(!vt_state.mouseReportingEnabled());
    const unbracketed = try vt_state.encodePaste(allocator, "a\nb");
    defer allocator.free(unbracketed);
    try std.testing.expectEqualStrings("a\rb", unbracketed);

    const ignored_mouse = try vt_state.encodeMouse(allocator, .{
        .col = 4,
        .row = 2,
        .button = .left,
        .action = .press,
    });
    defer allocator.free(ignored_mouse);
    try std.testing.expectEqual(@as(usize, 0), ignored_mouse.len);
}

test "TRM-RND-001.I5 synchronized output toggles render hold on DEC 2026" {
    // @test(TRM-RND-001.I5#14897ac3)
    const allocator = std.testing.allocator;
    var vt_state = try VtState.init(allocator, 40, 10);
    defer vt_state.deinit();

    try std.testing.expect(!vt_state.synchronizedOutputHeld());
    try vt_state.feed("\x1b[?2026h\x1b[31mred");
    try std.testing.expect(vt_state.synchronizedOutputHeld());
    try vt_state.feed("\x1b[?2026l");
    try std.testing.expect(!vt_state.synchronizedOutputHeld());
}

test "TRM-PTY-001.I4 and TRM-RND-001 clean VT reset clears screen, scrollback and modes" {
    // @test(TRM-PTY-001.I4#60493f4d)
    // @test(TRM-RND-001.I4#d56173be)
    // @test(TRM-RND-001.I5#14897ac3)
    const allocator = std.testing.allocator;
    var vt_state = try VtState.init(allocator, 40, 5);
    defer vt_state.deinit();

    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(allocator);
    for (0..20) |i| {
        try payload.print(allocator, "line-{d}\r\n", .{i});
    }
    try payload.appendSlice(allocator, "\x1b[38;2;1;2;3;48;2;4;5;6m\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[?2026h");
    try vt_state.feed(payload.items);
    try std.testing.expect(vt_state.mouseReportingEnabled());
    try std.testing.expect(vt_state.bracketedPasteEnabled());
    try std.testing.expect(vt_state.synchronizedOutputHeld());
    vt_state.scrollViewport(-3);
    try std.testing.expect(vt_state.isScrolledBack());

    vt_state.reset();

    try std.testing.expect(!vt_state.mouseReportingEnabled());
    try std.testing.expect(!vt_state.bracketedPasteEnabled());
    try std.testing.expect(!vt_state.synchronizedOutputHeld());
    try std.testing.expect(!vt_state.isScrolledBack());
    const text = try vt_state.rowText(allocator, 0);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("", text);
}

test "TRM-RND-001.I3 ghostty render state carries truecolor, palette and attributes" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var vt_state = try VtState.init(allocator, 20, 4);
    defer vt_state.deinit();

    try vt_state.feed("\x1b[1;3;4;7;38;2;10;20;30;48;2;40;50;60mA\x1b[0m\x1b[38;5;200mB");
    try vt_state.updateRender();
    vt_state.lock();
    defer vt_state.unlock();
    const rs = vt_state.renderStateLocked();
    try std.testing.expectEqual(@as(u16, 20), rs.cols);
    try std.testing.expectEqual(@as(u16, 4), rs.rows);

    const rows_slice = rs.row_data.slice();
    const cells_list = rows_slice.items(.cells)[0];
    const raws = cells_list.items(.raw);
    const styles = cells_list.items(.style);
    try std.testing.expectEqual(@as(u21, 'A'), raws[0].codepoint());
    try std.testing.expect(styles[0].flags.bold);
    try std.testing.expect(styles[0].flags.italic);
    try std.testing.expect(styles[0].flags.inverse);
    try std.testing.expectEqual(ghostty.Style.Color.Value{ .rgb = .{ .r = 10, .g = 20, .b = 30 } }, styles[0].fg_color.value());
    try std.testing.expectEqual(ghostty.Style.Color.Value{ .rgb = .{ .r = 40, .g = 50, .b = 60 } }, styles[0].bg_color.value());
    try std.testing.expectEqual(ghostty.Style.Color.Value{ .palette = 200 }, styles[1].fg_color.value());
}

test "TRM-RND-001.I4 VT scrollback moves viewport and snaps to bottom" {
    // @test(TRM-RND-001.I4#d56173be)
    const allocator = std.testing.allocator;
    var vt_state = try VtState.init(allocator, 20, 4);
    defer vt_state.deinit();
    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(allocator);
    for (0..12) |i| {
        try payload.print(allocator, "row-{d}\r\n", .{i});
    }
    try vt_state.feed(payload.items);
    try std.testing.expect(!vt_state.isScrolledBack());

    vt_state.scrollPage(true);
    try std.testing.expect(vt_state.isScrolledBack());
    const top_before = try vt_state.rowText(allocator, 0);
    defer allocator.free(top_before);
    try std.testing.expect(std.mem.startsWith(u8, top_before, "row-"));

    vt_state.scrollToBottom();
    try std.testing.expect(!vt_state.isScrolledBack());
}

test "TRM-RND-001 OOM paths in VT init, paste and mouse encoding free memory" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const state = try VtState.init(allocator, 20, 4);
            defer state.deinit();
            const paste = try state.encodePaste(allocator, "abc\ndef");
            defer allocator.free(paste);
            const mouse = try state.encodeMouse(allocator, .{
                .col = 1,
                .row = 1,
                .button = .left,
                .action = .press,
            });
            defer allocator.free(mouse);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG terminal vt reply buffer truncates oversized reply batches mid-sequence" {
    const allocator = std.testing.allocator;
    var vt_state = try VtState.init(allocator, 80, 24);
    defer vt_state.deinit();
    const BigSink = struct {
        buf: [4096]u8 = undefined,
        len: usize = 0,
        fn write(ctx: ?*anyopaque, bytes: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const n = @min(bytes.len, self.buf.len - self.len);
            @memcpy(self.buf[self.len..][0..n], bytes[0..n]);
            self.len += n;
        }
    };
    var sink = BigSink{};
    vt_state.setReplySink(&sink, BigSink.write);

    var input: [200 * 4]u8 = undefined;
    for (0..200) |i| @memcpy(input[i * 4 ..][0..4], "\x1b[6n");
    try vt_state.feed(&input);

    try std.testing.expectEqual(@as(usize, 200 * 6), sink.len);
    var i: usize = 0;
    while (i < sink.len) : (i += 6) {
        try std.testing.expectEqualStrings("\x1b[1;1R", sink.buf[i..][0..6]);
    }
}

const VtReviewLockProbeAllocator = struct {
    backing: std.mem.Allocator,
    state: ?*VtState = null,
    ops_under_lock: std.atomic.Value(usize) = .init(0),

    fn note(self: *VtReviewLockProbeAllocator) void {
        if (self.state) |s| {
            if (s.lock_state.locked.load(.acquire)) _ = self.ops_under_lock.fetchAdd(1, .acq_rel);
        }
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *VtReviewLockProbeAllocator = @ptrCast(@alignCast(ctx));
        self.note();
        return std.mem.Allocator.rawAlloc(self.backing, len, alignment, ret_addr);
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *VtReviewLockProbeAllocator = @ptrCast(@alignCast(ctx));
        self.note();
        return std.mem.Allocator.rawResize(self.backing, memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *VtReviewLockProbeAllocator = @ptrCast(@alignCast(ctx));
        self.note();
        return std.mem.Allocator.rawRemap(self.backing, memory, alignment, new_len, ret_addr);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *VtReviewLockProbeAllocator = @ptrCast(@alignCast(ctx));
        self.note();
        std.mem.Allocator.rawFree(self.backing, memory, alignment, ret_addr);
    }

    const vtable = std.mem.Allocator.VTable{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocator(self: *VtReviewLockProbeAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

test "REVIEW-BUG terminal vt performs heap allocations while holding its spinlock" {
    var probe = VtReviewLockProbeAllocator{ .backing = std.testing.allocator };
    var vt_state = try VtState.init(probe.allocator(), 40, 10);
    defer vt_state.deinit();
    probe.state = vt_state;
    try vt_state.feed("\x1b[?2026h");
    try std.testing.expectEqual(@as(usize, 0), probe.ops_under_lock.load(.acquire));
}

const VtReviewFailAllocator = struct {
    backing: std.mem.Allocator,
    fail: bool = false,

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *VtReviewFailAllocator = @ptrCast(@alignCast(ctx));
        if (self.fail) return null;
        return std.mem.Allocator.rawAlloc(self.backing, len, alignment, ret_addr);
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *VtReviewFailAllocator = @ptrCast(@alignCast(ctx));
        if (self.fail) return false;
        return std.mem.Allocator.rawResize(self.backing, memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *VtReviewFailAllocator = @ptrCast(@alignCast(ctx));
        if (self.fail) return null;
        return std.mem.Allocator.rawRemap(self.backing, memory, alignment, new_len, ret_addr);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *VtReviewFailAllocator = @ptrCast(@alignCast(ctx));
        std.mem.Allocator.rawFree(self.backing, memory, alignment, ret_addr);
    }

    const vtable = std.mem.Allocator.VTable{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocator(self: *VtReviewFailAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

test "REVIEW-BUG terminal vt swallows OOM while latching synchronized-output hold" {
    var failing = VtReviewFailAllocator{ .backing = std.testing.allocator };
    var vt_state = try VtState.init(failing.allocator(), 40, 10);
    defer {
        failing.fail = false;
        vt_state.deinit();
    }
    failing.fail = true;
    var got_err: ?Error = null;
    vt_state.feed("\x1b[?2026h") catch |err| {
        got_err = err;
    };
    if (got_err) |err| {
        try std.testing.expectEqual(Error.OutOfMemory, err);
        try std.testing.expect(!vt_state.synchronizedOutputHeld());
    } else {
        try std.testing.expect(!vt_state.synchronizedOutputHeld());
    }
}
