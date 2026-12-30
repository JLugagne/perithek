const std = @import("std");
const ghostty = @import("ghostty-vt");
const vaxis = @import("vaxis");
const vt = @import("vt.zig");

pub const Error = vt.Error;

pub const min_cols: u16 = 10;
pub const min_rows: u16 = 2;
pub const notice_text = "Terminal too small (min 10x2)";

pub const Layout = struct {
    host_cols: u16,
    host_rows: u16,
    cols: u16,
    rows: u16,
    paused: bool,

    pub fn statusRow(self: Layout) u16 {
        return if (self.host_rows == 0) 0 else self.host_rows - 1;
    }
};

/// @implements(TRM-RND-001.I1#a2d45028)
pub fn computeLayout(host_cols: u16, host_rows: u16) Layout {
    const paused = host_cols < min_cols or host_rows < min_rows;
    return .{
        .host_cols = host_cols,
        .host_rows = host_rows,
        .cols = host_cols,
        .rows = if (host_rows > 1) host_rows - 1 else 0,
        .paused = paused,
    };
}

const ScreenDims = struct { cols: u16, rows: u16 };

fn screenDims(layout: Layout) ?ScreenDims {
    if (layout.host_cols == 0 or layout.host_rows == 0) return null;
    if (layout.paused) return .{ .cols = layout.host_cols, .rows = 1 };
    return .{ .cols = layout.cols, .rows = layout.rows };
}

const ascii_table: [95][1]u8 = blk: {
    var result: [95][1]u8 = undefined;
    for (0..95) |i| result[i][0] = @intCast(32 + i);
    break :blk result;
};

/// Headless libvaxis viewport sized W x (H - 1), reserving row H - 1 for the
/// status bar and guarding minimum host dimensions.
/// @implements(TRM-RND-001#75a59858)
/// @implements(TRM-RND-001.I1#a2d45028)
/// @implements(TRM-RND-001.I3#f7d7f045)
/// @implements(TRM-RND-001.E1#cd2d4787)
pub const Viewport = struct {
    allocator: std.mem.Allocator,
    layout: Layout,
    screen: ?vaxis.Screen = null,
    arena: std.heap.ArenaAllocator,
    frames_drawn: usize = 0,
    frames_deferred: usize = 0,
    paused_draws: usize = 0,

    pub fn init(allocator: std.mem.Allocator, host_cols: u16, host_rows: u16) Error!Viewport {
        var self = Viewport{
            .allocator = allocator,
            .layout = computeLayout(host_cols, host_rows),
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
        errdefer self.deinit();
        try self.rebuildScreen();
        return self;
    }

    pub fn deinit(self: *Viewport) void {
        if (self.screen) |*screen| screen.deinit(self.allocator);
        self.screen = null;
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn resize(self: *Viewport, host_cols: u16, host_rows: u16) Error!void {
        const previous = self.layout;
        self.layout = computeLayout(host_cols, host_rows);
        errdefer self.layout = previous;
        try self.rebuildScreen();
    }

    pub fn paused(self: *const Viewport) bool {
        return self.layout.paused;
    }

    pub fn statusRow(self: *const Viewport) u16 {
        return self.layout.statusRow();
    }

    pub fn screenSize(self: *const Viewport) struct { cols: u16, rows: u16 } {
        if (self.screen) |screen| return .{ .cols = screen.width, .rows = screen.height };
        return .{ .cols = 0, .rows = 0 };
    }

    pub fn window(self: *Viewport) ?vaxis.Window {
        if (self.screen) |*screen| return screenWindow(screen);
        return null;
    }

    /// Draw the active PTY frame through libvaxis, honoring minimum size,
    /// synchronized output hold, truecolor, attributes and cursor state.
    /// @implements(TRM-RND-001.I3#f7d7f045)
    /// @implements(TRM-RND-001.I5#14897ac3)
    pub fn draw(self: *Viewport, state: *vt.VtState) Error!void {
        const screen = if (self.screen) |*s| s else return;
        const win = screenWindow(screen);
        if (self.layout.paused) {
            self.drawNotice(win);
            self.paused_draws += 1;
            return;
        }
        state.lock();
        defer state.unlock();
        if (state.synchronizedOutputHeldLocked()) {
            self.frames_deferred += 1;
            return;
        }
        try state.updateRenderLocked();
        try self.drawRenderState(win, state.renderStateLocked());
        self.frames_drawn += 1;
    }

    /// Draw into a caller-owned viewport window (for embedding in the host
    /// Vaxis screen) without touching this viewport's internal screen.
    pub fn drawIntoWindow(self: *Viewport, win: vaxis.Window, state: *vt.VtState) Error!void {
        if (self.layout.paused) {
            self.drawNotice(win);
            return;
        }
        state.lock();
        defer state.unlock();
        if (state.synchronizedOutputHeldLocked()) {
            self.frames_deferred += 1;
            try self.drawRenderState(win, state.renderStateLocked());
            return;
        }
        try state.updateRenderLocked();
        try self.drawRenderState(win, state.renderStateLocked());
    }

    fn rebuildScreen(self: *Viewport) Error!void {
        const dims = screenDims(self.layout) orelse {
            if (self.screen) |*old| old.deinit(self.allocator);
            self.screen = null;
            return;
        };
        var new_screen = try vaxis.Screen.init(self.allocator, .{
            .rows = dims.rows,
            .cols = dims.cols,
            .x_pixel = 0,
            .y_pixel = 0,
        });
        errdefer new_screen.deinit(self.allocator);
        if (self.screen) |*old| old.deinit(self.allocator);
        self.screen = new_screen;
    }

    fn drawNotice(self: *Viewport, win: vaxis.Window) void {
        _ = self;
        win.clear();
        win.hideCursor();
        const width = @min(win.width, @as(u16, @intCast(notice_text.len)));
        for (0..width) |i| {
            win.writeCell(@intCast(i), 0, .{
                .char = .{ .grapheme = notice_text[i .. i + 1], .width = 1 },
                .style = .{ .bold = true },
            });
        }
    }

    fn drawRenderState(self: *Viewport, win: vaxis.Window, rs: *const ghostty.RenderState) Error!void {
        _ = self.arena.reset(.retain_capacity);
        win.clear();

        const rows_slice = rs.row_data.slice();
        const cells_lists = rows_slice.items(.cells);
        const range = rs.rowDataRange();

        for (range.start..range.end) |data_index| {
            const viewport_y = rs.viewportY(data_index);
            if (viewport_y < 0) continue;
            if (viewport_y >= win.height) continue;
            const y: u16 = @intCast(viewport_y);

            const cells_list = cells_lists[data_index];
            const raws = cells_list.items(.raw);
            const styles = cells_list.items(.style);
            const graphemes = cells_list.items(.grapheme);

            for (raws, styles, graphemes, 0..) |raw, style, grapheme, x| {
                if (x >= win.width) break;
                if (raw.wide == .spacer_tail) continue;

                const text = try self.cellText(raw, grapheme);
                const vx_style = try self.convertStyle(raw, style, rs);
                const width: u8 = if (raw.wide == .wide) 2 else 1;
                win.writeCell(@intCast(x), y, .{
                    .char = .{ .grapheme = text, .width = width },
                    .style = vx_style,
                });
            }
        }

        const cursor = rs.cursor;
        win.setCursorShape(cursorShape(cursor.visual_style, cursor.blinking));
        win.hideCursor();
        if (cursor.visible) {
            if (cursor.viewport) |vp| {
                if (vp.x < win.width and vp.y < win.height) {
                    win.showCursor(@intCast(vp.x), @intCast(vp.y));
                }
            }
        }

        const fg = rs.colors.foreground;
        const bg = rs.colors.background;
        win.replaceDefaultColors(
            .{ .rgb = .{ fg.r, fg.g, fg.b } },
            .{ .rgb = .{ bg.r, bg.g, bg.b } },
        );
    }

    fn cellText(self: *Viewport, raw: ghostty.Cell, grapheme: []const u21) Error![]const u8 {
        if (raw.hasGrapheme() and grapheme.len > 0) {
            const buf = try self.arena.allocator().alloc(u8, (grapheme.len + 1) * 4);
            var len: usize = 0;
            if (std.unicode.utf8Encode(raw.codepoint(), buf)) |base_len| {
                len = base_len;
            } else |_| {}
            for (grapheme) |cp| {
                var encoded: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(cp, &encoded) catch continue;
                @memcpy(buf[len..][0..n], encoded[0..n]);
                len += n;
            }
            if (len == 0) return " ";
            return buf[0..len];
        }
        if (!raw.hasText()) return " ";
        const cp = raw.codepoint();
        if (cp == 0) return " ";
        if (cp >= 32 and cp < 127) {
            return ascii_table[@as(usize, cp) - 32][0..];
        }
        const buf = try self.arena.allocator().alloc(u8, 4);
        const n = std.unicode.utf8Encode(cp, buf) catch return " ";
        return buf[0..n];
    }

    fn convertStyle(
        self: *Viewport,
        raw: ghostty.Cell,
        style_in: ghostty.Style,
        rs: *const ghostty.RenderState,
    ) Error!vaxis.Style {
        _ = self;
        var style: ghostty.Style = .{};
        if (raw.style_id != 0) style = style_in;

        var result = vaxis.Style{
            .fg = mapColor(style.fg_color),
            .bg = mapColor(style.bg_color),
            .ul = mapColor(style.underline_color),
            .ul_style = switch (style.flags.underline) {
                .single => .single,
                .double => .double,
                .curly => .curly,
                .dotted => .dotted,
                .dashed => .dashed,
                else => .off,
            },
            .bold = style.flags.bold,
            .dim = style.flags.faint,
            .italic = style.flags.italic,
            .blink = style.flags.blink,
            .reverse = style.flags.inverse,
            .invisible = style.flags.invisible,
            .strikethrough = style.flags.strikethrough,
        };

        switch (raw.content_tag) {
            .bg_color_palette => {
                result.bg = .{ .index = raw.content.color_palette.data };
            },
            .bg_color_rgb => {
                const rgb = raw.content.color_rgb;
                result.bg = .{ .rgb = .{ rgb.r, rgb.g, rgb.b } };
            },
            else => {},
        }
        _ = rs;
        return result;
    }
};

fn screenWindow(screen: *vaxis.Screen) vaxis.Window {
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

fn mapColor(color: ghostty.Style.Color) vaxis.Color {
    return switch (color.value()) {
        .none => .default,
        .palette => |idx| .{ .index = idx },
        .rgb => |rgb| .{ .rgb = .{ rgb.r, rgb.g, rgb.b } },
    };
}

fn cursorShape(style: ghostty.CursorStyle, blinking: bool) vaxis.Cell.CursorShape {
    return switch (style) {
        .bar => if (blinking) .beam_blink else .beam,
        .underline => if (blinking) .underline_blink else .underline,
        .block => if (blinking) .block_blink else .block,
        .block_hollow => if (blinking) .block_blink else .block,
    };
}

test "TRM-RND-001.I1 viewport geometry reserves one status row" {
    // @test(TRM-RND-001.I1#a2d45028)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    try std.testing.expect(!vp.paused());
    try std.testing.expectEqual(@as(u16, 120), vp.layout.cols);
    try std.testing.expectEqual(@as(u16, 39), vp.layout.rows);
    try std.testing.expectEqual(@as(u16, 39), vp.statusRow());
    try std.testing.expectEqual(@as(u16, 120), vp.screenSize().cols);
    try std.testing.expectEqual(@as(u16, 39), vp.screenSize().rows);

    try vp.resize(100, 30);
    try std.testing.expectEqual(@as(u16, 100), vp.layout.cols);
    try std.testing.expectEqual(@as(u16, 29), vp.layout.rows);
    try std.testing.expectEqual(@as(u16, 29), vp.statusRow());
    try std.testing.expectEqual(@as(u16, 100), vp.screenSize().cols);
    try std.testing.expectEqual(@as(u16, 29), vp.screenSize().rows);
}

test "TRM-RND-001.E1 minimum size pauses PTY draws, shows notice and resumes" {
    // @test(TRM-RND-001.E1#cd2d4787)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 40, 10);
    defer state.deinit();
    try state.feed("AGENT-TEXT");

    var vp = try Viewport.init(allocator, 8, 5);
    defer vp.deinit();
    try std.testing.expect(vp.paused());
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 0), vp.frames_drawn);
    try std.testing.expectEqual(@as(usize, 1), vp.paused_draws);
    const paused_first = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("T", paused_first.char.grapheme);

    try vp.resize(12, 1);
    try std.testing.expect(vp.paused());
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 2), vp.paused_draws);

    var vp_small_width = try Viewport.init(allocator, 9, 10);
    defer vp_small_width.deinit();
    try std.testing.expect(vp_small_width.paused());

    try vp.resize(40, 12);
    try std.testing.expect(!vp.paused());
    try std.testing.expectEqual(@as(u16, 40), vp.layout.cols);
    try std.testing.expectEqual(@as(u16, 11), vp.layout.rows);
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_drawn);
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("A", cell.char.grapheme);
}

test "TRM-RND-001.I3 libvaxis receives attributes, truecolor, palette and cursor" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 30, 8);
    defer state.deinit();
    // Row 1: bold/italic/underline/inverse truecolor A, palette B.
    // Cursor to row 3 col 5 with a blinking beam cursor.
    try state.feed(
        "\x1b[1;3;4;7;38;2;12;34;56;48;2;200;100;50mA" ++
            "\x1b[0;38;5;200mB\x1b[3;5H\x1b[5 q",
    );

    var vp = try Viewport.init(allocator, 30, 8);
    defer vp.deinit();
    try vp.draw(state);

    const a = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("A", a.char.grapheme);
    try std.testing.expect(a.style.bold);
    try std.testing.expect(a.style.italic);
    try std.testing.expect(a.style.reverse);
    try std.testing.expectEqual(vaxis.Cell.Style.Underline.single, a.style.ul_style);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 12, 34, 56 } }, a.style.fg);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 200, 100, 50 } }, a.style.bg);

    const b = vp.screen.?.readCell(1, 0).?;
    try std.testing.expectEqualStrings("B", b.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .index = 200 }, b.style.fg);

    try std.testing.expect(vp.screen.?.cursor_vis);
    try std.testing.expectEqual(@as(u16, 2), vp.screen.?.cursor.row);
    try std.testing.expectEqual(@as(u16, 4), vp.screen.?.cursor.col);
    try std.testing.expectEqual(vaxis.Cell.CursorShape.beam_blink, vp.screen.?.cursor_shape);

    try state.feed("\x1b[?25l");
    try vp.draw(state);
    try std.testing.expect(!vp.screen.?.cursor_vis);
}

test "TRM-RND-001.I5 held synchronized output defers frame until release" {
    // @test(TRM-RND-001.I5#14897ac3)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 30, 8);
    defer state.deinit();

    var vp = try Viewport.init(allocator, 30, 8);
    defer vp.deinit();

    try state.feed("\x1b[?2026h\x1b[38;2;1;2;3mHIDDEN");
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 0), vp.frames_drawn);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_deferred);
    try std.testing.expectEqualStrings(" ", vp.screen.?.readCell(0, 0).?.char.grapheme);

    try state.feed("\x1b[?2026l");
    try vp.draw(state);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_drawn);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_deferred);
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("H", cell.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 1, 2, 3 } }, cell.style.fg);
}

test "TRM-RND-001.S2 truecolor frame renders coherently through libvaxis" {
    // @integration(TRM-RND-001.S2#68477f45)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 80, 24);
    defer state.deinit();
    try state.feed(
        "\x1b[?2026h\x1b[2J\x1b[H\x1b[38;2;12;34;56;48;2;200;100;50mRGB" ++
            "\x1b[?2026l",
    );

    var vp = try Viewport.init(allocator, 80, 25);
    defer vp.deinit();
    try vp.draw(state);
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("R", cell.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 12, 34, 56 } }, cell.style.fg);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 200, 100, 50 } }, cell.style.bg);

    var env_map = try std.testing.environ.createMap(allocator);
    defer env_map.deinit();
    var vx = try vaxis.Vaxis.init(std.testing.io, allocator, &env_map, .{});
    var setup_writer: std.Io.Writer.Allocating = .init(allocator);
    defer setup_writer.deinit();
    var frame_writer: std.Io.Writer.Allocating = .init(allocator);
    defer frame_writer.deinit();
    var deinit_writer: std.Io.Writer.Allocating = .init(allocator);
    defer deinit_writer.deinit();
    defer vx.deinit(allocator, &deinit_writer.writer);

    try vx.resize(allocator, &setup_writer.writer, .{
        .rows = 25,
        .cols = 80,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    // Close the synchronized update opened by resize before drawing the frame.
    try vx.render(&setup_writer.writer);
    const viewport_window = vx.window().child(.{ .height = 24 });
    try vp.drawIntoWindow(viewport_window, state);
    try vx.render(&frame_writer.writer);
    const output = frame_writer.written();

    const sync_start = std.mem.indexOf(u8, output, "\x1b[?2026h") orelse return error.TestUnexpectedResult;
    const sync_end = std.mem.indexOf(u8, output, "\x1b[?2026l") orelse return error.TestUnexpectedResult;
    const rgb_fg = std.mem.indexOf(u8, output, "38:2:12:34:56") orelse return error.TestUnexpectedResult;
    const rgb_bg = std.mem.indexOf(u8, output, "48:2:200:100:50") orelse return error.TestUnexpectedResult;
    try std.testing.expect(sync_start < rgb_fg);
    try std.testing.expect(rgb_fg < rgb_bg);
    try std.testing.expect(rgb_bg < sync_end);
}

test "TRM-RND-001.I3 multi-codepoint graphemes preserve base codepoint in order" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 4);
    defer state.deinit();
    try state.feed("e\u{0301}X\r\n\u{26A0}\u{FE0F}Y");

    var vp = try Viewport.init(allocator, 20, 5);
    defer vp.deinit();
    try vp.draw(state);

    const e_acute = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("e\u{0301}", e_acute.char.grapheme);
    const x_cell = vp.screen.?.readCell(1, 0).?;
    try std.testing.expectEqualStrings("X", x_cell.char.grapheme);

    const warn = vp.screen.?.readCell(0, 1).?;
    try std.testing.expectEqualStrings("\u{26A0}\u{FE0F}", warn.char.grapheme);
    var found_y = false;
    for (1..4) |col| {
        if (vp.screen.?.readCell(@intCast(col), 1)) |cell| {
            if (std.mem.eql(u8, cell.char.grapheme, "Y")) found_y = true;
        }
    }
    try std.testing.expect(found_y);

    const row0 = try state.rowText(allocator, 0);
    defer allocator.free(row0);
    try std.testing.expectEqualStrings("e\u{0301}X", row0);
    const row1 = try state.rowText(allocator, 1);
    defer allocator.free(row1);
    try std.testing.expectEqualStrings("\u{26A0}\u{FE0F}Y", row1);
}

test "TRM-RND-001.I3 dim, strikethrough and background-only cells transfer to vaxis" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 4);
    defer state.deinit();
    try state.feed("\x1b[2mD\x1b[0;9mS\x1b[0;48;2;10;20;30m \x1b[0m");

    var vp = try Viewport.init(allocator, 20, 5);
    defer vp.deinit();
    try vp.draw(state);

    const dim_cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("D", dim_cell.char.grapheme);
    try std.testing.expect(dim_cell.style.dim);

    const strike_cell = vp.screen.?.readCell(1, 0).?;
    try std.testing.expectEqualStrings("S", strike_cell.char.grapheme);
    try std.testing.expect(strike_cell.style.strikethrough);

    const bg_cell = vp.screen.?.readCell(2, 0).?;
    try std.testing.expectEqualStrings(" ", bg_cell.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 10, 20, 30 } }, bg_cell.style.bg);
}

test "TRM-RND-001.I5 drawIntoWindow redraws cached pre-hold frame while held" {
    // @test(TRM-RND-001.I5#14897ac3)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 4);
    defer state.deinit();
    try state.feed("PRE");

    var vp = try Viewport.init(allocator, 20, 5);
    defer vp.deinit();

    var screen = try vaxis.Screen.init(allocator, .{
        .rows = 4,
        .cols = 20,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer screen.deinit(allocator);
    const win = screenWindow(&screen);

    try vp.drawIntoWindow(win, state);
    try std.testing.expectEqualStrings("P", screen.readCell(0, 0).?.char.grapheme);

    win.clear();
    try state.feed("\x1b[?2026h\x1b[HNEW");
    try std.testing.expect(state.synchronizedOutputHeld());
    try vp.drawIntoWindow(win, state);
    try std.testing.expectEqual(@as(usize, 1), vp.frames_deferred);
    try std.testing.expectEqualStrings("P", screen.readCell(0, 0).?.char.grapheme);

    try state.feed("\x1b[?2026l");
    win.clear();
    try vp.drawIntoWindow(win, state);
    try std.testing.expectEqualStrings("N", screen.readCell(0, 0).?.char.grapheme);
}

test "TRM-RND-001.I3 out-of-bounds cursor hides cleanly" {
    // @test(TRM-RND-001.I3#f7d7f045)
    const allocator = std.testing.allocator;
    var state = try vt.VtState.init(allocator, 20, 10);
    defer state.deinit();
    try state.feed("x\x1b[10;1H");

    var vp = try Viewport.init(allocator, 20, 6);
    defer vp.deinit();
    try vp.draw(state);
    try std.testing.expect(!vp.screen.?.cursor_vis);
}

test "TRM-RND-001 OOM paths in viewport init free memory" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var vp = try Viewport.init(allocator, 20, 5);
            defer vp.deinit();
            try vp.resize(30, 8);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}
