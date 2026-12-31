const std = @import("std");
const ghostty = @import("ghostty-vt");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const vt = @import("vt.zig");
const splash = @import("splash.zig");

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

/// @implements(TRM-RND-001.I1#80ac2530)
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

/// Centered floating VM console geometry within the host viewport rows
/// `0 .. H - 2`, including the bordered window and its inner PTY content rect.
pub const FloatingVmRect = struct {
    outer_x: u16,
    outer_y: u16,
    outer_w: u16,
    outer_h: u16,
    inner_x: u16,
    inner_y: u16,
    inner_w: u16,
    inner_h: u16,
    bordered: bool,
};

/// Compute the floating VM window rect from host dimensions. Uses centered
/// margins when `host_cols >= 24` and `host_rows >= 10`, otherwise the full
/// `W x (H - 1)` viewport fallback.
/// @implements(TRM-RND-001.I1#80ac2530)
pub fn floatingVmRect(host_cols: u16, host_rows: u16) FloatingVmRect {
    const viewport_h: u16 = if (host_rows > 1) host_rows - 1 else 0;
    if (host_cols >= 24 and host_rows >= 10) {
        const margin_x = @max(@as(u16, 2), host_cols / 12);
        const margin_y = @max(@as(u16, 1), viewport_h / 10);
        const outer_w = host_cols - 2 * margin_x;
        const outer_h = viewport_h - 2 * margin_y;
        return .{
            .outer_x = margin_x,
            .outer_y = margin_y,
            .outer_w = outer_w,
            .outer_h = outer_h,
            .inner_x = margin_x + 1,
            .inner_y = margin_y + 1,
            .inner_w = outer_w - 2,
            .inner_h = outer_h - 2,
            .bordered = true,
        };
    }
    return .{
        .outer_x = 0,
        .outer_y = 0,
        .outer_w = host_cols,
        .outer_h = viewport_h,
        .inner_x = 0,
        .inner_y = 0,
        .inner_w = host_cols,
        .inner_h = viewport_h,
        .bordered = false,
    };
}

/// Translate a host-cell mouse event into the floating VM PTY's inner
/// coordinates. Returns `null` for outer margins, the border, or the status
/// bar row.
/// @implements(TRM-RND-001.I4#d56173be)
pub fn translateVmMouse(host_cols: u16, host_rows: u16, event: vt.MouseEvent) ?vt.MouseEvent {
    const rect = floatingVmRect(host_cols, host_rows);
    if (event.col < rect.inner_x or event.row < rect.inner_y) return null;
    const col = event.col - rect.inner_x;
    const row = event.row - rect.inner_y;
    if (col >= rect.inner_w or row >= rect.inner_h) return null;
    var translated = event;
    translated.col = col;
    translated.row = row;
    return translated;
}

const VmFrameStyles = struct {
    border: vaxis.Style,
    header: vaxis.Style,
    hint: vaxis.Style,
};

fn currentVmStyles() VmFrameStyles {
    const palette = config.config.activePalette();
    const border_color = vaxis.Color{ .rgb = palette.border_vm };
    const panel_bg = vaxis.Color{ .rgb = palette.surface_base };
    const hint_color = vaxis.Color{ .rgb = palette.text_secondary };
    return .{
        .border = .{ .fg = border_color, .bg = panel_bg },
        .header = .{ .fg = border_color, .bg = panel_bg, .bold = true },
        .hint = .{ .fg = hint_color, .bg = panel_bg },
    };
}

fn displayWidth(text: []const u8) u16 {
    var total: usize = 0;
    var it = vaxis.unicode.graphemeIterator(text);
    while (it.next()) |g| {
        const bytes = text[g.start .. g.start + g.len];
        total += vaxis.gwidth.gwidth(bytes, .unicode);
    }
    return @intCast(@min(total, std.math.maxInt(u16)));
}

fn writeClippedText(
    win: vaxis.Window,
    arena: std.mem.Allocator,
    col_in: u16,
    row: u16,
    text: []const u8,
    max_cols: u16,
    style: vaxis.Style,
) Error!u16 {
    if (max_cols == 0 or row >= win.height or col_in >= win.width) return 0;
    const limit = @min(max_cols, win.width - col_in);
    var it = vaxis.unicode.graphemeIterator(text);
    var col = col_in;
    var written: u16 = 0;
    while (it.next()) |g| {
        const bytes = text[g.start .. g.start + g.len];
        const w_raw: usize = vaxis.gwidth.gwidth(bytes, .unicode);
        if (w_raw == 0 or w_raw > 2) continue;
        const w: u16 = @intCast(w_raw);
        if (w > limit - written) break;
        const copy = arena.dupe(u8, bytes) catch return error.OutOfMemory;
        win.writeCell(col, row, .{
            .char = .{ .grapheme = copy, .width = @intCast(w) },
            .style = style,
        });
        col += w;
        written += w;
    }
    return written;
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
/// @implements(TRM-RND-001#8cf23ba6)
/// @implements(TRM-RND-001.I1#80ac2530)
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
        try self.drawRenderState(win, state.renderStateLocked(), true);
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
            try self.drawRenderState(win, state.renderStateLocked(), true);
            return;
        }
        try state.updateRenderLocked();
        try self.drawRenderState(win, state.renderStateLocked(), true);
    }

    /// Render the agent PTY as the background viewport and overlay the VM
    /// console PTY inside the floating VM window (or full-viewport fallback).
    /// @implements(TRM-RND-001.I1#80ac2530)
    /// @implements(TRM-RND-001.I4#d56173be)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawFloatingVmFrame(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        vm_vt: *vt.VtState,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
    ) Error!void {
        return self.drawFloatingVmFrameWithSplash(win, agent_vt, vm_vt, sandbox_name, guest_shortcut_label, null);
    }

    /// Render the floating VM frame; when `vm_splash` is non-null, draw the
    /// centered VM startup splash inside the inner VM subwindow with the
    /// cursor hidden instead of live `vm_vt` content.
    /// @implements(TRM-RND-001.I7#51c99666)
    /// @implements(TRM-RND-001.I1#80ac2530)
    /// @implements(TRM-RND-001.I4#d56173be)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawFloatingVmFrameWithSplash(
        self: *Viewport,
        win: vaxis.Window,
        agent_vt: ?*vt.VtState,
        vm_vt: ?*vt.VtState,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
        vm_splash: ?*splash.SplashRenderer,
    ) Error!void {
        if (self.layout.paused) {
            self.drawNotice(win);
            return;
        }
        _ = self.arena.reset(.retain_capacity);
        const rect = floatingVmRect(self.layout.host_cols, self.layout.host_rows);
        const viewport_w = @min(win.width, self.layout.host_cols);
        const viewport_h = @min(win.height, self.layout.rows);
        const viewport_win = win.child(.{
            .x_off = 0,
            .y_off = 0,
            .width = viewport_w,
            .height = viewport_h,
        });
        if (agent_vt) |agent| {
            try self.renderStateIntoWindow(viewport_win, agent, false);
        } else {
            viewport_win.clear();
            viewport_win.hideCursor();
        }

        if (rect.bordered) {
            try self.drawFloatingBorder(viewport_win, rect, sandbox_name, guest_shortcut_label);
            const inner_win = win.child(.{
                .x_off = @intCast(rect.inner_x),
                .y_off = @intCast(rect.inner_y),
                .width = rect.inner_w,
                .height = rect.inner_h,
            });
            if (vm_splash) |splash_renderer| {
                try splash_renderer.drawVm(inner_win, sandbox_name);
            } else {
                inner_win.clear();
                inner_win.hideCursor();
                if (vm_vt) |vm_state| try self.renderStateIntoWindow(inner_win, vm_state, false);
            }
        } else {
            const full_win = win.child(.{
                .x_off = 0,
                .y_off = 0,
                .width = @min(win.width, rect.inner_w),
                .height = @min(win.height, rect.inner_h),
            });
            if (vm_splash) |splash_renderer| {
                try splash_renderer.drawVm(full_win, sandbox_name);
            } else {
                full_win.clear();
                full_win.hideCursor();
                if (vm_vt) |vm_state| try self.renderStateIntoWindow(full_win, vm_state, false);
            }
        }
    }

    fn renderStateIntoWindow(
        self: *Viewport,
        win: vaxis.Window,
        state: *vt.VtState,
        reset_arena: bool,
    ) Error!void {
        state.lock();
        defer state.unlock();
        if (reset_arena) _ = self.arena.reset(.retain_capacity);
        if (state.synchronizedOutputHeldLocked()) {
            self.frames_deferred += 1;
            try self.drawRenderState(win, state.renderStateLocked(), false);
            return;
        }
        try state.updateRenderLocked();
        try self.drawRenderState(win, state.renderStateLocked(), false);
    }

    fn drawFloatingBorder(
        self: *Viewport,
        win: vaxis.Window,
        rect: FloatingVmRect,
        sandbox_name: []const u8,
        guest_shortcut_label: []const u8,
    ) Error!void {
        if (rect.outer_w < 2 or rect.outer_h < 2) return;
        const styles = currentVmStyles();
        const x0 = rect.outer_x;
        const y0 = rect.outer_y;
        const x1 = x0 + rect.outer_w - 1;
        const y1 = y0 + rect.outer_h - 1;

        var x: u16 = x0 + 1;
        while (x < x1) : (x += 1) {
            win.writeCell(x, y0, .{
                .char = .{ .grapheme = "\u{2500}", .width = 1 },
                .style = styles.border,
            });
            win.writeCell(x, y1, .{
                .char = .{ .grapheme = "\u{2500}", .width = 1 },
                .style = styles.border,
            });
        }
        var y: u16 = y0 + 1;
        while (y < y1) : (y += 1) {
            win.writeCell(x0, y, .{
                .char = .{ .grapheme = "\u{2502}", .width = 1 },
                .style = styles.border,
            });
            win.writeCell(x1, y, .{
                .char = .{ .grapheme = "\u{2502}", .width = 1 },
                .style = styles.border,
            });
        }
        win.writeCell(x0, y0, .{ .char = .{ .grapheme = "\u{256D}", .width = 1 }, .style = styles.border });
        win.writeCell(x1, y0, .{ .char = .{ .grapheme = "\u{256E}", .width = 1 }, .style = styles.border });
        win.writeCell(x0, y1, .{ .char = .{ .grapheme = "\u{2570}", .width = 1 }, .style = styles.border });
        win.writeCell(x1, y1, .{ .char = .{ .grapheme = "\u{256F}", .width = 1 }, .style = styles.border });

        if (rect.outer_w < 6) return;
        const clean_sandbox = security.display.sanitizeUiText(self.allocator, sandbox_name) catch return error.OutOfMemory;
        defer self.allocator.free(clean_sandbox);
        const clean_hint = security.display.sanitizeUiText(self.allocator, guest_shortcut_label) catch return error.OutOfMemory;
        defer self.allocator.free(clean_hint);

        const arena_alloc = self.arena.allocator();
        const header = std.fmt.allocPrint(arena_alloc, "[ VM \u{00B7} {s} ]", .{clean_sandbox}) catch return error.OutOfMemory;
        const hint = std.fmt.allocPrint(arena_alloc, "{s} agent", .{clean_hint}) catch return error.OutOfMemory;

        const content_start = x0 + 2;
        const content_end = x0 + rect.outer_w - 2;
        if (content_end <= content_start) return;
        const content_width = content_end - content_start;
        const hint_w = @min(displayWidth(hint), content_width);
        if (hint_w > 0) {
            _ = try writeClippedText(win, arena_alloc, content_end - hint_w, y0, hint, hint_w, styles.hint);
        }
        const header_max: u16 = if (hint_w == 0)
            content_width
        else if (content_width > hint_w + 1)
            content_width - hint_w - 1
        else
            0;
        if (header_max > 0) {
            _ = try writeClippedText(win, arena_alloc, content_start, y0, header, header_max, styles.header);
        }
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

    fn drawRenderState(
        self: *Viewport,
        win: vaxis.Window,
        rs: *const ghostty.RenderState,
        reset_arena: bool,
    ) Error!void {
        if (reset_arena) _ = self.arena.reset(.retain_capacity);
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
    // @test(TRM-RND-001.I1#80ac2530)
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

test "TRM-RND-001.I1 floating VM rect geometry matches centered margins and fallback" {
    // @test(TRM-RND-001.I1#80ac2530)
    const r = floatingVmRect(120, 40);
    try std.testing.expect(r.bordered);
    try std.testing.expectEqual(FloatingVmRect{
        .outer_x = 10,
        .outer_y = 3,
        .outer_w = 100,
        .outer_h = 33,
        .inner_x = 11,
        .inner_y = 4,
        .inner_w = 98,
        .inner_h = 31,
        .bordered = true,
    }, r);
    try std.testing.expectEqual(@as(u16, 98), r.inner_w);
    try std.testing.expectEqual(@as(u16, 31), r.inner_h);

    const small_w = floatingVmRect(23, 40);
    try std.testing.expect(!small_w.bordered);
    try std.testing.expectEqual(FloatingVmRect{
        .outer_x = 0,
        .outer_y = 0,
        .outer_w = 23,
        .outer_h = 39,
        .inner_x = 0,
        .inner_y = 0,
        .inner_w = 23,
        .inner_h = 39,
        .bordered = false,
    }, small_w);

    const small_h = floatingVmRect(80, 9);
    try std.testing.expect(!small_h.bordered);
    try std.testing.expectEqual(@as(u16, 80), small_h.inner_w);
    try std.testing.expectEqual(@as(u16, 8), small_h.inner_h);

    const min_bordered = floatingVmRect(24, 10);
    try std.testing.expect(min_bordered.bordered);
    try std.testing.expectEqual(@as(u16, 2), min_bordered.outer_x);
    try std.testing.expectEqual(@as(u16, 1), min_bordered.outer_y);
    try std.testing.expectEqual(@as(u16, 20), min_bordered.outer_w);
    try std.testing.expectEqual(@as(u16, 7), min_bordered.outer_h);
    try std.testing.expectEqual(@as(u16, 18), min_bordered.inner_w);
    try std.testing.expectEqual(@as(u16, 5), min_bordered.inner_h);

    const cases = [_][2]u16{ .{ 80, 24 }, .{ 100, 30 }, .{ 200, 60 }, .{ 24, 10 }, .{ 25, 11 } };
    for (cases) |c| {
        const cr = floatingVmRect(c[0], c[1]);
        try std.testing.expect(cr.bordered);
        try std.testing.expectEqual(cr.outer_x + 1, cr.inner_x);
        try std.testing.expectEqual(cr.outer_y + 1, cr.inner_y);
        try std.testing.expectEqual(cr.outer_w - 2, cr.inner_w);
        try std.testing.expectEqual(cr.outer_h - 2, cr.inner_h);
        try std.testing.expect(cr.outer_x >= 2);
        try std.testing.expect(cr.outer_y >= 1);
        try std.testing.expect(cr.inner_w >= 1);
        try std.testing.expect(cr.inner_h >= 1);
    }
}

test "TRM-RND-001.I4 translateVmMouse rejects margins, border, status row and translates interior" {
    // @test(TRM-RND-001.I4#d56173be)
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 0, .row = 0, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 6, .row = 2, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 73, .row = 3, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 7, .row = 20, .button = .left }) == null);
    try std.testing.expect(translateVmMouse(80, 24, .{ .col = 7, .row = 23, .button = .left }) == null);

    const translated = translateVmMouse(80, 24, .{
        .col = 10,
        .row = 6,
        .button = .right,
        .action = .release,
        .mods = .{ .ctrl = true },
    }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 3), translated.col);
    try std.testing.expectEqual(@as(u16, 3), translated.row);
    try std.testing.expectEqual(vt.MouseButton.right, translated.button);
    try std.testing.expectEqual(vt.MouseAction.release, translated.action);
    try std.testing.expect(translated.mods.ctrl);

    const fallback = translateVmMouse(20, 8, .{ .col = 4, .row = 6, .button = .left }) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 4), fallback.col);
    try std.testing.expectEqual(@as(u16, 6), fallback.row);
    try std.testing.expect(translateVmMouse(20, 8, .{ .col = 4, .row = 7, .button = .left }) == null);
}

test "TRM-RND-001.S3 floating VM renders agent background, border, sanitized header and inner VT cursor" {
    // @integration(TRM-RND-001.S3#b45342a1)
    // @test(TRM-RND-001.I1#80ac2530)
    // @test(SEC-DSP-001.I1#537d2660)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    const win = vp.window().?;

    var agent = try vt.VtState.init(allocator, 120, 39);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT-BG-e\u{0301}");

    var vm = try vt.VtState.init(allocator, 98, 31);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HVM-e\u{0301}\x1b[3;5H");

    try vp.drawFloatingVmFrame(
        win,
        agent,
        vm,
        "sandbox\u{202E}\x1b]0;HIDDEN",
        "Alt+G\x1b[31m\x07",
    );

    const bg = vp.screen.?.readCell(5, 0).?;
    try std.testing.expectEqualStrings("-", bg.char.grapheme);
    // Both agent background and VM interior non-ASCII graphemes remain valid in the shared frame arena.
    const bg_grapheme = vp.screen.?.readCell(9, 0).?;
    try std.testing.expectEqualStrings("e\u{0301}", bg_grapheme.char.grapheme);

    const corner = vp.screen.?.readCell(10, 3).?;
    try std.testing.expectEqualStrings("\u{256D}", corner.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xc0, 0x84, 0xfc } }, corner.style.fg);
    const bottom_right = vp.screen.?.readCell(109, 35).?;
    try std.testing.expectEqualStrings("\u{256F}", bottom_right.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xc0, 0x84, 0xfc } }, bottom_right.style.fg);
    const left_edge = vp.screen.?.readCell(10, 20).?;
    try std.testing.expectEqualStrings("\u{2502}", left_edge.char.grapheme);

    const vm_cell = vp.screen.?.readCell(11, 4).?;
    try std.testing.expectEqualStrings("V", vm_cell.char.grapheme);
    const vm_grapheme = vp.screen.?.readCell(14, 4).?;
    try std.testing.expectEqualStrings("e\u{0301}", vm_grapheme.char.grapheme);
    try std.testing.expect(vp.screen.?.cursor_vis);
    try std.testing.expectEqual(@as(u16, 6), vp.screen.?.cursor.row);
    try std.testing.expectEqual(@as(u16, 15), vp.screen.?.cursor.col);

    var header_chars: [512]u8 = undefined;
    var header_len: usize = 0;
    var col: u16 = 0;
    while (col < vp.screen.?.width) : (col += 1) {
        const cell = vp.screen.?.readCell(col, 3).?;
        if (cell.char.grapheme.len == 0) continue;
        if (header_len + cell.char.grapheme.len > header_chars.len) break;
        @memcpy(header_chars[header_len..][0..cell.char.grapheme.len], cell.char.grapheme);
        header_len += cell.char.grapheme.len;
    }
    const header_text = header_chars[0..header_len];
    try std.testing.expect(std.mem.indexOf(u8, header_text, "[ VM \u{00B7} sandbox ]") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "Alt+G agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "HIDDEN") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, header_text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, header_text, 0x07) == null);
}

test "TRM-RND-001.I7 floating VM renders centered VM splash with cursor hidden until first VM byte" {
    // @integration(TRM-RND-001.S4#68f4281d)
    // @test(TRM-RND-001.I7#51c99666)
    // @test(TRM-RND-001.I1#80ac2530)
    // @test(SEC-DSP-001.I1#537d2660)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    const win = vp.window().?;

    var agent = try vt.VtState.init(allocator, 120, 39);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT-BG");
    var vm = try vt.VtState.init(allocator, 98, 31);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HVM-LIVE");

    var splash_renderer = splash.SplashRenderer.init(allocator);
    defer splash_renderer.deinit();

    const rect = floatingVmRect(120, 40);
    try vp.drawFloatingVmFrameWithSplash(
        win,
        agent,
        vm,
        "sandbox\u{202E}\x1b]0;HIDDEN",
        "Alt+G\x1b[31m\x07",
        &splash_renderer,
    );

    // Agent still visible behind the outer margins.
    const bg = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("A", bg.char.grapheme);
    // Floating VM border and sanitized header intact.
    const corner = vp.screen.?.readCell(rect.outer_x, rect.outer_y).?;
    try std.testing.expectEqualStrings("\u{256D}", corner.char.grapheme);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xc0, 0x84, 0xfc } }, corner.style.fg);
    var header_buf: [512]u8 = undefined;
    var header_len: usize = 0;
    var hcol: u16 = rect.outer_x;
    while (hcol < rect.outer_x + rect.outer_w and hcol < vp.screen.?.width) : (hcol += 1) {
        const cell = vp.screen.?.readCell(hcol, rect.outer_y).?;
        if (cell.char.grapheme.len > 0 and header_len + cell.char.grapheme.len <= header_buf.len) {
            @memcpy(header_buf[header_len..][0..cell.char.grapheme.len], cell.char.grapheme);
            header_len += cell.char.grapheme.len;
        }
    }
    const header_text = header_buf[0..header_len];
    try std.testing.expect(std.mem.indexOf(u8, header_text, "[ VM \u{00B7} sandbox ]") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "Alt+G agent") != null);
    try std.testing.expect(std.mem.indexOf(u8, header_text, "HIDDEN") == null);

    // Splash inside the inner VM subwindow: coral logo + sanitized status, cursor hidden.
    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    var saw_coral = false;
    var saw_status = false;
    var row: u16 = rect.inner_y;
    while (row < rect.inner_y + rect.inner_h and row < vp.screen.?.height) : (row += 1) {
        var line: [1024]u8 = undefined;
        var line_len: usize = 0;
        var col: u16 = rect.inner_x;
        while (col < rect.inner_x + rect.inner_w and col < vp.screen.?.width) : (col += 1) {
            const cell = vp.screen.?.readCell(col, row).?;
            if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) saw_coral = true;
            if (cell.char.grapheme.len > 0 and line_len + cell.char.grapheme.len <= line.len) {
                @memcpy(line[line_len..][0..cell.char.grapheme.len], cell.char.grapheme);
                line_len += cell.char.grapheme.len;
            }
        }
        if (std.mem.indexOf(u8, line[0..line_len], "Starting VM shell in sandbox...") != null) saw_status = true;
    }
    try std.testing.expect(saw_coral);
    try std.testing.expect(saw_status);
    try std.testing.expect(!vp.screen.?.cursor_vis);

    // Live VM replaces the splash immediately once output exists.
    try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox", "Alt+G", null);
    const live = vp.screen.?.readCell(rect.inner_x, rect.inner_y).?;
    try std.testing.expectEqualStrings("V", live.char.grapheme);
    try std.testing.expect(vp.screen.?.cursor_vis);
}

test "TRM-RND-001.I7 full-viewport VM splash uses compact fallback on small panes" {
    // @test(TRM-RND-001.I7#51c99666)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 30, 8);
    defer vp.deinit();
    const win = vp.window().?;
    var agent = try vt.VtState.init(allocator, 30, 7);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT");
    var vm = try vt.VtState.init(allocator, 30, 7);
    defer vm.deinit();
    var splash_renderer = splash.SplashRenderer.init(allocator);
    defer splash_renderer.deinit();
    try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox", "Alt+G", &splash_renderer);
    var found = false;
    for (0..vp.screen.?.height) |r| {
        var line: [128]u8 = undefined;
        var len: usize = 0;
        for (0..vp.screen.?.width) |c| {
            const cell = vp.screen.?.readCell(@intCast(c), @intCast(r)).?;
            if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len <= line.len) {
                @memcpy(line[len..][0..cell.char.grapheme.len], cell.char.grapheme);
                len += cell.char.grapheme.len;
            }
        }
        if (std.mem.indexOf(u8, line[0..len], "perithek \u{00B7} Starting VM...") != null) found = true;
    }
    try std.testing.expect(found);
    try std.testing.expect(!vp.screen.?.cursor_vis);
    for (0..vp.screen.?.height) |r| {
        for (0..vp.screen.?.width) |c| {
            const cell = vp.screen.?.readCell(@intCast(c), @intCast(r)).?;
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{256D}"));
        }
    }
}

test "TRM-RND-001.I1 floating VM falls back to full viewport when too small" {
    // @test(TRM-RND-001.I1#80ac2530)
    const allocator = std.testing.allocator;
    var vp = try Viewport.init(allocator, 20, 8);
    defer vp.deinit();
    const win = vp.window().?;
    var agent = try vt.VtState.init(allocator, 20, 7);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HAGENT");
    var vm = try vt.VtState.init(allocator, 20, 7);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HFULL-VM");
    try vp.drawFloatingVmFrame(win, agent, vm, "sandbox", "Alt+G");
    const cell = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("F", cell.char.grapheme);
    for (0..vp.screen.?.height) |row| {
        for (0..vp.screen.?.width) |col| {
            const c = vp.screen.?.readCell(@intCast(col), @intCast(row)).?;
            try std.testing.expect(!std.mem.eql(u8, c.char.grapheme, "\u{256D}"));
        }
    }
}

test "TRM-RND-001.TUI-THM-001 floating VM frame follows active palette border and base surface" {
    const allocator = std.testing.allocator;
    const previous = config.config.activePalette();
    defer config.config.setActivePalette(previous);
    var palette = previous;
    palette.border_vm = .{ 0x7c, 0x3a, 0xed };
    palette.surface_base = .{ 0xee, 0xf2, 0xf6 };
    palette.text_secondary = .{ 0x47, 0x55, 0x69 };
    config.config.setActivePalette(palette);

    var vp = try Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    const win = vp.window().?;
    var agent = try vt.VtState.init(allocator, 120, 39);
    defer agent.deinit();
    try agent.feed("\x1b[2J\x1b[HA");
    var vm = try vt.VtState.init(allocator, 98, 31);
    defer vm.deinit();
    try vm.feed("\x1b[2J\x1b[HVM");
    try vp.drawFloatingVmFrame(win, agent, vm, "sandbox", "Alt+G");

    const rect = floatingVmRect(120, 40);
    const corner = vp.screen.?.readCell(rect.outer_x, rect.outer_y).?;
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0x7c, 0x3a, 0xed } }, corner.style.fg);
    try std.testing.expectEqual(vaxis.Color{ .rgb = .{ 0xee, 0xf2, 0xf6 } }, corner.style.bg);
}

test "TRM-RND-001.I1 floating VM rendering OOM paths free memory" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var vp = try Viewport.init(allocator, 120, 40);
            defer vp.deinit();
            const win = vp.window().?;
            var agent = try vt.VtState.init(allocator, 120, 39);
            defer agent.deinit();
            try agent.feed("AGENT");
            var vm = try vt.VtState.init(allocator, 98, 31);
            defer vm.deinit();
            try vm.feed("VM");
            try vp.drawFloatingVmFrame(win, agent, vm, "sandbox\x1b[31m", "Alt+G");
            var splash_renderer = splash.SplashRenderer.init(allocator);
            defer splash_renderer.deinit();
            try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox\x1b[31m", "Alt+G", &splash_renderer);
            try vp.drawFloatingVmFrameWithSplash(win, agent, vm, "sandbox", "Alt+G", null);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}
