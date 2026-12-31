const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");

pub const Error = error{OutOfMemory};

const base_bg = vaxis.Color{ .rgb = .{ 0x0f, 0x13, 0x1f } };
const text_fg = vaxis.Color{ .rgb = .{ 0xe4, 0xe8, 0xf5 } };
const coral_color = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
const dark_color = vaxis.Color{ .rgb = .{ 0x18, 0x18, 0x1B } };
const white_color = vaxis.Color{ .rgb = .{ 0xFF, 0xFF, 0xFF } };

const logo_cols: u16 = 28;
const logo_rows: u16 = 12;
const logo_subrows: u16 = logo_rows * 2;
const logo_min_cols: u16 = 32;
const logo_min_rows: u16 = 16;

const Paint = enum { none, coral, dark, white };
const Pt = [2]f64;
const Poly = struct { paint: Paint, pts: []const Pt };

/// Exact polygon geometry from docs/assets/logo.svg (viewBox 0 0 256 256),
/// in SVG paint order. Later polygons cover earlier ones.
const logo_polygons = [_]Poly{
    .{ .paint = .coral, .pts = &.{
        .{ 38, 36 },  .{ 218, 36 }, .{ 240, 58 }, .{ 240, 78 },
        .{ 220, 58 }, .{ 36, 58 },  .{ 16, 78 },  .{ 16, 58 },
    } },
    .{ .paint = .dark, .pts = &.{
        .{ 40, 68 },   .{ 216, 68 }, .{ 240, 92 }, .{ 240, 164 },
        .{ 216, 188 }, .{ 40, 188 }, .{ 16, 164 }, .{ 16, 92 },
    } },
    .{ .paint = .white, .pts = &.{
        .{ 52, 90 },  .{ 78, 116 }, .{ 52, 142 }, .{ 44, 134 },
        .{ 62, 116 }, .{ 44, 98 },
    } },
    .{ .paint = .coral, .pts = &.{
        .{ 28, 164 }, .{ 228, 164 }, .{ 212, 180 }, .{ 44, 180 },
    } },
    .{ .paint = .coral, .pts = &.{
        .{ 16, 178 },  .{ 36, 198 },  .{ 220, 198 }, .{ 240, 178 },
        .{ 240, 198 }, .{ 218, 220 }, .{ 38, 220 },  .{ 16, 198 },
    } },
};

fn paintColor(paint: Paint) ?vaxis.Color {
    return switch (paint) {
        .none => null,
        .coral => coral_color,
        .dark => dark_color,
        .white => white_color,
    };
}

fn pointInPolygon(pts: []const Pt, x: f64, y: f64) bool {
    var inside = false;
    var j = pts.len - 1;
    for (pts, 0..) |pi, i| {
        const pj = pts[j];
        const intersects = ((pi[1] > y) != (pj[1] > y)) and
            (x < (pj[0] - pi[0]) * (y - pi[1]) / (pj[1] - pi[1]) + pi[0]);
        if (intersects) inside = !inside;
        j = i;
    }
    return inside;
}

fn sampleLogo(sub_col: u16, sub_row: u16) Paint {
    const min_x: f64 = 16;
    const max_x: f64 = 240;
    const min_y: f64 = 36;
    const max_y: f64 = 220;
    const x = min_x + (@as(f64, @floatFromInt(sub_col)) + 0.5) * (max_x - min_x) / @as(f64, @floatFromInt(logo_cols));
    const y = min_y + (@as(f64, @floatFromInt(sub_row)) + 0.5) * (max_y - min_y) / @as(f64, @floatFromInt(logo_subrows));
    var result: Paint = .none;
    for (logo_polygons) |poly| {
        if (pointInPolygon(poly.pts, x, y)) result = poly.paint;
    }
    return result;
}

fn drawLogo(win: vaxis.Window, left: u16, top: u16) void {
    for (0..logo_rows) |row_index| {
        const row: u16 = @intCast(row_index);
        for (0..logo_cols) |col_index| {
            const col: u16 = @intCast(col_index);
            const top_paint = sampleLogo(col, row * 2);
            const bottom_paint = sampleLogo(col, row * 2 + 1);
            if (top_paint == .none and bottom_paint == .none) continue;
            const cell_x = left + col;
            const cell_y = top + row;
            if (cell_x >= win.width or cell_y >= win.height) continue;
            const top_color = paintColor(top_paint) orelse base_bg;
            const bottom_color = paintColor(bottom_paint) orelse base_bg;
            if (top_paint == bottom_paint) {
                win.writeCell(cell_x, cell_y, .{
                    .char = .{ .grapheme = "\u{2588}", .width = 1 },
                    .style = .{ .fg = top_color, .bg = top_color },
                });
            } else if (top_paint != .none and bottom_paint != .none) {
                win.writeCell(cell_x, cell_y, .{
                    .char = .{ .grapheme = "\u{2580}", .width = 1 },
                    .style = .{ .fg = top_color, .bg = bottom_color },
                });
            } else if (top_paint != .none) {
                win.writeCell(cell_x, cell_y, .{
                    .char = .{ .grapheme = "\u{2580}", .width = 1 },
                    .style = .{ .fg = top_color, .bg = base_bg },
                });
            } else {
                win.writeCell(cell_x, cell_y, .{
                    .char = .{ .grapheme = "\u{2584}", .width = 1 },
                    .style = .{ .fg = bottom_color, .bg = base_bg },
                });
            }
        }
    }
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

fn writeText(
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

fn writeCenteredText(win: vaxis.Window, arena: std.mem.Allocator, row: u16, text: []const u8, fg: vaxis.Color) Error!void {
    if (row >= win.height or win.width == 0) return;
    const style = vaxis.Style{ .fg = fg, .bg = base_bg };
    const total = displayWidth(text);
    if (total <= win.width) {
        const start = (win.width - total) / 2;
        _ = try writeText(win, arena, start, row, text, total, style);
        return;
    }
    const body_limit: u16 = win.width - 1;
    _ = try writeText(win, arena, 0, row, text, body_limit, style);
    const ellipsis = arena.dupe(u8, "\u{2026}") catch return error.OutOfMemory;
    win.writeCell(win.width - 1, row, .{
        .char = .{ .grapheme = ellipsis, .width = 1 },
        .style = style,
    });
}

/// Startup splash renderer with a persistent frame arena retained across
/// frames (libvaxis cells borrow grapheme slices until render).
pub const SplashRenderer = struct {
    allocator: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,

    pub fn init(allocator: std.mem.Allocator) SplashRenderer {
        return .{
            .allocator = allocator,
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
    }

    pub fn deinit(self: *SplashRenderer) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn prepareBackdrop(win: vaxis.Window) void {
        win.clear();
        win.hideCursor();
        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .bg = base_bg },
        });
    }

    fn paintSplash(self: *SplashRenderer, win: vaxis.Window, label: []const u8, compact: bool) Error!void {
        const arena_alloc = self.arena.allocator();
        if (compact) {
            try writeCenteredText(win, arena_alloc, win.height / 2, label, text_fg);
            return;
        }
        const total_h: u16 = logo_rows + 2;
        const top: u16 = if (win.height > total_h) (win.height - total_h) / 2 else 0;
        const left: u16 = if (win.width > logo_cols) (win.width - logo_cols) / 2 else 0;
        drawLogo(win, left, top);
        const label_row = top + logo_rows + 1;
        if (label_row < win.height) try writeCenteredText(win, arena_alloc, label_row, label, text_fg);
    }

    /// Draw the centered startup splash screen into the viewport window
    /// (`rows 0 .. H - 2`), falling back to a compact text line when the
    /// viewport is smaller than 32 columns or 16 rows.
    /// @implements(TRM-RND-001.I7#45d2e166)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn draw(
        self: *SplashRenderer,
        win: vaxis.Window,
        agent_name: []const u8,
        sandbox_name: []const u8,
    ) Error!void {
        _ = self.arena.reset(.retain_capacity);
        return self.drawNoReset(win, agent_name, sandbox_name);
    }

    /// Draw the agent splash without resetting the renderer arena so multiple
    /// splash panes composed into one frame retain borrowed grapheme slices.
    pub fn drawNoReset(
        self: *SplashRenderer,
        win: vaxis.Window,
        agent_name: []const u8,
        sandbox_name: []const u8,
    ) Error!void {
        if (win.width == 0 or win.height == 0) return;
        prepareBackdrop(win);

        // Sanitize each untrusted field independently before formatting so an
        // unterminated escape in one field cannot swallow separators or the
        // other field's text.
        const clean_agent = security.display.sanitizeUiText(self.allocator, agent_name) catch return error.OutOfMemory;
        defer self.allocator.free(clean_agent);
        const clean_sandbox = security.display.sanitizeUiText(self.allocator, sandbox_name) catch return error.OutOfMemory;
        defer self.allocator.free(clean_sandbox);

        const arena_alloc = self.arena.allocator();
        const compact = win.width < logo_min_cols or win.height < logo_min_rows;
        if (compact) {
            const label = std.fmt.allocPrint(arena_alloc, "perithek \u{00B7} Starting {s}...", .{clean_agent}) catch return error.OutOfMemory;
            try self.paintSplash(win, label, true);
            return;
        }

        const label = std.fmt.allocPrint(arena_alloc, "Starting {s} in {s}...", .{ clean_agent, clean_sandbox }) catch return error.OutOfMemory;
        try self.paintSplash(win, label, false);
    }

    /// Draw the centered lazy-VM splash screen into the floating VM inner
    /// window, clearing automatically on the first VM PTY output byte.
    /// @implements(TRM-RND-001.I7#45d2e166)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawVm(
        self: *SplashRenderer,
        win: vaxis.Window,
        sandbox_name: []const u8,
    ) Error!void {
        _ = self.arena.reset(.retain_capacity);
        return self.drawVmNoReset(win, sandbox_name);
    }

    /// Draw the VM/split splash without resetting the renderer arena.
    pub fn drawVmNoReset(
        self: *SplashRenderer,
        win: vaxis.Window,
        sandbox_name: []const u8,
    ) Error!void {
        if (win.width == 0 or win.height == 0) return;
        prepareBackdrop(win);

        // Sanitize the untrusted sandbox field before formatting the status line.
        const clean_sandbox = security.display.sanitizeUiText(self.allocator, sandbox_name) catch return error.OutOfMemory;
        defer self.allocator.free(clean_sandbox);

        const arena_alloc = self.arena.allocator();
        const compact = win.width < logo_min_cols or win.height < logo_min_rows;
        if (compact) {
            const label = std.fmt.allocPrint(arena_alloc, "perithek \u{00B7} Starting VM...", .{}) catch return error.OutOfMemory;
            try self.paintSplash(win, label, true);
            return;
        }
        const label = std.fmt.allocPrint(arena_alloc, "Starting VM shell in {s}...", .{clean_sandbox}) catch return error.OutOfMemory;
        try self.paintSplash(win, label, false);
    }

    /// Draw the startup splash for the docked split console pane.
    /// @implements(TRM-RND-001.I7#45d2e166)
    /// @implements(SEC-DSP-001.I1#537d2660)
    pub fn drawSplit(
        self: *SplashRenderer,
        win: vaxis.Window,
        sandbox_name: []const u8,
    ) Error!void {
        _ = self.arena.reset(.retain_capacity);
        return self.drawSplitNoReset(win, sandbox_name);
    }

    /// Draw the split splash without resetting the renderer arena.
    pub fn drawSplitNoReset(
        self: *SplashRenderer,
        win: vaxis.Window,
        sandbox_name: []const u8,
    ) Error!void {
        return self.drawVmNoReset(win, sandbox_name);
    }
};

fn testWindow(screen: *vaxis.Screen) vaxis.Window {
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

fn rowContains(screen: *const vaxis.Screen, row: u16, needle: []const u8) bool {
    if (row >= screen.height) return false;
    var buf: [2048]u8 = undefined;
    var len: usize = 0;
    var col: u16 = 0;
    while (col < screen.width) : (col += 1) {
        const cell = screen.readCell(col, row) orelse continue;
        if (cell.char.grapheme.len == 0) continue;
        if (len + cell.char.grapheme.len > buf.len) break;
        @memcpy(buf[len..][0..cell.char.grapheme.len], cell.char.grapheme);
        len += cell.char.grapheme.len;
    }
    return std.mem.indexOf(u8, buf[0..len], needle) != null;
}

fn screenTextContains(screen: *const vaxis.Screen, needle: []const u8) bool {
    var row: u16 = 0;
    while (row < screen.height) : (row += 1) {
        if (rowContains(screen, row, needle)) return true;
    }
    return false;
}

fn screenTextBytes(screen: *const vaxis.Screen, buf: []u8) []const u8 {
    var len: usize = 0;
    var row: u16 = 0;
    while (row < screen.height) : (row += 1) {
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, row) orelse continue;
            if (cell.char.grapheme.len == 0) continue;
            if (len + cell.char.grapheme.len > buf.len) return buf[0..len];
            @memcpy(buf[len..][0..cell.char.grapheme.len], cell.char.grapheme);
            len += cell.char.grapheme.len;
        }
    }
    return buf[0..len];
}

test "TRM-RND-001.I7 splash rasterizes logo.svg colors into half-blocks with centered status label" {
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var renderer = SplashRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{
        .rows = 39,
        .cols = 120,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer screen.deinit(allocator);
    screen.cursor_vis = true;
    try renderer.draw(testWindow(&screen), "claude", "claude-demo");

    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    const dark = vaxis.Color{ .rgb = .{ 0x18, 0x18, 0x1B } };
    const white = vaxis.Color{ .rgb = .{ 0xFF, 0xFF, 0xFF } };
    var found_coral: usize = 0;
    var found_dark: usize = 0;
    var found_white: usize = 0;
    var found_glyphs: usize = 0;
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            const is_block = std.mem.eql(u8, cell.char.grapheme, "\u{2580}") or
                std.mem.eql(u8, cell.char.grapheme, "\u{2584}") or
                std.mem.eql(u8, cell.char.grapheme, "\u{2588}");
            if (!is_block) continue;
            found_glyphs += 1;
            if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) found_coral += 1;
            if (cell.style.fg.eql(dark) or cell.style.bg.eql(dark)) found_dark += 1;
            if (cell.style.fg.eql(white) or cell.style.bg.eql(white)) found_white += 1;
        }
    }
    try std.testing.expect(found_glyphs >= 100);
    try std.testing.expect(found_coral >= 20);
    try std.testing.expect(found_dark >= 50);
    try std.testing.expect(found_white >= 3);
    try std.testing.expect(screenTextContains(&screen, "Starting claude in claude-demo..."));

    // Logo is centered inside the viewport; no block glyph touches top/bottom edges
    // and the cursor is hidden on the splash screen.
    try std.testing.expect(!screen.cursor_vis);
    const bottom_row = screen.height - 1;
    for ([_]u16{ 0, bottom_row }) |edge_row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), edge_row).?;
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2580}"));
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2584}"));
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2588}"));
        }
    }
}

test "TRM-RND-001.I7 compact splash fallback renders text only on small viewports" {
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var renderer = SplashRenderer.init(allocator);
    defer renderer.deinit();
    const dims = [_]struct { cols: u16, rows: u16 }{
        .{ .cols = 31, .rows = 20 },
        .{ .cols = 80, .rows = 15 },
    };
    for (dims) |d| {
        var screen = try vaxis.Screen.init(allocator, .{
            .rows = d.rows,
            .cols = d.cols,
            .x_pixel = 0,
            .y_pixel = 0,
        });
        defer screen.deinit(allocator);
        try renderer.draw(testWindow(&screen), "opencode", "demo");
        try std.testing.expect(screenTextContains(&screen, "perithek \u{00B7} Starting opencode..."));
        for (0..screen.height) |row| {
            for (0..screen.width) |col| {
                const cell = screen.readCell(@intCast(col), @intCast(row)).?;
                try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2580}"));
                try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2584}"));
                try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2588}"));
            }
        }
    }
}

test "TRM-RND-001.I7 SEC-DSP-001.I1 SEC-DSP-001.E1 splash sanitizes fields independently before formatting" {
    // @test(TRM-RND-001.I7#45d2e166)
    // @test(SEC-DSP-001.I1#537d2660)
    // @test(SEC-DSP-001.E1#827c213d)
    const allocator = std.testing.allocator;
    var renderer = SplashRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{
        .rows = 39,
        .cols = 120,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer screen.deinit(allocator);
    const agent = "claude\x1b]0;HIDDEN_AGENT\n\r\x7f";
    const sandbox = "demo\xff\x1b]0;HIDDEN_SBX\x07\u{202E}\xC2\x9B31m";
    try renderer.draw(testWindow(&screen), agent, sandbox);

    var buf: [8192]u8 = undefined;
    const all = screenTextBytes(&screen, &buf);
    try std.testing.expect(std.mem.indexOf(u8, all, "Starting claude in demo") != null);
    try std.testing.expect(std.mem.indexOf(u8, all, "...") != null);
    try std.testing.expect(std.mem.indexOf(u8, all, "HIDDEN_AGENT") == null);
    try std.testing.expect(std.mem.indexOf(u8, all, "HIDDEN_SBX") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, all, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, all, 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, all, "\xC2\x9B") == null);
    try std.testing.expect(std.mem.indexOf(u8, all, "\u{FFFD}") != null);

    // Compact fallback is also sanitized.
    var small = try vaxis.Screen.init(allocator, .{
        .rows = 12,
        .cols = 30,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer small.deinit(allocator);
    try renderer.draw(testWindow(&small), "claude\x1b]0;HIDDEN\x07", sandbox);
    const small_text = screenTextBytes(&small, &buf);
    try std.testing.expect(std.mem.indexOf(u8, small_text, "perithek \u{00B7} Starting claude...") != null);
    try std.testing.expect(std.mem.indexOf(u8, small_text, "HIDDEN") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, small_text, 0x1b) == null);
}

test "TRM-RND-001.I7 splash OOM paths free arena and allocations" {
    // @test(TRM-RND-001.I7#45d2e166)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var renderer = SplashRenderer.init(allocator);
            defer renderer.deinit();
            var screen = try vaxis.Screen.init(allocator, .{
                .rows = 23,
                .cols = 80,
                .x_pixel = 0,
                .y_pixel = 0,
            });
            defer screen.deinit(allocator);
            try renderer.draw(testWindow(&screen), "claude\x1b[31m", "demo\x1b]0;x\x07");
            try renderer.draw(testWindow(&screen), "claude", "demo");
            try renderer.drawVm(testWindow(&screen), "demo\x1b]0;x\x07");
            try renderer.drawVm(testWindow(&screen), "demo");
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "TRM-RND-001.I7 drawVm renders logo, sanitized VM status and compact fallback" {
    // @test(TRM-RND-001.I7#45d2e166)
    // @test(SEC-DSP-001.I1#537d2660)
    const allocator = std.testing.allocator;
    var renderer = SplashRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{
        .rows = 31,
        .cols = 98,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer screen.deinit(allocator);
    screen.cursor_vis = true;
    try renderer.drawVm(testWindow(&screen), "demo\x1b]0;HIDDEN_VM\x07\u{202E}");

    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    const dark = vaxis.Color{ .rgb = .{ 0x18, 0x18, 0x1B } };
    const white = vaxis.Color{ .rgb = .{ 0xFF, 0xFF, 0xFF } };
    var found_coral: usize = 0;
    var found_dark: usize = 0;
    var found_white: usize = 0;
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            const is_block = std.mem.eql(u8, cell.char.grapheme, "\u{2580}") or
                std.mem.eql(u8, cell.char.grapheme, "\u{2584}") or
                std.mem.eql(u8, cell.char.grapheme, "\u{2588}");
            if (!is_block) continue;
            if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) found_coral += 1;
            if (cell.style.fg.eql(dark) or cell.style.bg.eql(dark)) found_dark += 1;
            if (cell.style.fg.eql(white) or cell.style.bg.eql(white)) found_white += 1;
        }
    }
    try std.testing.expect(found_coral >= 20);
    try std.testing.expect(found_dark >= 50);
    try std.testing.expect(found_white >= 3);
    try std.testing.expect(screenTextContains(&screen, "Starting VM shell in demo..."));
    try std.testing.expect(!screen.cursor_vis);
    var buf: [8192]u8 = undefined;
    const all = screenTextBytes(&screen, &buf);
    try std.testing.expect(std.mem.indexOf(u8, all, "HIDDEN_VM") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, all, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, all, 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, all, "\u{202E}") == null);

    // Compact fallback for panes smaller than 32x16.
    var small = try vaxis.Screen.init(allocator, .{
        .rows = 15,
        .cols = 31,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer small.deinit(allocator);
    try renderer.drawVm(testWindow(&small), "demo\xff\x1b]0;HIDDEN\x07");
    try std.testing.expect(screenTextContains(&small, "perithek \u{00B7} Starting VM..."));
    const small_text = screenTextBytes(&small, &buf);
    try std.testing.expect(std.mem.indexOf(u8, small_text, "HIDDEN") == null);
    for (0..small.height) |row| {
        for (0..small.width) |col| {
            const cell = small.readCell(@intCast(col), @intCast(row)).?;
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2580}"));
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2584}"));
            try std.testing.expect(!std.mem.eql(u8, cell.char.grapheme, "\u{2588}"));
        }
    }
}

test "TRM-RND-001.I7 drawSplit renders split splash with sanitized VM status and compact fallback" {
    // @test(TRM-RND-001.I7#45d2e166)
    // @test(SEC-DSP-001.I1#537d2660)
    const allocator = std.testing.allocator;
    var renderer = SplashRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{
        .rows = 13,
        .cols = 120,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer screen.deinit(allocator);
    screen.cursor_vis = true;
    try renderer.drawSplit(testWindow(&screen), "demo\x1b]0;HIDDEN_SPLIT\x07\u{202E}");

    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    var saw_coral = false;
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            if (std.mem.eql(u8, cell.char.grapheme, "\u{2580}") or
                std.mem.eql(u8, cell.char.grapheme, "\u{2584}") or
                std.mem.eql(u8, cell.char.grapheme, "\u{2588}"))
            {
                if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) saw_coral = true;
            }
        }
    }
    // 120x13 is compact because rows < 16; must render fallback text only.
    try std.testing.expect(!saw_coral);
    try std.testing.expect(screenTextContains(&screen, "perithek \u{00B7} Starting VM..."));
    try std.testing.expect(!screen.cursor_vis);
    var buf: [4096]u8 = undefined;
    const all = screenTextBytes(&screen, &buf);
    try std.testing.expect(std.mem.indexOf(u8, all, "HIDDEN_SPLIT") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, all, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, all, 0x07) == null);

    var large = try vaxis.Screen.init(allocator, .{
        .rows = 24,
        .cols = 80,
        .x_pixel = 0,
        .y_pixel = 0,
    });
    defer large.deinit(allocator);
    try renderer.drawSplit(testWindow(&large), "demo");
    try std.testing.expect(screenTextContains(&large, "Starting VM shell in demo..."));
}
