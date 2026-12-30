const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const tokens = @import("tokens.zig");
const focus = @import("focus.zig");

/// 24-bit truecolor RGB token alias.
pub const Rgb = tokens.Rgb;
/// Error set for status bar row rendering.
pub const Error = error{OutOfMemory};

/// Minimum terminal width for the full standard status bar layout.
pub const min_standard_width: u16 = 80;

/// Live status bar data rendered into the bottom host row (`TUI-BAR-001`).
pub const StatusBarState = struct {
    focus: focus.Focus = .agent,
    sandbox_name: []const u8 = "",
    agent_name: []const u8 = "",
    template_name: ?[]const u8 = null,
    offline: bool = false,
    open_approvals: u32 = 0,
    unread_count: u32 = 0,
    host_shortcut: config.shortcut.Chord = config.config.default_host_shortcut,
    guest_shortcut: config.shortcut.Chord = config.config.default_guest_shortcut,
};

/// One rendered status bar cell holding a UTF-8 grapheme up to four bytes.
pub const Cell = struct {
    bytes: [4]u8 = .{ ' ', 0, 0, 0 },
    len: u8 = 1,
    fg: Rgb = tokens.text_primary,
    bg: Rgb = tokens.bar_bg,
    bold: bool = false,

    /// Slice view of the cell's UTF-8 grapheme.
    pub fn text(self: *const Cell) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// Caller-owned rendered status bar row buffer.
pub const Row = struct {
    cells: []Cell,
    width: u16,

    /// Release the row buffer.
    pub fn deinit(self: *Row, allocator: std.mem.Allocator) void {
        allocator.free(self.cells);
        self.* = undefined;
    }

    /// Read a cell by zero-based column, or null when out of bounds.
    pub fn at(self: *const Row, col: u16) ?Cell {
        if (col >= self.width) return null;
        return self.cells[col];
    }

    /// Extract rendered UTF-8 text into `dest` (truncated to `dest.len` bytes).
    pub fn rowText(self: *const Row, dest: []u8) []const u8 {
        var used: usize = 0;
        for (self.cells) |cell| {
            const bytes = cell.bytes[0..cell.len];
            if (used + bytes.len > dest.len) break;
            @memcpy(dest[used..][0..bytes.len], bytes);
            used += bytes.len;
        }
        return dest[0..used];
    }
};

const badge_width: usize = 9;
const ellipsis = "…";
const separator = " │ ";
const hint_separator = " · ";

const Seg = struct {
    text: []const u8,
    fg: Rgb,
    bg: Rgb = tokens.bar_bg,
    bold: bool = false,
};

const BadgeStyle = struct { fg: Rgb, bg: Rgb };

fn badgeLabel(mode: focus.Focus) []const u8 {
    return switch (mode) {
        .agent => "AGENT",
        .vm => "VM",
        .menu => "MENU",
        .dialog => "DIALOG",
    };
}

fn badgeStyle(mode: focus.Focus) BadgeStyle {
    return switch (mode) {
        .agent => .{ .fg = tokens.agent_badge_fg, .bg = tokens.agent_badge_bg },
        .vm => .{ .fg = tokens.vm_badge_fg, .bg = tokens.vm_badge_bg },
        .menu => .{ .fg = tokens.menu_badge_fg, .bg = tokens.menu_badge_bg },
        .dialog => .{ .fg = tokens.dialog_badge_fg, .bg = tokens.dialog_badge_bg },
    };
}

fn buildBadge(mode: focus.Focus, buf: *[badge_width]u8) []const u8 {
    const label = badgeLabel(mode);
    buf.* = @splat(' ');
    buf[0] = '[';
    buf[badge_width - 1] = ']';
    const field = badge_width - 2;
    const left_pad = if (label.len < field) (field - label.len) / 2 else 0;
    const n = @min(label.len, field);
    @memcpy(buf[1 + left_pad ..][0..n], label[0..n]);
    return buf[0..badge_width];
}

fn nextCodepoint(text: []const u8, index: *usize) []const u8 {
    if (index.* >= text.len) return text[0..0];
    const len = std.unicode.utf8ByteSequenceLength(text[index.*]) catch 1;
    const take = @min(len, text.len - index.*);
    const out = text[index.*..][0..take];
    index.* += take;
    return out;
}

fn countCells(text: []const u8) usize {
    var i: usize = 0;
    var n: usize = 0;
    while (i < text.len) : (n += 1) {
        _ = nextCodepoint(text, &i);
    }
    return n;
}

fn setCell(cells: []Cell, col: usize, bytes: []const u8, fg: Rgb, bg: Rgb, bold: bool) void {
    if (col >= cells.len) return;
    const n = @min(bytes.len, 4);
    if (n == 0) return;
    var cell = Cell{ .fg = fg, .bg = bg, .bold = bold, .len = @intCast(n) };
    @memcpy(cell.bytes[0..n], bytes[0..n]);
    cells[col] = cell;
}

fn drawText(cells: []Cell, col: *usize, text: []const u8, fg: Rgb, bg: Rgb, bold: bool, max_cells: usize) usize {
    var i: usize = 0;
    var written: usize = 0;
    while (i < text.len and written < max_cells and col.* < cells.len) {
        const cp = nextCodepoint(text, &i);
        setCell(cells, col.*, cp, fg, bg, bold);
        col.* += 1;
        written += 1;
    }
    return written;
}

fn drawTextTruncated(
    cells: []Cell,
    col: *usize,
    text: []const u8,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    max_cells: usize,
) void {
    if (max_cells == 0 or col.* >= cells.len) return;
    const budget = @min(max_cells, cells.len - col.*);
    const total = countCells(text);
    if (total <= budget) {
        _ = drawText(cells, col, text, fg, bg, bold, budget);
        return;
    }
    if (budget <= 1) {
        setCell(cells, col.*, ellipsis, fg, bg, bold);
        col.* += 1;
        return;
    }
    _ = drawText(cells, col, text, fg, bg, bold, budget - 1);
    if (col.* < cells.len) {
        setCell(cells, col.*, ellipsis, fg, bg, bold);
        col.* += 1;
    }
}

fn segsWidth(segs: []const Seg) usize {
    if (segs.len == 0) return 0;
    var total: usize = 0;
    for (segs) |seg| total += countCells(seg.text);
    total += (segs.len - 1) * countCells(separator);
    return total;
}

fn drawSegsAt(cells: []Cell, start: usize, segs: []const Seg) void {
    var col = start;
    for (segs, 0..) |seg, idx| {
        if (idx > 0) {
            _ = drawText(cells, &col, separator, tokens.text_secondary, tokens.bar_bg, false, countCells(separator));
        }
        _ = drawText(cells, &col, seg.text, seg.fg, seg.bg, seg.bold, countCells(seg.text));
    }
}

fn drawSegsClipped(cells: []Cell, start: usize, segs: []const Seg) void {
    var col = start;
    for (segs, 0..) |seg, idx| {
        if (col >= cells.len) break;
        if (idx > 0) {
            _ = drawText(cells, &col, separator, tokens.text_secondary, tokens.bar_bg, false, countCells(separator));
        }
        if (col >= cells.len) break;
        _ = drawText(cells, &col, seg.text, seg.fg, seg.bg, seg.bold, cells.len - col);
    }
}

fn guestTargetLabel(mode: focus.Focus) []const u8 {
    return if (mode == .vm) "agent" else "vm";
}

fn drawBadge(cells: []Cell, mode: focus.Focus) void {
    var badge_buf: [badge_width]u8 = undefined;
    const badge_text = buildBadge(mode, &badge_buf);
    const style = badgeStyle(mode);
    var col: usize = 0;
    _ = drawText(cells, &col, badge_text, style.fg, style.bg, true, @min(cells.len, badge_width));
}

fn renderStandard(
    cells: []Cell,
    state: *const StatusBarState,
    sbx: []const u8,
    agent: []const u8,
    tpl: ?[]const u8,
    apr: []const u8,
    unread: []const u8,
    hints: []const u8,
) void {
    drawBadge(cells, state.focus);

    const unread_seg = Seg{ .text = unread, .fg = tokens.danger_color, .bold = true };
    const apr_seg = Seg{ .text = apr, .fg = tokens.warning_color, .bold = true };
    const offline_seg = Seg{ .text = "OFFLINE", .fg = tokens.danger_color, .bg = tokens.danger_bg, .bold = true };
    const hints_seg = Seg{ .text = hints, .fg = tokens.text_secondary };

    var right: [4]Seg = undefined;
    var rc: usize = 0;
    if (state.offline) {
        right[rc] = offline_seg;
        rc += 1;
    }
    right[rc] = apr_seg;
    rc += 1;
    right[rc] = unread_seg;
    rc += 1;
    right[rc] = hints_seg;
    rc += 1;
    const right_segs = right[0..rc];
    const right_width = segsWidth(right_segs);

    const width = cells.len;
    if (width > 10 and right_width < width and width - right_width > 10) {
        const right_start = width - right_width;
        const avail = right_start - 10;
        const budget = if (avail > 1) avail - 1 else avail;

        const agent_w = countCells(agent);
        const tpl_w: usize = if (tpl) |t| countCells(t) else 0;
        const sep_w = countCells(separator);
        const tail_full = sep_w + agent_w + (if (tpl != null) sep_w + tpl_w else 0);

        var col: usize = 10;
        if (budget >= tail_full + 1) {
            const sandbox_budget = budget - tail_full;
            drawTextTruncated(cells, &col, sbx, tokens.text_primary, tokens.bar_bg, true, sandbox_budget);
            _ = drawText(cells, &col, separator, tokens.text_secondary, tokens.bar_bg, false, sep_w);
            _ = drawText(cells, &col, agent, tokens.text_primary, tokens.bar_bg, false, countCells(agent));
            if (tpl) |t| {
                _ = drawText(cells, &col, separator, tokens.text_secondary, tokens.bar_bg, false, sep_w);
                _ = drawText(cells, &col, t, tokens.text_secondary, tokens.bar_bg, false, countCells(t));
            }
        } else {
            const tail_no_tpl = sep_w + agent_w;
            if (tpl == null and budget >= tail_no_tpl + 1) {
                const sandbox_budget = budget - tail_no_tpl;
                drawTextTruncated(cells, &col, sbx, tokens.text_primary, tokens.bar_bg, true, sandbox_budget);
                _ = drawText(cells, &col, separator, tokens.text_secondary, tokens.bar_bg, false, sep_w);
                _ = drawText(cells, &col, agent, tokens.text_primary, tokens.bar_bg, false, countCells(agent));
            } else if (tpl != null and budget >= tail_no_tpl + 1) {
                const sandbox_budget = budget - tail_no_tpl;
                drawTextTruncated(cells, &col, sbx, tokens.text_primary, tokens.bar_bg, true, sandbox_budget);
                _ = drawText(cells, &col, separator, tokens.text_secondary, tokens.bar_bg, false, sep_w);
                _ = drawText(cells, &col, agent, tokens.text_primary, tokens.bar_bg, false, countCells(agent));
            } else if (budget > 0) {
                drawTextTruncated(cells, &col, sbx, tokens.text_primary, tokens.bar_bg, true, budget);
            }
        }
        drawSegsAt(cells, right_start, right_segs);
    } else if (width > 10) {
        drawSegsClipped(cells, 10, right_segs);
    }
}

fn renderNarrow(
    cells: []Cell,
    state: *const StatusBarState,
    sbx: []const u8,
    apr: []const u8,
    unread_short: []const u8,
) void {
    drawBadge(cells, state.focus);
    const offline_seg = Seg{ .text = "OFFLINE", .fg = tokens.danger_color, .bg = tokens.danger_bg, .bold = true };
    const apr_seg = Seg{ .text = apr, .fg = tokens.warning_color, .bold = true };
    const unread_seg = Seg{ .text = unread_short, .fg = tokens.danger_color, .bold = true };

    var right: [3]Seg = undefined;
    var rc: usize = 0;
    if (state.offline) {
        right[rc] = offline_seg;
        rc += 1;
    }
    right[rc] = apr_seg;
    rc += 1;
    right[rc] = unread_seg;
    rc += 1;
    const right_segs = right[0..rc];
    const right_width = segsWidth(right_segs);
    const width = cells.len;

    if (width >= 10 + right_width) {
        const right_start = width - right_width;
        const avail = right_start - 10;
        const text_avail = if (avail > 1) avail - 1 else avail;
        var col: usize = 10;
        if (text_avail > 0) {
            drawTextTruncated(cells, &col, sbx, tokens.text_primary, tokens.bar_bg, true, text_avail);
        }
        drawSegsAt(cells, right_start, right_segs);
    } else if (width > 10) {
        drawSegsClipped(cells, 10, right_segs);
    }
}

/// Render one sanitized, truecolor status bar row of exact width `width`.
/// @implements(TUI-BAR-001#e6c5ac37)
/// @implements(TUI-BAR-001.I1#58e6563a)
/// @implements(TUI-BAR-001.I2#1d411c0a)
/// @implements(TUI-BAR-001.I3#91f3e156)
/// @implements(TUI-BAR-001.I4#42ff08dd)
/// @implements(TUI-BAR-001.S1#68b98bfe)
/// @implements(TUI-BAR-001.S2#ae4afd0f)
/// @implements(TUI-BAR-001.E1#bc606f97)
pub fn renderRow(allocator: std.mem.Allocator, state: *const StatusBarState, width: u16) Error!Row {
    const cells = allocator.alloc(Cell, width) catch return error.OutOfMemory;
    errdefer allocator.free(cells);
    for (cells) |*cell| cell.* = .{};

    const sbx = security.display.sanitizeUiText(allocator, state.sandbox_name) catch return error.OutOfMemory;
    defer allocator.free(sbx);
    const agent = security.display.sanitizeUiText(allocator, state.agent_name) catch return error.OutOfMemory;
    defer allocator.free(agent);

    var tpl_buf: ?[]u8 = null;
    defer if (tpl_buf) |t| allocator.free(t);
    if (state.template_name) |raw_tpl| {
        const clean_tpl = security.display.sanitizeUiText(allocator, raw_tpl) catch return error.OutOfMemory;
        defer allocator.free(clean_tpl);
        tpl_buf = std.fmt.allocPrint(allocator, "tpl:{s}", .{clean_tpl}) catch return error.OutOfMemory;
    }

    var host_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
    const host_canon = state.host_shortcut.canonical(&host_buf);
    const host_clean = security.display.sanitizeUiText(allocator, host_canon) catch return error.OutOfMemory;
    defer allocator.free(host_clean);
    var guest_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
    const guest_canon = state.guest_shortcut.canonical(&guest_buf);
    const guest_clean = security.display.sanitizeUiText(allocator, guest_canon) catch return error.OutOfMemory;
    defer allocator.free(guest_clean);

    // Exact "host menu · guest <target>" layout from layout-and-tokens.md §3.
    var hint_buf: [192]u8 = undefined;
    const final_hints = std.fmt.bufPrint(
        &hint_buf,
        "{s} menu{s}{s} {s}",
        .{ host_clean, hint_separator, guest_clean, guestTargetLabel(state.focus) },
    ) catch "";

    var apr_buf: [64]u8 = undefined;
    const apr = std.fmt.bufPrint(&apr_buf, "▲ {d} apr", .{state.open_approvals}) catch "";
    var unread_buf: [64]u8 = undefined;
    const unread_full = std.fmt.bufPrint(&unread_buf, "✕ {d} unread", .{state.unread_count}) catch "";
    var unread_short_buf: [64]u8 = undefined;
    const unread_short = std.fmt.bufPrint(&unread_short_buf, "✕ {d}", .{state.unread_count}) catch "";

    if (width >= min_standard_width) {
        renderStandard(cells, state, sbx, agent, tpl_buf, apr, unread_full, final_hints);
    } else {
        renderNarrow(cells, state, sbx, apr, unread_short);
    }

    return .{ .cells = cells, .width = width };
}

const ascii_graphemes: [95][1]u8 = blk: {
    var table: [95][1]u8 = undefined;
    for (0..95) |i| table[i][0] = @intCast(32 + i);
    break :blk table;
};

fn staticGrapheme(text: []const u8) []const u8 {
    if (text.len == 1) {
        const b = text[0];
        if (b >= 32 and b < 127) return ascii_graphemes[b - 32][0..];
        return "?";
    }
    const known = [_][]const u8{ "…", "│", "▲", "✕", "·" };
    for (known) |glyph| {
        if (std.mem.eql(u8, text, glyph)) return glyph;
    }
    return "?";
}

/// Draw the status bar into the bottom row (`H - 1`) of `win`.
/// @implements(TUI-BAR-001.I1#58e6563a)
/// @implements(TUI-BAR-001.I4#42ff08dd)
pub fn drawIntoWindow(allocator: std.mem.Allocator, win: vaxis.Window, state: *const StatusBarState) Error!void {
    if (win.height == 0 or win.width == 0) return;
    var row = try renderRow(allocator, state, win.width);
    defer row.deinit(allocator);
    const child = win.child(.{
        .x_off = 0,
        .y_off = win.height - 1,
        .width = win.width,
        .height = 1,
    });
    var col: u16 = 0;
    while (col < row.width and col < child.width) : (col += 1) {
        const cell = row.cells[col];
        const bytes = cell.text();
        if (bytes.len == 0) continue;
        child.writeCell(col, 0, .{
            .char = .{ .grapheme = staticGrapheme(bytes), .width = 1 },
            .style = .{
                .fg = cell.fg.toVaxis(),
                .bg = cell.bg.toVaxis(),
                .bold = cell.bold,
            },
        });
    }
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

fn expectSafeDisplay(text: []const u8) !void {
    try expect(std.unicode.utf8ValidateSlice(text));
    try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    try expect(std.mem.indexOfScalar(u8, text, '\n') == null);
    try expect(std.mem.indexOfScalar(u8, text, '\r') == null);
    try expect(std.mem.indexOf(u8, text, "hijack") == null);
    var it = std.unicode.Utf8View.initUnchecked(text).iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp <= 0x1F or cp == 0x7F) return error.UnsafeDisplay;
        if (cp >= 0x80 and cp <= 0x9F) return error.UnsafeDisplay;
        if (cp >= 0x202A and cp <= 0x202E) return error.UnsafeDisplay;
        if (cp >= 0x2066 and cp <= 0x2069) return error.UnsafeDisplay;
    }
}

test "TUI-BAR-001.I1 status bar draws into bottom row H-1 of a vaxis window" {
    // @test(TUI-BAR-001.I1#58e6563a)
    const allocator = std.testing.allocator;
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const root_win = vaxis.Window{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = screen.width,
        .height = screen.height,
        .screen = &screen,
    };
    const state = StatusBarState{ .focus = .agent, .sandbox_name = "claude-demo", .agent_name = "claude" };
    try drawIntoWindow(allocator, root_win, &state);

    const bottom = screen.readCell(0, 23).?;
    try std.testing.expectEqualStrings("[", bottom.char.grapheme);
    try expectEqual(vaxis.Color{ .rgb = .{ 0x38, 0xbd, 0xf8 } }, bottom.style.bg);
    const above = screen.readCell(0, 22).?;
    try expectEqual(vaxis.Color.default, above.style.bg);
    const trailing = screen.readCell(79, 23).?;
    try expectEqual(vaxis.Color{ .rgb = .{ 0x1a, 0x1f, 0x2e } }, trailing.style.bg);
    for (9..80) |col| {
        const cell = screen.readCell(@intCast(col), 23).?;
        try expectEqual(vaxis.Color{ .rgb = .{ 0x1a, 0x1f, 0x2e } }, cell.style.bg);
    }
}

test "TUI-BAR-001.I2 badges are explicit with distinct dedicated truecolor tokens" {
    // @test(TUI-BAR-001.I2#1d411c0a)
    const allocator = std.testing.allocator;
    const Case = struct { mode: focus.Focus, label: []const u8, fg: Rgb, bg: Rgb };
    const cases = [_]Case{
        .{ .mode = .agent, .label = "AGENT", .fg = tokens.agent_badge_fg, .bg = tokens.agent_badge_bg },
        .{ .mode = .vm, .label = "VM", .fg = tokens.vm_badge_fg, .bg = tokens.vm_badge_bg },
        .{ .mode = .menu, .label = "MENU", .fg = tokens.menu_badge_fg, .bg = tokens.menu_badge_bg },
        .{ .mode = .dialog, .label = "DIALOG", .fg = tokens.dialog_badge_fg, .bg = tokens.dialog_badge_bg },
    };
    var backgrounds: [4]Rgb = undefined;
    for (cases, 0..) |case, idx| {
        const state = StatusBarState{ .focus = case.mode, .sandbox_name = "claude-demo", .agent_name = "claude" };
        var row = try renderRow(allocator, &state, 80);
        defer row.deinit(allocator);
        var buf: [512]u8 = undefined;
        const text = row.rowText(&buf);
        try expect(std.mem.indexOf(u8, text, case.label) != null);
        try expect(std.mem.startsWith(u8, text, "["));
        try expect(std.mem.indexOf(u8, text[0..9], case.label) != null);
        const cell = row.at(1).?;
        try expect(cell.fg.eql(case.fg));
        try expect(cell.bg.eql(case.bg));
        try expect(cell.bold);
        backgrounds[idx] = cell.bg;
        for (0..idx) |prev| {
            try expect(!backgrounds[prev].eql(backgrounds[idx]));
        }
    }
}

test "TUI-BAR-001.I3 standard layout shows sanitized labels, template, counters, offline and dynamic shortcuts" {
    // @test(TUI-BAR-001.I3#91f3e156)
    const allocator = std.testing.allocator;
    var state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "claude\x1b[31m-demo\x07\xe2\x80\xae",
        .agent_name = "claude\x1b]2;hijack\x07",
        .template_name = "zig.yaml",
        .offline = true,
        .open_approvals = 2,
        .unread_count = 5,
    };
    var row = try renderRow(allocator, &state, 100);
    defer row.deinit(allocator);
    var buf: [1024]u8 = undefined;
    const text = row.rowText(&buf);
    try expectSafeDisplay(text);
    try expect(std.mem.indexOf(u8, text, "[ AGENT ]") != null);
    try expect(std.mem.indexOf(u8, text, "claude-demo") != null);
    try expect(std.mem.indexOf(u8, text, "claude") != null);
    try expect(std.mem.indexOf(u8, text, "tpl:zig.yaml") != null);
    try expect(std.mem.indexOf(u8, text, "OFFLINE") != null);
    try expect(std.mem.indexOf(u8, text, "▲ 2 apr") != null);
    try expect(std.mem.indexOf(u8, text, "✕ 5 unread") != null);
    try expect(std.mem.indexOf(u8, text, "Alt+H menu · Alt+G vm") != null);

    // Configured shortcuts are rendered dynamically and VM focus flips the guest label.
    state.focus = .vm;
    state.offline = false;
    state.host_shortcut = try config.shortcut.Chord.parse("Ctrl+Space");
    state.guest_shortcut = try config.shortcut.Chord.parse("Alt+V");
    var row2 = try renderRow(allocator, &state, 110);
    defer row2.deinit(allocator);
    var buf2: [1024]u8 = undefined;
    const text2 = row2.rowText(&buf2);
    try expectSafeDisplay(text2);
    try expect(std.mem.indexOf(u8, text2, "Ctrl+Space menu · Alt+V agent") != null);
    try expect(std.mem.indexOf(u8, text2, "OFFLINE") == null);
}

test "TUI-BAR-001.S1 S2 agent and VM scenario badges, counts and colors" {
    // @test(TUI-BAR-001.S1#68b98bfe)
    // @test(TUI-BAR-001.S2#ae4afd0f)
    const allocator = std.testing.allocator;
    var state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "claude-demo",
        .agent_name = "claude",
        .open_approvals = 2,
        .unread_count = 5,
    };
    var row = try renderRow(allocator, &state, 80);
    defer row.deinit(allocator);
    var buf: [1024]u8 = undefined;
    const text = row.rowText(&buf);
    try expect(std.mem.indexOf(u8, text, "[ AGENT ]") != null);
    try expect(std.mem.indexOf(u8, text, "claude-demo") != null);
    try expect(std.mem.indexOf(u8, text, "claude") != null);
    try expect(std.mem.indexOf(u8, text, "▲ 2 apr") != null);
    try expect(std.mem.indexOf(u8, text, "✕ 5 unread") != null);
    try expect(row.at(2).?.bg.eql(tokens.agent_badge_bg));

    state.focus = .vm;
    var row2 = try renderRow(allocator, &state, 80);
    defer row2.deinit(allocator);
    var buf2: [1024]u8 = undefined;
    const text2 = row2.rowText(&buf2);
    try expect(std.mem.indexOf(u8, text2, "[  VM   ]") != null);
    try expect(row2.at(2).?.bg.eql(tokens.vm_badge_bg));
    try expect(std.mem.indexOf(u8, text2, "Alt+G agent") != null);
}

test "TUI-BAR-001.E1 narrow layout keeps priority segments, hides secondary and truncates with ellipsis" {
    // @test(TUI-BAR-001.E1#bc606f97)
    const allocator = std.testing.allocator;
    const state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "claude-demo-very-long-sandbox-name",
        .agent_name = "opencode",
        .template_name = "zig.yaml",
        .offline = true,
        .open_approvals = 2,
        .unread_count = 5,
    };
    var row = try renderRow(allocator, &state, 55);
    defer row.deinit(allocator);
    try expectEqual(@as(u16, 55), row.width);
    var buf: [512]u8 = undefined;
    const text = row.rowText(&buf);
    try expectSafeDisplay(text);
    try expect(std.mem.indexOf(u8, text, "AGENT") != null);
    try expect(std.mem.indexOf(u8, text, "OFFLINE") != null);
    try expect(std.mem.indexOf(u8, text, "▲ 2 apr") != null);
    try expect(std.mem.indexOf(u8, text, "✕ 5") != null);
    try expect(std.mem.indexOf(u8, text, "…") != null);
    try expect(std.mem.indexOf(u8, text, "opencode") == null);
    try expect(std.mem.indexOf(u8, text, "tpl:") == null);
    try expect(std.mem.indexOf(u8, text, "Alt+") == null);
    try expect(std.mem.indexOf(u8, text, "unread") == null);
}

test "TUI-BAR-001.I4 SEC-DSP-001 sentinel sequences are stripped from rendered status text" {
    // @test(TUI-BAR-001.I4#42ff08dd)
    const allocator = std.testing.allocator;
    const state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "safe\x1b]2;HIDDEN-TITLE\x07end\x1b[31m\xc2\x9b31m",
        .agent_name = "agent\x1bPdcs\x1b\\ok",
        .template_name = "tpl\x1b]2;X\xc2\x9c.yaml",
    };
    var row = try renderRow(allocator, &state, 100);
    defer row.deinit(allocator);
    var buf: [1024]u8 = undefined;
    const text = row.rowText(&buf);
    try expectSafeDisplay(text);
    try expect(std.mem.indexOf(u8, text, "HIDDEN-TITLE") == null);
    try expect(std.mem.indexOf(u8, text, "safeend") != null);
    try expect(std.mem.indexOf(u8, text, "agentok") != null);
    try expect(std.mem.indexOf(u8, text, "tpl.yaml") != null);
}

test "TUI-BAR-001.I4 property: all widths 1..200 and adversarial strings render safely with zero overflow" {
    // @test(TUI-BAR-001.I4#42ff08dd)
    // @test(TUI-BAR-001.I3#91f3e156)
    // @test(TUI-BAR-001.E1#bc606f97)
    const testutil = @import("testutil");
    const Runner = struct {
        const modes = [_]focus.Focus{ .agent, .vm, .menu, .dialog };
        const chords = [_]config.shortcut.Chord{
            config.config.default_host_shortcut,
            .{ .modifier = .ctrl, .key = .{ .kind = .space } },
            .{ .modifier = .alt, .key = .{ .kind = .function, .value = 12 } },
        };
        const guest_chords = [_]config.shortcut.Chord{
            config.config.default_guest_shortcut,
            .{ .modifier = .alt, .key = .{ .kind = .char, .value = 'V' } },
            .{ .modifier = .shift, .key = .{ .kind = .function, .value = 1 } },
        };

        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const width = rng.intRangeAtMost(u16, 1, 200);
            const sandbox = try testutil.randomAdversarialString(allocator, rng, 6);
            defer allocator.free(sandbox);
            const agent = try testutil.randomAdversarialString(allocator, rng, 5);
            defer allocator.free(agent);
            var template_owned: ?[]u8 = null;
            if (rng.boolean()) template_owned = try testutil.randomAdversarialString(allocator, rng, 3);
            defer if (template_owned) |t| allocator.free(t);

            const huge = rng.uintLessThan(u8, 4) == 0;
            const state = StatusBarState{
                .focus = modes[rng.uintLessThan(usize, modes.len)],
                .sandbox_name = sandbox,
                .agent_name = agent,
                .template_name = template_owned,
                .offline = rng.boolean(),
                .open_approvals = if (huge) std.math.maxInt(u32) else rng.intRangeAtMost(u32, 0, 100_000),
                .unread_count = if (huge) std.math.maxInt(u32) else rng.intRangeAtMost(u32, 0, 100_000),
                .host_shortcut = chords[rng.uintLessThan(usize, chords.len)],
                .guest_shortcut = guest_chords[rng.uintLessThan(usize, guest_chords.len)],
            };

            var row = try renderRow(allocator, &state, width);
            defer row.deinit(allocator);
            try expectEqual(width, row.width);
            try expectEqual(@as(usize, width), row.cells.len);

            var buf: [4096]u8 = undefined;
            const text = row.rowText(&buf);
            try expectSafeDisplay(text);
            try expect(std.mem.indexOfScalar(u8, text, '\x1b') == null);

            const badge_label = switch (state.focus) {
                .agent => "AGENT",
                .vm => "VM",
                .menu => "MENU",
                .dialog => "DIALOG",
            };
            if (width >= 9) {
                try expect(std.mem.indexOf(u8, text, badge_label) != null);
            }
            if (width >= 80) {
                try expect(std.mem.indexOf(u8, text, " apr") != null);
                try expect(std.mem.indexOf(u8, text, " unread") != null);
                try expect(std.mem.indexOf(u8, text, " menu · ") != null);
                if (state.offline) try expect(std.mem.indexOf(u8, text, "OFFLINE") != null);
            } else if (width >= 48) {
                try expect(std.mem.indexOf(u8, text, " apr") != null);
                try expect(std.mem.indexOf(u8, text, "✕ ") != null);
                try expect(std.mem.indexOf(u8, text, "tpl:") == null);
                try expect(std.mem.indexOf(u8, text, "Alt+") == null);
                try expect(std.mem.indexOf(u8, text, "Ctrl+") == null);
                try expect(std.mem.indexOf(u8, text, "Shift+") == null);
                if (state.offline) try expect(std.mem.indexOf(u8, text, "OFFLINE") != null);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TUI-BAR-001 status bar render and draw are OOM safe" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const state = StatusBarState{
                .focus = .dialog,
                .sandbox_name = "claude-demo",
                .agent_name = "opencode",
                .template_name = "zig.yaml",
                .offline = true,
                .open_approvals = 2,
                .unread_count = 5,
            };
            var row = try renderRow(allocator, &state, 120);
            defer row.deinit(allocator);
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 5, .cols = 60, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            const win = vaxis.Window{
                .x_off = 0,
                .y_off = 0,
                .parent_x_off = 0,
                .parent_y_off = 0,
                .width = screen.width,
                .height = screen.height,
                .screen = &screen,
            };
            try drawIntoWindow(allocator, win, &state);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}
