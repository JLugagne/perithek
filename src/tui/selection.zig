const std = @import("std");
const vaxis = @import("vaxis");

/// One screen cell position (0-based terminal coordinates).
pub const CellPos = struct {
    col: u16,
    row: u16,

    fn eql(self: CellPos, other: CellPos) bool {
        return self.col == other.col and self.row == other.row;
    }

    fn lessThan(self: CellPos, other: CellPos) bool {
        if (self.row != other.row) return self.row < other.row;
        return self.col < other.col;
    }
};

/// Normalized inclusive selection range in screen order.
pub const Range = struct {
    start: CellPos,
    end: CellPos,

    pub fn normalized(a: CellPos, b: CellPos) Range {
        if (b.lessThan(a)) return .{ .start = b, .end = a };
        return .{ .start = a, .end = b };
    }

    pub fn contains(self: Range, pos: CellPos) bool {
        return !pos.lessThan(self.start) and !self.end.lessThan(pos);
    }
};

/// Mouse-drag text selection state shared by the host input router and the
/// rendered-screen clipboard extractor.
/// @implements(TUI-SEL-001#08e14f5f)
pub const TextSelection = struct {
    anchor: ?CellPos = null,
    cursor: CellPos = .{ .col = 0, .row = 0 },
    button_down: bool = false,
    copy_pending: bool = false,

    /// Start a new left-button selection at `col, row`.
    /// @implements(TUI-SEL-001.I1#1a210bfe)
    pub fn begin(self: *TextSelection, col: u16, row: u16) void {
        self.anchor = .{ .col = col, .row = row };
        self.cursor = .{ .col = col, .row = row };
        self.button_down = true;
        self.copy_pending = false;
    }

    /// Extend the active drag selection to `col, row`.
    pub fn update(self: *TextSelection, col: u16, row: u16) bool {
        if (self.anchor == null or !self.button_down) return false;
        const next = CellPos{ .col = col, .row = row };
        if (next.eql(self.cursor)) return false;
        self.cursor = next;
        return true;
    }

    /// Finish the left-button gesture. Returns the selected range when a drag
    /// actually extended past the anchor, otherwise clears the selection.
    /// @implements(TUI-SEL-001.I1#1a210bfe)
    pub fn finish(self: *TextSelection, col: u16, row: u16) ?Range {
        if (self.anchor == null or !self.button_down) return null;
        _ = self.update(col, row);
        self.button_down = false;
        const anchor = self.anchor.?;
        if (anchor.eql(self.cursor)) {
            self.anchor = null;
            return null;
        }
        self.copy_pending = true;
        return Range.normalized(anchor, self.cursor);
    }

    /// True while a left-button gesture owns the pointer.
    pub fn isDown(self: *const TextSelection) bool {
        return self.button_down and self.anchor != null;
    }

    /// Current highlight range, if any text is selected.
    pub fn range(self: *const TextSelection) ?Range {
        const anchor = self.anchor orelse return null;
        if (anchor.eql(self.cursor)) return null;
        return Range.normalized(anchor, self.cursor);
    }

    /// Clear selection state.
    pub fn cancel(self: *TextSelection) void {
        self.anchor = null;
        self.button_down = false;
        self.copy_pending = false;
    }

    /// Consume the pending clipboard copy range once after a drag release.
    /// @implements(TUI-SEL-001.I2#fddfdc41)
    pub fn takeCopyRange(self: *TextSelection) ?Range {
        if (!self.copy_pending) return null;
        self.copy_pending = false;
        return self.range();
    }
};

/// Highlight the selected screen cells in place with reverse video.
/// @implements(TUI-SEL-001.I3#df8c7581)
pub fn applyHighlight(win: vaxis.Window, range: Range) void {
    if (win.width == 0 or win.height == 0) return;
    if (range.start.row >= win.height) return;
    const start_row = @min(range.start.row, win.height - 1);
    const end_row = @min(range.end.row, win.height - 1);
    var row = start_row;
    while (row <= end_row) : (row += 1) {
        const first_col: u16 = if (row == range.start.row) range.start.col else 0;
        const last_col: u16 = if (row == range.end.row) range.end.col else win.width - 1;
        if (first_col >= win.width) continue;
        var col = @min(first_col, win.width - 1);
        const limit = @min(last_col, win.width - 1);
        while (col <= limit) : (col += 1) {
            const cell = win.readCell(col, row) orelse continue;
            var selected = cell;
            selected.style.reverse = true;
            win.writeCell(col, row, selected);
            if (col == std.math.maxInt(u16)) break;
        }
        if (row == std.math.maxInt(u16)) break;
    }
}

/// Extract selected text from the current rendered vaxis screen, trimming
/// trailing spaces per row and joining rows with newlines.
/// @implements(TUI-SEL-001.I2#fddfdc41)
pub fn extractText(
    allocator: std.mem.Allocator,
    screen: *const vaxis.Screen,
    range: Range,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (screen.width == 0 or screen.height == 0) return out.toOwnedSlice(allocator);
    if (range.start.row >= screen.height) return out.toOwnedSlice(allocator);

    const start_row = @min(range.start.row, screen.height - 1);
    const end_row = @min(range.end.row, screen.height - 1);
    var row = start_row;
    while (row <= end_row) : (row += 1) {
        const first_col: u16 = if (row == range.start.row) range.start.col else 0;
        const last_col: u16 = if (row == range.end.row) range.end.col else screen.width - 1;
        const line_start = out.items.len;
        if (first_col < screen.width) {
            const limit = @min(last_col, screen.width - 1);
            var col = first_col;
            while (col <= limit) {
                if (col > 0) {
                    if (screen.readCell(col - 1, row)) |prev| {
                        if (prev.char.width == 2) {
                            if (col == std.math.maxInt(u16)) break;
                            col += 1;
                            continue;
                        }
                    }
                }
                const cell = screen.readCell(col, row) orelse break;
                if (cell.char.grapheme.len > 0 and cell.char.width > 0) {
                    try out.appendSlice(allocator, cell.char.grapheme);
                }
                const step: u16 = @max(@as(u16, 1), cell.char.width);
                const next = @addWithOverflow(col, step);
                if (next[1] != 0) break;
                col = next[0];
            }
        }
        while (out.items.len > line_start and out.items[out.items.len - 1] == ' ') {
            out.items.len -= 1;
        }
        if (row != end_row) try out.append(allocator, '\n');
        if (row == std.math.maxInt(u16)) break;
    }
    return out.toOwnedSlice(allocator);
}

const test_allocator = std.testing.allocator;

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

test "TextSelection click clears, drag selects and copies once" {
    // @test(TUI-SEL-001.I1#1a210bfe)
    // @test(TUI-SEL-001.I2#fddfdc41)
    var sel = TextSelection{};
    try std.testing.expect(!sel.isDown());
    try std.testing.expect(sel.range() == null);

    // Plain click (no drag) clears on release.
    sel.begin(2, 1);
    try std.testing.expect(sel.isDown());
    try std.testing.expect(sel.finish(2, 1) == null);
    try std.testing.expect(sel.anchor == null);
    try std.testing.expect(sel.takeCopyRange() == null);

    // Drag extends selection and marks one pending copy.
    sel.begin(5, 2);
    try std.testing.expect(sel.update(2, 1));
    try std.testing.expect(!sel.update(2, 1));
    const range = sel.range().?;
    try std.testing.expectEqual(@as(u16, 2), range.start.col);
    try std.testing.expectEqual(@as(u16, 1), range.start.row);
    try std.testing.expectEqual(@as(u16, 5), range.end.col);
    try std.testing.expectEqual(@as(u16, 2), range.end.row);
    try std.testing.expectEqual(@as(u16, 2), sel.finish(2, 1).?.start.col);
    try std.testing.expect(sel.takeCopyRange() != null);
    try std.testing.expect(sel.takeCopyRange() == null);
    // Selection stays visible after copy until cancelled or replaced.
    try std.testing.expect(sel.range() != null);
    sel.cancel();
    try std.testing.expect(sel.range() == null);
}

test "extractText copies multi-row selection and trims trailing spaces" {
    // @test(TUI-SEL-001.I2#fddfdc41)
    // @test(TUI-SEL-001.I3#df8c7581)
    var screen = try vaxis.Screen.init(test_allocator, .{ .rows = 4, .cols = 12, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(test_allocator);
    const win = testWindow(&screen);
    win.writeCell(0, 0, .{ .char = .{ .grapheme = "h", .width = 1 } });
    win.writeCell(1, 0, .{ .char = .{ .grapheme = "i", .width = 1 } });
    win.writeCell(0, 1, .{ .char = .{ .grapheme = "a", .width = 1 } });
    win.writeCell(1, 1, .{ .char = .{ .grapheme = "b", .width = 1 } });
    win.writeCell(2, 1, .{ .char = .{ .grapheme = "c", .width = 1 } });
    win.writeCell(0, 2, .{ .char = .{ .grapheme = "z", .width = 1 } });

    const range = Range.normalized(.{ .col = 1, .row = 0 }, .{ .col = 2, .row = 1 });
    const text = try extractText(test_allocator, &screen, range);
    defer test_allocator.free(text);
    try std.testing.expectEqualStrings("i\nabc", text);

    applyHighlight(win, range);
    try std.testing.expect(win.readCell(1, 0).?.style.reverse);
    try std.testing.expect(win.readCell(0, 1).?.style.reverse);
    try std.testing.expect(win.readCell(2, 1).?.style.reverse);
    try std.testing.expect(!win.readCell(0, 0).?.style.reverse);
    try std.testing.expect(!win.readCell(0, 2).?.style.reverse);
}

test "extractText skips wide-character spacer cells" {
    var screen = try vaxis.Screen.init(test_allocator, .{ .rows = 2, .cols = 6, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(test_allocator);
    const win = testWindow(&screen);
    win.writeCell(0, 0, .{ .char = .{ .grapheme = "中", .width = 2 } });
    win.writeCell(2, 0, .{ .char = .{ .grapheme = "x", .width = 1 } });

    const text = try extractText(test_allocator, &screen, Range.normalized(.{ .col = 0, .row = 0 }, .{ .col = 2, .row = 0 }));
    defer test_allocator.free(text);
    try std.testing.expectEqualStrings("中x", text);
}

test "REVIEW-BUG tui selection range below screen selects entire last visible row" {
    var screen = try vaxis.Screen.init(test_allocator, .{ .rows = 4, .cols = 12, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(test_allocator);
    const win = testWindow(&screen);
    win.writeCell(0, 3, .{ .char = .{ .grapheme = "T", .width = 1 } });
    win.writeCell(1, 3, .{ .char = .{ .grapheme = "A", .width = 1 } });
    win.writeCell(2, 3, .{ .char = .{ .grapheme = "I", .width = 1 } });
    win.writeCell(3, 3, .{ .char = .{ .grapheme = "L", .width = 1 } });
    const range = Range.normalized(.{ .col = 0, .row = 5 }, .{ .col = 5, .row = 6 });
    const text = try extractText(test_allocator, &screen, range);
    defer test_allocator.free(text);
    applyHighlight(win, range);
    const text_empty = std.mem.eql(u8, text, "");
    const highlighted = win.readCell(0, 3).?.style.reverse;
    try std.testing.expect(text_empty and !highlighted);
}

test "REVIEW-BUG tui selection extractText returns stale cell under wide glyph spacer" {
    var screen = try vaxis.Screen.init(test_allocator, .{ .rows = 2, .cols = 6, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(test_allocator);
    const win = testWindow(&screen);
    win.writeCell(0, 0, .{ .char = .{ .grapheme = "中", .width = 2 } });
    win.writeCell(1, 0, .{ .char = .{ .grapheme = "X", .width = 1 } });
    const text = try extractText(test_allocator, &screen, Range.normalized(.{ .col = 1, .row = 0 }, .{ .col = 1, .row = 0 }));
    defer test_allocator.free(text);
    try std.testing.expectEqualStrings("", text);
}
