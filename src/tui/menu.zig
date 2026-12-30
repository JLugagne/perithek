const std = @import("std");
const vaxis = @import("vaxis");
const focus = @import("focus.zig");

/// Minimum host terminal columns before size guard pauses PTY draws (`TRM-RND-001.E1`).
pub const min_cols: u16 = 10;
/// Minimum host terminal rows before size guard pauses PTY draws (`TRM-RND-001.E1`).
pub const min_rows: u16 = 2;

/// 24-bit truecolor RGB token.
pub const Rgb = struct {
    r: u8,
    g: u8,
    b: u8,

    pub fn fromHex(hex: u24) Rgb {
        return .{
            .r = @intCast((hex >> 16) & 0xff),
            .g = @intCast((hex >> 8) & 0xff),
            .b = @intCast(hex & 0xff),
        };
    }

    pub fn toVaxis(self: Rgb) vaxis.Color {
        return .{ .rgb = .{ self.r, self.g, self.b } };
    }

    /// Exact channel equality.
    pub fn eql(self: Rgb, other: Rgb) bool {
        return self.r == other.r and self.g == other.g and self.b == other.b;
    }
};

// Palette tokens from layout-and-tokens.md §4:
/// MENU accent / top border (`#facc15`).
pub const menu_border_color = Rgb.fromHex(0xfacc15);
/// MENU dock background (`#191d2b`).
pub const menu_bg_color = Rgb.fromHex(0x191d2b);
/// MENU badge chip background (`#facc15`).
pub const menu_badge_bg = Rgb.fromHex(0xfacc15);
/// MENU badge chip foreground (`#1f1603`).
pub const menu_badge_fg = Rgb.fromHex(0x1f1603);
/// Primary text (`#e4e8f5`).
pub const text_primary = Rgb.fromHex(0xe4e8f5);
/// Secondary text (`#8892b0`).
pub const text_secondary = Rgb.fromHex(0x8892b0);
/// Approvals / warning accent (`#fbbf24`).
pub const warning_color = Rgb.fromHex(0xfbbf24);
/// Blocked / destructive / offline accent (`#f87171`).
pub const danger_color = Rgb.fromHex(0xf87171);
/// Success / RW accent (`#4ade80`).
pub const success_color = Rgb.fromHex(0x4ade80);
/// Standard modal dialog border (`#22d3ee`).
pub const dialog_border_color = Rgb.fromHex(0x22d3ee);
/// Standard modal dialog background (`#151925`).
pub const dialog_bg_color = Rgb.fromHex(0x151925);

/// Single ASCII cell with truecolor foreground, background and bold attribute.
pub const Cell = struct {
    ch: u8 = ' ',
    fg: Rgb = text_primary,
    bg: Rgb = menu_bg_color,
    bold: bool = false,
};

/// Rendered menu cell grid owned by the caller via `deinit`.
pub const Frame = struct {
    cells: []Cell,
    width: u16,
    height: u16,

    pub fn deinit(self: *Frame, allocator: std.mem.Allocator) void {
        allocator.free(self.cells);
        self.* = undefined;
    }

    pub fn at(self: *const Frame, col: u16, row: u16) ?Cell {
        if (col >= self.width or row >= self.height) return null;
        return self.cells[@as(usize, row) * self.width + col];
    }

    /// Extract an ASCII row as text into caller buffer (for assertions & debugging).
    pub fn rowText(self: *const Frame, row: u16, dest: []u8) []const u8 {
        if (row >= self.height) return dest[0..0];
        const n = @min(@as(usize, self.width), dest.len);
        for (0..n) |col| dest[col] = self.cells[@as(usize, row) * self.width + col].ch;
        return dest[0..n];
    }
};

/// Live badge counters shown on menu items (updated by events without focus changes).
pub const Counts = struct {
    open_approvals: u32 = 0,
    unread_count: u32 = 0,
    blocked_hosts: u32 = 0,
    secret_count: u32 = 0,
    mount_count: u32 = 0,
};

/// Identifiers for the five menu rows (`a`, `n`, `s`, `f`, `Esc`).
pub const ItemId = enum { approvals, network, secrets, folders, close };

/// Static descriptor for one menu row.
pub const ItemSpec = struct {
    id: ItemId,
    key_char: u8,
    label: []const u8,
    dialog_kind: ?focus.DialogKind,
};

pub const menu_items = [_]ItemSpec{
    .{ .id = .approvals, .key_char = 'a', .label = "[a] Approvals & Notifs", .dialog_kind = .approvals },
    .{ .id = .network, .key_char = 'n', .label = "[n] Network", .dialog_kind = .network },
    .{ .id = .secrets, .key_char = 's', .label = "[s] Secrets", .dialog_kind = .secrets },
    .{ .id = .folders, .key_char = 'f', .label = "[f] Folders (sbxenv.yaml)", .dialog_kind = .folders },
    .{ .id = .close, .key_char = 0, .label = "[Esc] Close", .dialog_kind = null },
};

/// Number of menu rows (5).
pub const item_count = menu_items.len;
/// 1 top border row (#facc15) + 5 item rows.
pub const menu_total_rows: u16 = 1 + @as(u16, @intCast(item_count));

/// Map a menu key char to its target dialog kind, if assigned.
pub fn dialogKindForChar(ch: u8) ?focus.DialogKind {
    return focus.DialogKind.fromMenuChar(ch);
}

/// Explicit error set for menu rendering and drawing.
pub const Error = error{OutOfMemory};

/// Compact bottom host action menu model and renderer.
/// @implements(TUI-NAV-001.I2#91b9576c)
pub const MenuModel = struct {
    counts: Counts = .{},

    /// Replace live badge counts.
    pub fn setCounts(self: *MenuModel, counts: Counts) void {
        self.counts = counts;
    }

    /// Reset unread counter when Approvals & Notifications is opened.
    pub fn resetUnread(self: *MenuModel) void {
        self.counts.unread_count = 0;
    }

    /// Top border accent color (`#facc15`).
    pub fn topBorderColor(_: *const MenuModel) Rgb {
        return menu_border_color;
    }

    /// Render the 1-row `#facc15` top border and 5 menu item rows into a fresh `Frame`.
    pub fn render(self: *const MenuModel, allocator: std.mem.Allocator, width: u16) Error!Frame {
        const area = std.math.mul(usize, @as(usize, width), @as(usize, menu_total_rows)) catch return error.OutOfMemory;
        const cells = try allocator.alloc(Cell, area);
        @memset(cells, Cell{});

        // Row 0: full-width top border in #facc15.
        for (0..width) |col| {
            cells[col] = .{ .ch = '-', .fg = menu_border_color, .bg = menu_bg_color, .bold = true };
        }

        // Rows 1..5: item labels and live badges.
        for (menu_items, 0..) |spec, idx| {
            const row: u16 = @intCast(idx + 1);
            var col: u16 = 1;
            if (spec.id != .close and spec.label.len >= 3) {
                putAscii(cells, width, row, &col, spec.label[0..3], menu_border_color, menu_bg_color, true);
                putAscii(cells, width, row, &col, spec.label[3..], text_primary, menu_bg_color, false);
            } else {
                putAscii(cells, width, row, &col, spec.label, text_secondary, menu_bg_color, false);
            }

            var b1: [48]u8 = undefined;
            var b2: [48]u8 = undefined;
            switch (spec.id) {
                .approvals => {
                    const s1 = std.fmt.bufPrint(&b1, " [apr:{d}", .{self.counts.open_approvals}) catch "";
                    const s2 = std.fmt.bufPrint(&b2, " unread:{d}]", .{self.counts.unread_count}) catch "";
                    putAscii(cells, width, row, &col, s1, warning_color, menu_bg_color, true);
                    putAscii(cells, width, row, &col, s2, danger_color, menu_bg_color, false);
                },
                .network => {
                    const s = std.fmt.bufPrint(&b1, " [blocked:{d}]", .{self.counts.blocked_hosts}) catch "";
                    putAscii(cells, width, row, &col, s, danger_color, menu_bg_color, false);
                },
                .secrets => {
                    const s = std.fmt.bufPrint(&b1, " [count:{d}]", .{self.counts.secret_count}) catch "";
                    putAscii(cells, width, row, &col, s, menu_border_color, menu_bg_color, false);
                },
                .folders => {
                    const s = std.fmt.bufPrint(&b1, " [mounts:{d}]", .{self.counts.mount_count}) catch "";
                    putAscii(cells, width, row, &col, s, success_color, menu_bg_color, false);
                },
                .close => {},
            }
        }

        return .{ .cells = cells, .width = width, .height = menu_total_rows };
    }

    /// Draw the menu dock directly into a libvaxis host window at its computed bottom dock position.
    pub fn drawAt(self: *const MenuModel, allocator: std.mem.Allocator, host_win: vaxis.Window, mode: focus.Focus) Error!void {
        const layout = computeChromeLayout(host_win.width, host_win.height, mode, null);
        const rect = layout.menu_dock orelse return;
        const child = host_win.child(.{
            .x_off = @intCast(rect.x),
            .y_off = @intCast(rect.y),
            .width = rect.width,
            .height = rect.height,
        });
        var frame = try self.render(allocator, child.width);
        defer frame.deinit(allocator);

        const rows = @min(child.height, frame.height);
        const cols = @min(child.width, frame.width);
        for (0..rows) |r| {
            for (0..cols) |c| {
                const cell = frame.at(@intCast(c), @intCast(r)).?;
                const ch: u8 = if (cell.ch >= 32 and cell.ch < 127) cell.ch else ' ';
                child.writeCell(@intCast(c), @intCast(r), .{
                    .char = .{ .grapheme = ascii_table[ch][0..], .width = 1 },
                    .style = .{
                        .fg = cell.fg.toVaxis(),
                        .bg = cell.bg.toVaxis(),
                        .bold = cell.bold,
                    },
                });
            }
        }
    }
};

/// Half-open screen rectangle (`x`, `y`, `width`, `height`).
pub const Rect = struct {
    x: u16,
    y: u16,
    width: u16,
    height: u16,

    pub fn right(self: Rect) u16 {
        return self.x + self.width;
    }

    pub fn bottom(self: Rect) u16 {
        return self.y + self.height;
    }
};

/// Computed layout geometry for viewport, status bar and on-demand overlays.
pub const ChromeLayout = struct {
    host_cols: u16,
    host_rows: u16,
    paused: bool,
    viewport: Rect,
    status_bar: Rect,
    menu_dock: ?Rect,
    dialog_box: ?Rect,
    dialog_border: Rgb,
};

fn putAscii(cells: []Cell, width: u16, row: u16, col: *u16, text: []const u8, fg: Rgb, bg: Rgb, bold: bool) void {
    for (text) |b| {
        if (col.* >= width) break;
        const idx = @as(usize, row) * width + col.*;
        cells[idx] = .{ .ch = b, .fg = fg, .bg = bg, .bold = bold };
        col.* += 1;
    }
}

const ascii_table: [128][1]u8 = blk: {
    var t: [128][1]u8 = undefined;
    for (0..128) |i| t[i][0] = @intCast(i);
    break :blk t;
};

/// Dialog border accent: `#f87171` for destructive confirmation / recovery error, else `#22d3ee`.
pub fn dialogBorderColor(layer: focus.DialogLayer) Rgb {
    return switch (layer) {
        .confirm, .recovery_error => danger_color,
        .root, .sub_form, .recreating => dialog_border_color,
    };
}

/// Pure layout geometry (`TUI-NAV-001.I5`, layout-and-tokens.md §2):
/// no sidebar — viewport spans full width W; overlays are on-demand only.
/// @implements(TUI-NAV-001.I5#61ab12ce)
pub fn computeChromeLayout(host_cols: u16, host_rows: u16, mode: focus.Focus, dialog: ?focus.DialogState) ChromeLayout {
    const paused = host_cols < min_cols or host_rows < min_rows;
    const view_h: u16 = if (host_rows > 0) host_rows - 1 else 0;
    const status_y: u16 = view_h;

    var menu_dock: ?Rect = null;
    if (!paused and mode == .menu) {
        const dock_h = @min(menu_total_rows, status_y);
        menu_dock = .{
            .x = 0,
            .y = status_y - dock_h,
            .width = host_cols,
            .height = dock_h,
        };
    }

    var dialog_box: ?Rect = null;
    if (!paused and mode == .dialog) {
        const box_w = @min(@as(u16, 72), host_cols - 2);
        const max_h = view_h -| 2;
        const box_h = @min(view_h, @min(@as(u16, 20), @max(@as(u16, 1), max_h)));
        dialog_box = .{
            .x = (host_cols - box_w) / 2,
            .y = (view_h - box_h) / 2,
            .width = box_w,
            .height = box_h,
        };
    }

    return .{
        .host_cols = host_cols,
        .host_rows = host_rows,
        .paused = paused,
        .viewport = .{ .x = 0, .y = 0, .width = host_cols, .height = view_h },
        .status_bar = .{ .x = 0, .y = status_y, .width = host_cols, .height = if (host_rows > 0) 1 else 0 },
        .menu_dock = menu_dock,
        .dialog_box = dialog_box,
        .dialog_border = if (dialog) |d| dialogBorderColor(d.layer) else dialog_border_color,
    };
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;

test "menu items labels, single-key mapping and tokens match spec" {
    // @test(TUI-NAV-001.I2#91b9576c)
    try expectEqual(@as(usize, 5), menu_items.len);
    try expectEqualStrings("[a] Approvals & Notifs", menu_items[0].label);
    try expectEqualStrings("[n] Network", menu_items[1].label);
    try expectEqualStrings("[s] Secrets", menu_items[2].label);
    try expectEqualStrings("[f] Folders (sbxenv.yaml)", menu_items[3].label);
    try expectEqualStrings("[Esc] Close", menu_items[4].label);
    try expectEqualStrings("[a] Approvals & Notifs", menu_items[0].label[0..menu_items[0].label.len]);

    try expectEqual(focus.DialogKind.approvals, dialogKindForChar('a').?);
    try expectEqual(focus.DialogKind.network, dialogKindForChar('n').?);
    try expectEqual(focus.DialogKind.secrets, dialogKindForChar('s').?);
    try expectEqual(focus.DialogKind.folders, dialogKindForChar('f').?);
    try expect(dialogKindForChar('c') == null);

    try expectEqual(Rgb.fromHex(0xfacc15), menu_border_color);
    try expectEqual(Rgb.fromHex(0x22d3ee), dialog_border_color);
    try expectEqual(Rgb.fromHex(0xf87171), dialogBorderColor(.confirm));
    try expectEqual(Rgb.fromHex(0xf87171), dialogBorderColor(.recovery_error));
    try expectEqual(Rgb.fromHex(0x22d3ee), dialogBorderColor(.root));
    try expectEqual(Rgb.fromHex(0x22d3ee), dialogBorderColor(.sub_form));
}

test "menu render shows live count badges, #facc15 top border and updates on count changes" {
    // @test(TUI-NAV-001.I1#1bb42c6a)
    // @test(TUI-NAV-001.I2#91b9576c)
    const allocator = std.testing.allocator;
    var model = MenuModel{};
    model.setCounts(.{
        .open_approvals = 2,
        .unread_count = 5,
        .blocked_hosts = 3,
        .secret_count = 4,
        .mount_count = 1,
    });
    try expectEqual(Rgb.fromHex(0xfacc15), model.topBorderColor());

    var frame = try model.render(allocator, 80);
    defer frame.deinit(allocator);
    try expectEqual(@as(u16, 80), frame.width);
    try expectEqual(menu_total_rows, frame.height);

    var row_buf: [96]u8 = undefined;
    // Top border row (row 0): every cell carries #facc15 accent and non-space border glyph.
    for (0..frame.width) |col| {
        const c = frame.at(@intCast(col), 0).?;
        try expectEqual(menu_border_color, c.fg);
        try expect(c.ch != ' ');
        try expectEqual(menu_bg_color, c.bg);
    }

    // Item rows contain exact labels and live counts:
    const r1 = std.mem.trimEnd(u8, frame.rowText(1, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r1, "[a] Approvals & Notifs") != null);
    try expect(std.mem.indexOf(u8, r1, "2") != null);
    try expect(std.mem.indexOf(u8, r1, "5") != null);

    const r2 = std.mem.trimEnd(u8, frame.rowText(2, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r2, "[n] Network") != null);
    try expect(std.mem.indexOf(u8, r2, "3") != null);

    const r3 = std.mem.trimEnd(u8, frame.rowText(3, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r3, "[s] Secrets") != null);
    try expect(std.mem.indexOf(u8, r3, "4") != null);

    const r4 = std.mem.trimEnd(u8, frame.rowText(4, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r4, "[f] Folders (sbxenv.yaml)") != null);
    try expect(std.mem.indexOf(u8, r4, "1") != null);

    const r5 = std.mem.trimEnd(u8, frame.rowText(5, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r5, "[Esc] Close") != null);

    // Live update changes rendered badges (including wrap-around > 256 counts and multi-digit counts):
    model.setCounts(.{
        .open_approvals = 137,
        .unread_count = 42,
        .blocked_hosts = 999,
        .secret_count = 17,
        .mount_count = 12,
    });
    var frame2 = try model.render(allocator, 80);
    defer frame2.deinit(allocator);
    const r1b = std.mem.trimEnd(u8, frame2.rowText(1, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r1b, "137") != null);
    try expect(std.mem.indexOf(u8, r1b, "42") != null);
    try expect(std.mem.indexOf(u8, r1b, "[a] Approvals & Notifs [apr:137 unread:42]") != null);
    const r2b = std.mem.trimEnd(u8, frame2.rowText(2, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r2b, "[n] Network [blocked:999]") != null);
    const r3b = std.mem.trimEnd(u8, frame2.rowText(3, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r3b, "[s] Secrets [count:17]") != null);
    const r4b = std.mem.trimEnd(u8, frame2.rowText(4, &row_buf), " ");
    try expect(std.mem.indexOf(u8, r4b, "[f] Folders (sbxenv.yaml) [mounts:12]") != null);

    // Opening approvals resets unread badge:
    model.resetUnread();
    try expectEqual(@as(u32, 0), model.counts.unread_count);
    try expectEqual(@as(u32, 137), model.counts.open_approvals);

    // Narrow width never overflows or panics:
    var narrow = try model.render(allocator, 5);
    defer narrow.deinit(allocator);
    try expectEqual(@as(u16, 5), narrow.width);
    var zero = try model.render(allocator, 0);
    defer zero.deinit(allocator);
    try expectEqual(@as(u16, 0), zero.width);
}

test "menu drawAt renders into libvaxis screen above status bar when MENU" {
    // @test(TUI-NAV-001.I5#61ab12ce)
    const allocator = std.testing.allocator;
    var model = MenuModel{};
    model.counts.open_approvals = 2;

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

    try model.drawAt(allocator, root_win, .menu);
    // Menu dock sits directly above status bar row 23; top border at row 23 - menu_total_rows.
    const border_row: u16 = 23 - menu_total_rows;
    const c_top = screen.readCell(0, border_row).?;
    try expectEqual(vaxis.Color{ .rgb = .{ 0xfa, 0xcc, 0x15 } }, c_top.style.fg);
    // First label cell `[` at (col 1, border_row + 1):
    const c_label = screen.readCell(1, border_row + 1).?;
    try expectEqualStrings("[", c_label.char.grapheme);

    // Status bar row itself (row 23) untouched by menu:
    const c_status = screen.readCell(0, 23).?;
    try expectEqual(vaxis.Color.default, c_status.style.bg);

    // When mode is AGENT, menu is not drawn:
    var screen2 = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen2.deinit(allocator);
    const root_win2 = vaxis.Window{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = screen2.width,
        .height = screen2.height,
        .screen = &screen2,
    };
    try model.drawAt(allocator, root_win2, .agent);
    const c_hidden = screen2.readCell(1, border_row + 1).?;
    try expectEqualStrings(" ", c_hidden.char.grapheme);
}

test "TUI-NAV-001.I5 chrome layout has zero sidebar and on-demand overlays only (property)" {
    // @test(TUI-NAV-001.I5#61ab12ce)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const w = rng.intRangeAtMost(u16, 0, 300);
            const h = rng.intRangeAtMost(u16, 0, 100);
            const modes = [_]focus.Focus{ .agent, .vm, .menu, .dialog };
            for (modes) |mode| {
                const dstate: ?focus.DialogState = if (mode == .dialog) .{
                    .kind = .approvals,
                    .layer = if (rng.uintLessThan(u8, 2) == 0) .root else .confirm,
                } else null;
                const layout = computeChromeLayout(w, h, mode, dstate);

                // No sidebar: viewport always starts at column 0 and spans full host width W.
                try expectEqual(@as(u16, 0), layout.viewport.x);
                try expectEqual(w, layout.viewport.width);
                try expectEqual(@as(u16, 0), layout.status_bar.x);
                try expectEqual(w, layout.status_bar.width);

                const paused = w < min_cols or h < min_rows;
                try expectEqual(paused, layout.paused);

                if (h >= 1) {
                    try expectEqual(h - 1, layout.status_bar.y);
                    try expectEqual(@as(u16, 1), layout.status_bar.height);
                }
                if (h >= 2) {
                    try expectEqual(h - 1, layout.viewport.height);
                } else {
                    try expect(layout.viewport.height <= h);
                }

                // Menu only on demand, directly above status bar, and below viewport or overlaying only overlay region:
                if (!paused and mode == .menu) {
                    const dock = layout.menu_dock orelse return error.TestUnexpectedResult;
                    try expectEqual(layout.status_bar.y, dock.bottom());
                    try expect(dock.height >= 1);
                    try expect(dock.y >= layout.status_bar.y -| menu_total_rows);
                } else {
                    try expect(layout.menu_dock == null);
                }

                // Dialog only on demand, centered inside viewport rows 0..H-2:
                if (!paused and mode == .dialog) {
                    const box = layout.dialog_box orelse return error.TestUnexpectedResult;
                    try expect(box.bottom() <= layout.viewport.bottom());
                    try expect(box.bottom() <= layout.status_bar.y);
                    try expect(box.right() <= w);
                    try expectEqual((w - box.width) / 2, box.x);
                    try expect(box.width >= 2);
                } else {
                    try expect(layout.dialog_box == null);
                }
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "menu and layout OOM safety via checkAllAllocationFailures" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var model = MenuModel{};
            model.counts = .{ .open_approvals = 12345, .unread_count = 99999, .blocked_hosts = 12, .secret_count = 4, .mount_count = 8 };
            var frame = try model.render(allocator, 80);
            defer frame.deinit(allocator);

            var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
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
            try model.drawAt(allocator, win, .menu);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "menu chrome exact geometry literals and badge color tokens" {
    // @test(TUI-NAV-001.I1#1bb42c6a)
    // @test(TUI-NAV-001.I5#61ab12ce)
    const l1 = computeChromeLayout(100, 30, .menu, null);
    try expect(!l1.paused);
    try expectEqual(Rect{ .x = 0, .y = 0, .width = 100, .height = 29 }, l1.viewport);
    try expectEqual(Rect{ .x = 0, .y = 29, .width = 100, .height = 1 }, l1.status_bar);
    try expectEqual(Rect{ .x = 0, .y = 23, .width = 100, .height = 6 }, l1.menu_dock.?);
    try expect(l1.dialog_box == null);
    try expectEqual(dialog_border_color, l1.dialog_border);

    const l2 = computeChromeLayout(100, 30, .dialog, .{ .kind = .folders, .layer = .confirm });
    try expectEqual(@as(u16, 14), l2.dialog_box.?.x);
    try expectEqual(@as(u16, 4), l2.dialog_box.?.y);
    try expectEqual(@as(u16, 72), l2.dialog_box.?.width);
    try expectEqual(@as(u16, 20), l2.dialog_box.?.height);
    try expectEqual(@as(u16, 24), l2.dialog_box.?.bottom());
    try expect(l2.menu_dock == null);
    try expectEqual(danger_color, l2.dialog_border);

    // Paused guard when W < 10 or H < 2 suppresses overlays:
    for ([_][2]u16{ .{ 9, 30 }, .{ 80, 1 }, .{ 0, 0 } }) |wh| {
        const lp = computeChromeLayout(wh[0], wh[1], .menu, null);
        try expect(lp.paused);
        try expect(lp.menu_dock == null);
        try expect(lp.dialog_box == null);
    }

    try expectEqual(dialog_border_color, dialogBorderColor(.sub_form));
    try expectEqual(dialog_border_color, dialogBorderColor(.recreating));

    // Frame.at bounds and badge color positions:
    const allocator = std.testing.allocator;
    var model = MenuModel{ .counts = .{ .open_approvals = 2, .unread_count = 5, .blocked_hosts = 3, .secret_count = 4, .mount_count = 1 } };
    var f = try model.render(allocator, 80);
    defer f.deinit(allocator);
    try expect(f.at(80, 0) == null);
    try expect(f.at(0, menu_total_rows) == null);
    try expect(f.at(79, menu_total_rows - 1) != null);

    // `[a]` hotkey prefix at col 1..3 is bold and #facc15; label chars in text_primary:
    const hk = f.at(1, 1).?;
    try expectEqual(menu_border_color, hk.fg);
    try expect(hk.bold);
    const lbl = f.at(5, 1).?; // col 1:'[', 2:'a', 3:']', 4:' ', 5:'A' of Approvals
    try expectEqual(text_primary, lbl.fg);
    try expectEqual(@as(u8, 'A'), lbl.ch);

    // Count badge colors present on respective rows:
    var has_warning = false;
    var has_danger_apr = false;
    for (0..f.width) |col| {
        const c = f.at(@intCast(col), 1).?;
        if (c.fg.eql(warning_color)) has_warning = true;
        if (c.fg.eql(danger_color)) has_danger_apr = true;
    }
    try expect(has_warning and has_danger_apr);

    var has_network_danger = false;
    for (0..f.width) |col| {
        if (f.at(@intCast(col), 2).?.fg.eql(danger_color)) has_network_danger = true;
    }
    try expect(has_network_danger);

    var has_secret_badge = false;
    for (0..f.width) |col| {
        if (f.at(@intCast(col), 3).?.fg.eql(menu_border_color) and col > 4) has_secret_badge = true;
    }
    try expect(has_secret_badge);

    var has_mount_badge = false;
    for (0..f.width) |col| {
        if (f.at(@intCast(col), 4).?.fg.eql(success_color)) has_mount_badge = true;
    }
    try expect(has_mount_badge);
}
