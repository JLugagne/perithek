const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const tokens = @import("tokens.zig");

/// Maximum simultaneously retained toast cards in the bounded stack.
pub const max_visible: usize = 3;
/// Auto-dismiss TTL for blocked-host and diagnostic toast cards (6 seconds).
pub const default_ttl_ms: u64 = 6000;
/// Maximum toast card width in display columns.
pub const max_width: u16 = 48;
/// Toast cards are suppressed below this host terminal width.
pub const min_host_cols: u16 = 40;
/// Toast cards are suppressed below this host terminal height.
pub const min_host_rows: u16 = 8;

/// Renderer error set for toast card drawing.
pub const Error = error{OutOfMemory};

const max_field_len: usize = 192;

/// Sanitized-rectangle hitbox in host cell coordinates.
pub const Rect = struct {
    x: u16,
    y: u16,
    width: u16,
    height: u16,

    /// True when `(col, row)` falls inside this rectangle.
    pub fn contains(self: Rect, col: u16, row: u16) bool {
        return col >= self.x and col < self.x + self.width and
            row >= self.y and row < self.y + self.height;
    }
};

/// Toast card category used for color and TTL behavior.
pub const Kind = enum { blocked, diagnostic, approval };

/// One fixed-capacity toast card (no heap allocation; fields truncated into fixed buffers).
pub const Card = struct {
    kind: Kind,
    count: u32 = 1,
    expires_at_ms: ?u64 = null,
    host_buf: [max_field_len]u8 = @splat(0),
    host_len: usize = 0,
    body_buf: [max_field_len]u8 = @splat(0),
    body_len: usize = 0,
    id_buf: [max_field_len]u8 = @splat(0),
    id_len: usize = 0,
    host_identity_len: usize = 0,
    host_identity_hash: u64 = 0,
    id_identity_len: usize = 0,
    id_identity_hash: u64 = 0,
    hitbox: ?Rect = null,

    pub fn host(self: *const Card) []const u8 {
        return self.host_buf[0..self.host_len];
    }

    pub fn body(self: *const Card) []const u8 {
        return self.body_buf[0..self.body_len];
    }

    pub fn id(self: *const Card) []const u8 {
        return self.id_buf[0..self.id_len];
    }

    fn matchesHost(self: *const Card, candidate: []const u8) bool {
        return self.host_identity_len == candidate.len and
            self.host_identity_hash == std.hash.Wyhash.hash(0, candidate);
    }

    fn matchesId(self: *const Card, candidate: []const u8) bool {
        return self.id_identity_len == candidate.len and
            self.id_identity_hash == std.hash.Wyhash.hash(0, candidate);
    }
};

const fieldCap = max_field_len;

fn copyFixed(dest: []u8, src: []const u8) usize {
    const n = @min(dest.len, src.len);
    @memcpy(dest[0..n], src[0..n]);
    return n;
}

fn sanitizeField(arena: std.mem.Allocator, raw: []const u8) Error![]const u8 {
    return security.display.sanitizeUiText(arena, raw) catch return error.OutOfMemory;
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

const DrawWriter = struct {
    win: vaxis.Window,
    col: u16,
    row: u16,
    max_cols: u16,
    fg: tuiRgb,
    bg: tuiRgb,
    bold: bool,

    fn writeCell(self: *DrawWriter, col: u16, row: u16, grapheme: []const u8, width: u8, fg: tuiRgb, bg: tuiRgb, bold: bool) void {
        if (col >= self.win.width or row >= self.win.height) return;
        self.win.writeCell(col, row, .{
            .char = .{ .grapheme = grapheme, .width = width },
            .style = .{
                .fg = fg.toVaxis(),
                .bg = bg.toVaxis(),
                .bold = bold,
            },
        });
    }

    fn text(self: *DrawWriter, start_col: u16, row: u16, content: []const u8, max_cols: u16, fg: tuiRgb, bg: tuiRgb, bold: bool) u16 {
        if (max_cols == 0 or row >= self.win.height or start_col >= self.win.width) return 0;
        const limit: usize = @min(@as(usize, max_cols), @as(usize, self.win.width - start_col));
        if (limit == 0) return 0;
        var x: usize = start_col;
        const end = start_col + limit;
        var it = vaxis.unicode.graphemeIterator(content);
        while (it.next()) |g| {
            const bytes = content[g.start .. g.start + g.len];
            const w_raw: usize = vaxis.gwidth.gwidth(bytes, .unicode);
            if (w_raw == 0 or w_raw > 2) continue;
            const w: usize = w_raw;
            if (x + w > end) break;
            self.writeCell(@intCast(x), row, bytes, @intCast(w), fg, bg, bold);
            if (w == 2 and x + 1 < self.win.width) {
                self.writeCell(@intCast(x + 1), row, " ", 1, fg, bg, bold);
            }
            x += w;
        }
        return @intCast(x - start_col);
    }
};

const tuiRgb = tokens.Rgb;

/// Bounded bottom-right toast card stack with persistent frame arena (`TUI-NTF-001`).
/// @implements(TUI-NTF-001#f99584ce)
pub const ToastStack = struct {
    cards: [max_visible]Card = undefined,
    count: usize = 0,
    arena: std.heap.ArenaAllocator,

    /// Create an empty stack backed by persistent `allocator`-owned frame arena.
    pub fn init(allocator: std.mem.Allocator) ToastStack {
        return .{
            .cards = undefined,
            .count = 0,
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
    }

    /// Release the persistent frame arena.
    pub fn deinit(self: *ToastStack) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// Number of currently visible/stored toast cards.
    pub fn visibleCount(self: *const ToastStack) usize {
        return self.count;
    }

    /// Read card at index `index` (newest first), or null.
    pub fn cardAt(self: *const ToastStack, index: usize) ?*const Card {
        if (index >= self.count) return null;
        return &self.cards[index];
    }

    fn insertFront(self: *ToastStack, card: Card) void {
        if (self.count == max_visible) {
            var victim: ?usize = null;
            var i: usize = self.count;
            while (i > 0) {
                i -= 1;
                if (self.cards[i].kind != .approval) {
                    victim = i;
                    break;
                }
            }
            if (victim) |idx| {
                self.removeAt(idx);
            } else if (card.kind != .approval) {
                // All visible slots are persistent approvals: drop the transient card.
                return;
            }
        }
        const keep = @min(self.count, max_visible - 1);
        var i: usize = keep;
        while (i > 0) : (i -= 1) {
            self.cards[i] = self.cards[i - 1];
        }
        self.cards[0] = card;
        self.count = @min(self.count + 1, max_visible);
    }

    fn removeAt(self: *ToastStack, index: usize) void {
        if (index >= self.count) return;
        var i = index;
        while (i + 1 < self.count) : (i += 1) {
            self.cards[i] = self.cards[i + 1];
        }
        self.count -= 1;
    }

    /// Push a deduplicated blocked-host card with 6-second TTL.
    /// @implements(TUI-NTF-001.I2#d0bd8dfa)
    /// @implements(TUI-NTF-001.I3#350d358e)
    pub fn pushBlocked(self: *ToastStack, host: []const u8, now_ms: u64) void {
        self.expire(now_ms);
        const expiry = now_ms +| default_ttl_ms;
        for (self.cards[0..self.count]) |*card| {
            if (card.kind != .blocked) continue;
            if (!card.matchesHost(host)) continue;
            card.count +|= 1;
            card.expires_at_ms = expiry;
            return;
        }
        var card = Card{
            .kind = .blocked,
            .expires_at_ms = expiry,
            .host_identity_len = host.len,
            .host_identity_hash = std.hash.Wyhash.hash(0, host),
        };
        card.host_len = copyFixed(&card.host_buf, host);
        self.insertFront(card);
    }

    /// Push a diagnostic card with 6-second TTL.
    pub fn pushDiagnostic(self: *ToastStack, message: []const u8, now_ms: u64) void {
        self.expire(now_ms);
        var card = Card{ .kind = .diagnostic, .expires_at_ms = now_ms +| default_ttl_ms };
        card.body_len = copyFixed(&card.body_buf, message);
        self.insertFront(card);
    }

    /// Push a persistent approval card until resolved or `[a]` opens.
    pub fn pushApproval(self: *ToastStack, id: []const u8, title: []const u8) void {
        for (self.cards[0..self.count]) |*card| {
            if (card.kind != .approval) continue;
            if (!card.matchesId(id)) continue;
            card.body_len = copyFixed(&card.body_buf, title);
            card.expires_at_ms = null;
            return;
        }
        var card = Card{
            .kind = .approval,
            .expires_at_ms = null,
            .id_identity_len = id.len,
            .id_identity_hash = std.hash.Wyhash.hash(0, id),
        };
        card.id_len = copyFixed(&card.id_buf, id);
        card.body_len = copyFixed(&card.body_buf, title);
        self.insertFront(card);
    }

    /// Remove a specific approval card by id.
    pub fn resolveApproval(self: *ToastStack, id: []const u8) void {
        var i: usize = 0;
        while (i < self.count) {
            if (self.cards[i].kind == .approval and self.cards[i].matchesId(id)) {
                self.removeAt(i);
                continue;
            }
            i += 1;
        }
    }

    /// Clear active blocked-host cards (used when `[a]` opens).
    pub fn clearBlocked(self: *ToastStack) void {
        var i: usize = 0;
        while (i < self.count) {
            if (self.cards[i].kind == .blocked) {
                self.removeAt(i);
                continue;
            }
            i += 1;
        }
    }

    /// Clear blocked-host and approval cards when Approvals dialog opens.
    pub fn clearBlockedOnApprovalsOpen(self: *ToastStack) void {
        var i: usize = 0;
        while (i < self.count) {
            if (self.cards[i].kind == .blocked or self.cards[i].kind == .approval) {
                self.removeAt(i);
                continue;
            }
            i += 1;
        }
    }

    /// Clear every toast card.
    pub fn clearAll(self: *ToastStack) void {
        self.count = 0;
    }

    /// Remove expired TTL cards (`now_ms >= expires_at_ms`).
    pub fn expire(self: *ToastStack, now_ms: u64) void {
        var i: usize = 0;
        while (i < self.count) {
            const card = &self.cards[i];
            if (card.kind != .approval) {
                if (card.expires_at_ms) |exp| {
                    if (now_ms >= exp) {
                        self.removeAt(i);
                        continue;
                    }
                }
            }
            i += 1;
        }
    }

    /// Render stacked bottom-right toast cards into `win`.
    /// @implements(TUI-NTF-001.I1#5c107f49)
    /// @implements(TUI-NTF-001.I4#5f13f5b9)
    /// @implements(TUI-NTF-001.E1#e08837a6)
    pub fn draw(self: *ToastStack, win: vaxis.Window, host_cols: u16, host_rows: u16, overlay_open: bool) Error!void {
        for (self.cards[0..self.count]) |*card| card.hitbox = null;
        if (overlay_open or win.width == 0 or win.height == 0) return;
        if (host_cols < min_host_cols or host_rows < min_host_rows) return;
        if (self.count == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tokens.activeTheme();
        const bg = theme.surface_elevated;
        const fg = theme.text_primary;
        const secondary = theme.text_secondary;

        const card_h: u16 = 4;
        const avail_rows: u16 = host_rows - 1;
        const max_fit: usize = @intCast(avail_rows / card_h);
        const draw_count = @min(self.count, @min(max_visible, max_fit));
        if (draw_count == 0) return;
        const card_w: u16 = @min(max_width, host_cols - 4);
        if (card_w < 2) return;
        const x: u16 = host_cols - 1 - card_w;

        var writer = DrawWriter{
            .win = win,
            .col = 0,
            .row = 0,
            .max_cols = 0,
            .fg = fg,
            .bg = bg,
            .bold = false,
        };

        for (0..draw_count) |idx| {
            const card = &self.cards[idx];
            const y: u16 = host_rows - 5 - @as(u16, @intCast(idx)) * card_h;
            if (x >= win.width or y >= win.height) continue;
            const render_w: u16 = @min(card_w, win.width - x);
            const render_h: u16 = @min(card_h, win.height - y);
            if (render_w < 2 or render_h < 2) continue;
            const border = switch (card.kind) {
                .blocked, .diagnostic => theme.border_danger,
                .approval => theme.warning,
            };

            // Fill card background first.
            var row_i: u16 = 0;
            while (row_i < render_h) : (row_i += 1) {
                var col_i: u16 = 0;
                while (col_i < render_w) : (col_i += 1) {
                    writer.writeCell(x + col_i, y + row_i, " ", 1, fg, bg, false);
                }
            }

            // Sanitize every untrusted field independently before formatting.
            const clean_host = try sanitizeField(arena, card.host());
            const clean_body = try sanitizeField(arena, card.body());
            const clean_id = try sanitizeField(arena, card.id());

            const title: []const u8 = switch (card.kind) {
                .blocked => "\u{2715} Blocked",
                .diagnostic => "! Notice",
                .approval => "! Approval",
            };
            const content: []const u8 = switch (card.kind) {
                .blocked => std.fmt.allocPrint(arena, "{s} blocked x{d}", .{ clean_host, card.count }) catch return error.OutOfMemory,
                .diagnostic => clean_body,
                .approval => if (clean_body.len > 0)
                    clean_body
                else
                    std.fmt.allocPrint(arena, "Approval {s}", .{clean_id}) catch return error.OutOfMemory,
            };
            const hint = "Click or [a] to inspect";

            // Rounded border top with embedded title.
            writer.writeCell(x, y, "\u{256D}", 1, border, bg, true);
            var bx: u16 = 1;
            while (bx + 1 < render_w) : (bx += 1) {
                writer.writeCell(x + bx, y, "\u{2500}", 1, border, bg, true);
            }
            writer.writeCell(x + render_w - 1, y, "\u{256E}", 1, border, bg, true);
            if (render_w >= 7) {
                writer.writeCell(x + 1, y, "\u{2500}", 1, border, bg, true);
                writer.writeCell(x + 2, y, " ", 1, border, bg, false);
                const max_title: u16 = render_w - 6;
                const title_w = writer.text(x + 3, y, title, max_title, border, bg, true);
                const after = x + 3 + title_w;
                if (after < x + render_w - 1) {
                    writer.writeCell(after, y, " ", 1, border, bg, false);
                    var fill_from = after + 1;
                    while (fill_from < x + render_w - 1) : (fill_from += 1) {
                        writer.writeCell(fill_from, y, "\u{2500}", 1, border, bg, true);
                    }
                }
            }

            // Bottom rounded border.
            writer.writeCell(x, y + render_h - 1, "\u{2570}", 1, border, bg, true);
            var bb: u16 = 1;
            while (bb + 1 < render_w) : (bb += 1) {
                writer.writeCell(x + bb, y + render_h - 1, "\u{2500}", 1, border, bg, true);
            }
            writer.writeCell(x + render_w - 1, y + render_h - 1, "\u{256F}", 1, border, bg, true);

            // Side borders and content rows.
            if (render_h > 2) {
                var inner_row: u16 = 1;
                while (inner_row + 1 < render_h) : (inner_row += 1) {
                    writer.writeCell(x, y + inner_row, "\u{2502}", 1, border, bg, true);
                    writer.writeCell(x + render_w - 1, y + inner_row, "\u{2502}", 1, border, bg, true);
                }
                if (render_w > 4) {
                    _ = writer.text(x + 2, y + 1, content, render_w - 4, fg, bg, true);
                    if (render_h > 3) {
                        _ = writer.text(x + 2, y + 2, hint, render_w - 4, secondary, bg, false);
                    }
                }
            }

            card.hitbox = .{ .x = x, .y = y, .width = render_w, .height = render_h };
        }
    }

    /// True iff `(col, row)` falls inside any currently rendered visible card.
    /// @implements(TUI-NTF-001.I5#4c0ef8a2)
    pub fn hitTest(self: *const ToastStack, col: u16, row: u16) bool {
        for (self.cards[0..self.count]) |card| {
            if (card.hitbox) |rect| {
                if (rect.contains(col, row)) return true;
            }
        }
        return false;
    }
};

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

fn rootWindow(screen: *vaxis.Screen) vaxis.Window {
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

fn rowText(allocator: std.mem.Allocator, screen: *vaxis.Screen, row: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var col: u16 = 0;
    while (col < screen.width) : (col += 1) {
        const cell = screen.readCell(col, row).?;
        if (cell.char.width == 2 and col + 1 < screen.width) {
            try out.appendSlice(allocator, cell.char.grapheme);
            try out.appendSlice(allocator, " ");
            col += 1;
        } else {
            try out.appendSlice(allocator, cell.char.grapheme);
        }
    }
    return out.toOwnedSlice(allocator);
}

test "TUI-NTF-001.I1 bottom-right geometry, width cap, max 3 stacked cards and 1-col margin" {
    // @test(TUI-NTF-001.I1#5c107f49)
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    var i: usize = 0;
    while (i < 5) : (i += 1) {
        var host_buf: [32]u8 = undefined;
        const host = try std.fmt.bufPrint(&host_buf, "h{d}.example.com", .{i});
        stack.pushBlocked(host, 1000 + i);
    }
    try expectEqual(max_visible, stack.visibleCount());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 60, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try stack.draw(rootWindow(&screen), 60, 16, false);

    // Each card width capped at min(48, W - 4) and right margin exactly 1 column.
    const cap: u16 = @min(max_width, 60 - 4);
    for (0..max_visible) |idx| {
        const card = stack.cardAt(idx).?;
        const rect = card.hitbox orelse return error.TestUnexpectedResult;
        try expect(rect.width <= cap);
        try expectEqual(cap, rect.width);
        try expectEqual(@as(u16, 60 - 1 - cap), rect.x);
        try expect(rect.x + rect.width == 59);
    }
    // Bottom card bottom border lands directly above row H - 1.
    const bottom = stack.cardAt(0).?.hitbox.?;
    try expectEqual(@as(u16, 16 - 2), bottom.y + bottom.height - 1);
    const above = stack.cardAt(1).?.hitbox.?;
    try expect(above.y + above.height <= bottom.y);

    // Border is rounded Unicode: top-left, top-right, bottom-left, bottom-right.
    const tl = screen.readCell(bottom.x, bottom.y).?.char.grapheme;
    const tr = screen.readCell(bottom.x + bottom.width - 1, bottom.y).?.char.grapheme;
    const bl = screen.readCell(bottom.x, bottom.y + bottom.height - 1).?.char.grapheme;
    const br = screen.readCell(bottom.x + bottom.width - 1, bottom.y + bottom.height - 1).?.char.grapheme;
    try std.testing.expectEqualStrings("\u{256D}", tl);
    try std.testing.expectEqualStrings("\u{256E}", tr);
    try std.testing.expectEqualStrings("\u{2570}", bl);
    try std.testing.expectEqualStrings("\u{256F}", br);

    // Narrower host width respects min(48, W - 4).
    var stack2 = ToastStack.init(allocator);
    defer stack2.deinit();
    stack2.pushBlocked("api.example.com", 1000);
    var narrow = try vaxis.Screen.init(allocator, .{ .rows = 10, .cols = 40, .x_pixel = 0, .y_pixel = 0 });
    defer narrow.deinit(allocator);
    try stack2.draw(rootWindow(&narrow), 40, 10, false);
    const rect40 = stack2.cardAt(0).?.hitbox.?;
    try expectEqual(@as(u16, 36), rect40.width);
    try expectEqual(@as(u16, 3), rect40.x);
}

test "TUI-NTF-001.I2 blocked dedup counts xN, refreshes TTL and keeps one card; S1 live scenario" {
    // @test(TUI-NTF-001.I2#d0bd8dfa)
    // @test(TUI-NTF-001.S1#cde65c72)
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    stack.pushBlocked("api.example.com", 1000);
    try expectEqual(@as(usize, 1), stack.visibleCount());
    const first_expiry = stack.cardAt(0).?.expires_at_ms.?;
    try expectEqual(@as(u64, 7000), first_expiry);

    stack.pushBlocked("api.example.com", 3000);
    try expectEqual(@as(usize, 1), stack.visibleCount());
    try expectEqual(@as(u32, 2), stack.cardAt(0).?.count);
    try expectEqual(@as(u64, 9000), stack.cardAt(0).?.expires_at_ms.?);
    try std.testing.expectEqualStrings("api.example.com", stack.cardAt(0).?.host());

    stack.pushBlocked("other.example.com", 3200);
    try expectEqual(@as(usize, 2), stack.visibleCount());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try stack.draw(rootWindow(&screen), 80, 16, false);
    const rect = stack.cardAt(1).?.hitbox.?;
    var found = false;
    for (rect.y..rect.y + rect.height) |row| {
        const line = try rowText(allocator, &screen, @intCast(row));
        defer allocator.free(line);
        if (std.mem.indexOf(u8, line, "api.example.com blocked x2") != null) found = true;
    }
    try expect(found);
    try expect(stack.hitTest(rect.x + 2, rect.y + 1));
    try expect(!stack.hitTest(rect.x - 1, rect.y));
    stack.expire(8999);
    try expectEqual(@as(usize, 2), stack.visibleCount());
    stack.expire(9000);
    try expectEqual(@as(usize, 1), stack.visibleCount());
}

test "TUI-NTF-001.I3 colors and TTLs: danger blocked/diagnostic 6s, warning approval persistent" {
    // @test(TUI-NTF-001.I3#350d358e)
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    stack.pushBlocked("blocked.example.com", 100);
    stack.pushDiagnostic("daemon offline", 200);
    try expectEqual(@as(?u64, 6100), stack.cardAt(1).?.expires_at_ms);
    try expectEqual(@as(?u64, 6200), stack.cardAt(0).?.expires_at_ms);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try stack.draw(rootWindow(&screen), 80, 16, false);
    const diag_rect = stack.cardAt(0).?.hitbox.?;
    try expectEqual(tokens.activeTheme().border_danger.toVaxis(), screen.readCell(diag_rect.x, diag_rect.y).?.style.fg);
    const blocked_rect = stack.cardAt(1).?.hitbox.?;
    try expectEqual(tokens.activeTheme().border_danger.toVaxis(), screen.readCell(blocked_rect.x, blocked_rect.y).?.style.fg);

    stack.expire(6100);
    try expectEqual(@as(usize, 1), stack.visibleCount()); // diagnostic still present until 6200
    stack.expire(6200);
    try expectEqual(@as(usize, 0), stack.visibleCount());

    stack.pushApproval("apr-1", "Allow network access");
    stack.expire(999_999_999);
    try expectEqual(@as(usize, 1), stack.visibleCount());
    try expectEqual(@as(?u64, null), stack.cardAt(0).?.expires_at_ms);
    try stack.draw(rootWindow(&screen), 80, 16, false);
    const apr_rect = stack.cardAt(0).?.hitbox.?;
    try expectEqual(tokens.activeTheme().warning.toVaxis(), screen.readCell(apr_rect.x, apr_rect.y).?.style.fg);
    stack.resolveApproval("other");
    try expectEqual(@as(usize, 1), stack.visibleCount());
    stack.resolveApproval("apr-1");
    try expectEqual(@as(usize, 0), stack.visibleCount());
    stack.pushApproval("apr-2", "Second");
    stack.clearBlockedOnApprovalsOpen();
    try expectEqual(@as(usize, 0), stack.visibleCount());
}

test "TUI-NTF-001.I3 persistent approval cards survive transient blocked pressure at capacity" {
    // @test(TUI-NTF-001.I3#350d358e)
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    stack.pushApproval("apr-keep", "Allow network access");
    stack.pushBlocked("one.example.com", 1000);
    stack.pushBlocked("two.example.com", 1001);
    stack.pushBlocked("three.example.com", 1002);
    try expectEqual(max_visible, stack.visibleCount());

    var approval_seen = false;
    var blocked_seen: usize = 0;
    for (0..stack.visibleCount()) |idx| {
        const card = stack.cardAt(idx).?;
        if (card.kind == .approval and std.mem.eql(u8, card.id(), "apr-keep")) approval_seen = true;
        if (card.kind == .blocked) blocked_seen += 1;
    }
    try expect(approval_seen);
    try expectEqual(@as(usize, 2), blocked_seen);
    // Oldest non-approval card was evicted, not the persistent approval.
    for (0..stack.visibleCount()) |idx| {
        const card = stack.cardAt(idx).?;
        try expect(std.mem.indexOf(u8, card.host(), "one.example.com") == null);
    }
    // A second approval arriving while full must evict the oldest transient card, not apr-keep.
    stack.pushApproval("apr-second", "Second approval");
    try expectEqual(max_visible, stack.visibleCount());
    var keep_still_seen = false;
    var second_seen = false;
    for (0..stack.visibleCount()) |idx| {
        const card = stack.cardAt(idx).?;
        if (card.kind == .approval and std.mem.eql(u8, card.id(), "apr-keep")) keep_still_seen = true;
        if (card.kind == .approval and std.mem.eql(u8, card.id(), "apr-second")) second_seen = true;
    }
    try expect(keep_still_seen);
    try expect(second_seen);

    stack.resolveApproval("apr-second");
    stack.resolveApproval("apr-keep");
    try expectEqual(@as(usize, 1), stack.visibleCount());
    try expect(stack.cardAt(0).?.kind == .blocked);

    // When all slots are approvals, transient cards must not evict them.
    var approval_only = ToastStack.init(allocator);
    defer approval_only.deinit();
    approval_only.pushApproval("a1", "First");
    approval_only.pushApproval("a2", "Second");
    approval_only.pushApproval("a3", "Third");
    approval_only.pushBlocked("overflow.example.com", 2000);
    try expectEqual(max_visible, approval_only.visibleCount());
    for (0..approval_only.visibleCount()) |idx| {
        try expect(approval_only.cardAt(idx).?.kind == .approval);
    }
}

test "TUI-NTF-001.I4 SEC-DSP-001 sanitizes fields independently, truncates display columns and suppress rules" {
    // @test(TUI-NTF-001.I4#5f13f5b9)
    // @test(TUI-NTF-001.E1#e08837a6)
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    stack.pushBlocked("evil\x1b]2;hijack\x07\xc2\x9b31m.example.com\u{202E}", 0);
    stack.pushDiagnostic("msg \x1b]2;HIDDEN\x07\npayload\u{2066}", 0);
    stack.pushApproval("apr-\x1b]2;hijack\x07", "title\x1b[31m\u{202E} wide 日本語 🚀");
    try expectEqual(@as(usize, 3), stack.visibleCount());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try stack.draw(rootWindow(&screen), 80, 16, false);
    var all = std.ArrayList(u8).empty;
    defer all.deinit(allocator);
    for (0..screen.height) |row| {
        const line = try rowText(allocator, &screen, @intCast(row));
        defer allocator.free(line);
        try all.appendSlice(allocator, line);
        try all.append(allocator, '\n');
    }
    const text = all.items;
    try expect(std.unicode.utf8ValidateSlice(text));
    try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    try expect(std.mem.indexOf(u8, text, "hijack") == null);
    try expect(std.mem.indexOf(u8, text, "HIDDEN") == null);
    try expect(std.mem.indexOf(u8, text, "\u{202E}") == null);
    try expect(std.mem.indexOf(u8, text, "\u{2066}") == null);
    try expect(std.mem.indexOf(u8, text, "evil") != null);
    try expect(std.mem.indexOfScalar(u8, text, '?') == null);

    // Overlay open hides cards and clears hitboxes.
    try stack.draw(rootWindow(&screen), 80, 16, true);
    try expect(!stack.hitTest(0, 0));
    try stack.draw(rootWindow(&screen), 80, 16, false);
    try expect(stack.hitTest(79 - 1 - 48 + 2, 16 - 2 - 1));

    // W < 40 suppresses.
    var narrow = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 39, .x_pixel = 0, .y_pixel = 0 });
    defer narrow.deinit(allocator);
    try stack.draw(rootWindow(&narrow), 39, 16, false);
    var any = false;
    for (0..narrow.height) |row| {
        const line = try rowText(allocator, &narrow, @intCast(row));
        defer allocator.free(line);
        if (std.mem.indexOf(u8, line, "blocked") != null) any = true;
    }
    try expect(!any);
    try expect(!stack.hitTest(0, 0));

    // H < 8 suppresses.
    var short = try vaxis.Screen.init(allocator, .{ .rows = 7, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer short.deinit(allocator);
    try stack.draw(rootWindow(&short), 80, 7, false);
    try expect(!stack.hitTest(0, 0));
    for (0..short.height) |row| {
        const line = try rowText(allocator, &short, @intCast(row));
        defer allocator.free(line);
        try expect(std.mem.indexOf(u8, line, "blocked") == null);
    }

    // Opening approvals clears blocked and approval cards, keeping diagnostics.
    try stack.draw(rootWindow(&screen), 80, 16, false);
    stack.clearBlockedOnApprovalsOpen();
    try expectEqual(@as(usize, 1), stack.visibleCount());
    try expectEqual(Kind.diagnostic, stack.cardAt(0).?.kind);
    stack.clearBlocked();
    try expectEqual(@as(usize, 1), stack.visibleCount());
    stack.clearAll();
    try expectEqual(@as(usize, 0), stack.visibleCount());
}

test "TUI-NTF-001.I5 S2 click hit test covers all rendered cards only" {
    // @test(TUI-NTF-001.I5#4c0ef8a2)
    // @test(TUI-NTF-001.S2#a078c749)
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    try expect(!stack.hitTest(10, 10));
    stack.pushBlocked("api.example.com", 0);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = 60, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try stack.draw(rootWindow(&screen), 60, 12, false);
    const rect = stack.cardAt(0).?.hitbox.?;
    try expect(stack.hitTest(rect.x, rect.y));
    try expect(stack.hitTest(rect.x + rect.width - 1, rect.y + rect.height - 1));
    try expect(!stack.hitTest(rect.x + rect.width, rect.y));
    try expect(!stack.hitTest(rect.x, rect.y + rect.height));
    try expect(!stack.hitTest(rect.x, rect.y - 1));
}

test "TUI-THM-001 toast cards use active elevated surface and distinct borders in light mode" {
    // @test(TUI-THM-001.I3#ef739505)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    tokens.setActiveTheme(tokens.light_theme);

    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    stack.pushBlocked("api.example.com", 0);
    stack.pushApproval("apr-1", "Allow network access");
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 14, .cols = 70, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try stack.draw(rootWindow(&screen), 70, 14, false);
    const blocked_rect = stack.cardAt(1).?.hitbox.?;
    const blocked_corner = screen.readCell(blocked_rect.x, blocked_rect.y).?;
    try expectEqual(tokens.light_theme.border_danger.toVaxis(), blocked_corner.style.fg);
    try expectEqual(tokens.light_theme.surface_elevated.toVaxis(), blocked_corner.style.bg);
    const apr_rect = stack.cardAt(0).?.hitbox.?;
    const apr_corner = screen.readCell(apr_rect.x, apr_rect.y).?;
    try expectEqual(tokens.light_theme.warning.toVaxis(), apr_corner.style.fg);
    try expectEqual(tokens.light_theme.surface_elevated.toVaxis(), apr_corner.style.bg);
    try expect(!tokens.light_theme.surface_elevated.eql(tokens.light_theme.surface_base));
}

test "TUI-NTF-001 toast draw is OOM safe with persistent arena" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var stack = ToastStack.init(allocator);
            defer stack.deinit();
            stack.pushBlocked("api.example.com", 0);
            stack.pushDiagnostic("msg", 0);
            stack.pushApproval("id", "title");
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            try stack.draw(rootWindow(&screen), 80, 16, false);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG tui toast fixed truncation breaks dedup and approval resolution identity" {
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();

    var host: [200]u8 = @splat('a');
    stack.pushBlocked(&host, 1000);
    stack.pushBlocked(&host, 2000);
    try std.testing.expectEqual(@as(usize, 1), stack.visibleCount());
    try std.testing.expectEqual(@as(u32, 2), stack.cardAt(0).?.count);

    var id: [200]u8 = @splat('b');
    stack.pushApproval(&id, "title");
    try std.testing.expectEqual(@as(usize, 2), stack.visibleCount());
    stack.resolveApproval(&id);
    try std.testing.expectEqual(@as(usize, 1), stack.visibleCount());
}

test "REVIEW-BUG tui toast resurrects expired blocked card with stale count" {
    const allocator = std.testing.allocator;
    var stack = ToastStack.init(allocator);
    defer stack.deinit();
    stack.pushBlocked("api.example.com", 1000);
    stack.pushBlocked("api.example.com", 8000);
    try std.testing.expectEqual(@as(u32, 1), stack.cardAt(0).?.count);
    try std.testing.expectEqual(@as(?u64, 14000), stack.cardAt(0).?.expires_at_ms);
}
