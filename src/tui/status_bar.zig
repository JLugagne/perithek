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

/// VM telemetry sample rendered as optional `CPU N% · MEM used/total` (`TUI-BAR-001.I6`).
pub const VmStats = struct {
    cpu_percent: f32 = 0,
    mem_used_bytes: u64 = 0,
    mem_total_bytes: u64 = 0,

    /// Format `CPU <N>% · MEM <used>/<total>` into `buf`.
    pub fn format(self: VmStats, buf: []u8) []const u8 {
        const cpu_safe: f32 = if (std.math.isFinite(self.cpu_percent)) self.cpu_percent else 0;
        const cpu_clamped = std.math.clamp(cpu_safe, 0, 9999);
        const cpu_i: u32 = @intFromFloat(@round(cpu_clamped));
        const gib: u64 = 1024 * 1024 * 1024;
        const mib: u64 = 1024 * 1024;
        if (self.mem_total_bytes >= gib) {
            const used_t = tenths(self.mem_used_bytes, gib);
            const total_t = tenths(self.mem_total_bytes, gib);
            return std.fmt.bufPrint(
                buf,
                "CPU {d}% \u{00B7} MEM {d}.{d}/{d}.{d}G",
                .{ cpu_i, used_t / 10, used_t % 10, total_t / 10, total_t % 10 },
            ) catch "";
        }
        const used_t = tenths(self.mem_used_bytes, mib);
        const total_t = tenths(self.mem_total_bytes, mib);
        return std.fmt.bufPrint(
            buf,
            "CPU {d}% \u{00B7} MEM {d}.{d}/{d}.{d}M",
            .{ cpu_i, used_t / 10, used_t % 10, total_t / 10, total_t % 10 },
        ) catch "";
    }

    fn tenths(bytes: u64, unit: u64) u64 {
        const scaled = (@as(u128, bytes) * 10 + unit / 2) / unit;
        return @intCast(@min(scaled, std.math.maxInt(u64)));
    }

    /// Maximum of CPU and memory utilization percentages.
    pub fn peakPercent(self: VmStats) f64 {
        const cpu_safe: f64 = if (std.math.isFinite(self.cpu_percent)) @as(f64, self.cpu_percent) else 0;
        var peak: f64 = @max(0, cpu_safe);
        if (self.mem_total_bytes > 0) {
            const mem_pct = @as(f64, @floatFromInt(self.mem_used_bytes)) * 100.0 /
                @as(f64, @floatFromInt(self.mem_total_bytes));
            peak = @max(peak, mem_pct);
        }
        return peak;
    }

    /// Warning at >= 80%, danger at >= 95%, otherwise secondary text.
    pub fn severityColor(self: VmStats, theme: tokens.Theme) Rgb {
        const peak = self.peakPercent();
        if (peak >= 95.0) return theme.danger;
        if (peak >= 80.0) return theme.warning;
        return theme.text_secondary;
    }
};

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
    split_shortcut: config.shortcut.Chord = config.config.default_split_shortcut,
    vm_stats: ?VmStats = null,
};

/// One rendered status bar cell holding a UTF-8 grapheme slice owned by the row/renderer arena.
pub const Cell = struct {
    grapheme: []const u8 = " ",
    /// Display column width of this cell: 1 or 2 for a leading grapheme, 0 for a wide-glyph continuation.
    width: u8 = 1,
    continuation: bool = false,
    fg: Rgb = tokens.text_primary,
    bg: Rgb = tokens.bar_bg,
    bold: bool = false,

    /// Slice view of the cell's UTF-8 grapheme (empty for a continuation cell).
    pub fn text(self: *const Cell) []const u8 {
        if (self.continuation) return "";
        return self.grapheme;
    }
};

/// Caller-owned rendered status bar row buffer.
pub const Row = struct {
    cells: []Cell,
    width: u16,
    arena: std.heap.ArenaAllocator,

    /// Release the row buffer and grapheme arena.
    pub fn deinit(self: *Row, allocator: std.mem.Allocator) void {
        allocator.free(self.cells);
        self.arena.deinit();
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
            const bytes = cell.text();
            if (used + bytes.len > dest.len) break;
            @memcpy(dest[used..][0..bytes.len], bytes);
            used += bytes.len;
        }
        return dest[0..used];
    }
};

/// Inclusive-start/exclusive-end rendered column span for a status bar hitbox.
pub const ColSpan = struct {
    start: u16,
    end: u16,
};

/// Exact rendered column hitboxes for the approval and unread counters on row `H - 1`.
pub const Hitboxes = struct {
    row: u16 = 0,
    apr: ?ColSpan = null,
    unread: ?ColSpan = null,
};

/// Reusable status bar renderer retaining grapheme slices in an arena across
/// `drawIntoWindow` calls (same lifetime model as `terminal.viewport.Viewport`).
pub const StatusBarRenderer = struct {
    arena: std.heap.ArenaAllocator,
    hitboxes: Hitboxes = .{},

    pub fn init(allocator: std.mem.Allocator) StatusBarRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    pub fn deinit(self: *StatusBarRenderer) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// True iff `(col, row)` falls inside the rendered approval or unread counter
    /// hitbox recorded during the last `drawIntoWindow` (`TUI-BAR-001.I5`).
    /// @implements(TUI-BAR-001.I5#7c76be02)
    pub fn hitTestApprovalsOrUnread(self: *const StatusBarRenderer, col: u16, row: u16) bool {
        if (row != self.hitboxes.row) return false;
        if (self.hitboxes.apr) |span| {
            if (col >= span.start and col < span.end) return true;
        }
        if (self.hitboxes.unread) |span| {
            if (col >= span.start and col < span.end) return true;
        }
        return false;
    }

    /// Draw the status bar into the bottom row (`H - 1`) of `win`.
    /// @implements(TUI-BAR-001.I1#58e6563a)
    /// @implements(TUI-BAR-001.I4#42ff08dd)
    pub fn drawIntoWindow(self: *StatusBarRenderer, win: vaxis.Window, state: *const StatusBarState) Error!void {
        self.hitboxes = .{};
        if (win.height == 0 or win.width == 0) return;
        const host_row: u16 = @intCast(@max(@as(i32, win.y_off) + @as(i32, win.height) - 1, 0));
        self.hitboxes.row = host_row;
        _ = self.arena.reset(.retain_capacity);
        const allocator = self.arena.allocator();
        const cells = allocator.alloc(Cell, win.width) catch return error.OutOfMemory;
        const theme = tokens.activeTheme();
        for (cells) |*cell| cell.* = .{ .fg = theme.text_primary, .bg = theme.surface_bar };
        try fillRow(allocator, allocator, cells, state, &self.hitboxes);
        const x_shift: u16 = @intCast(@max(@as(i32, win.x_off), 0));
        if (x_shift != 0) {
            if (self.hitboxes.apr) |span| {
                self.hitboxes.apr = .{ .start = span.start +| x_shift, .end = span.end +| x_shift };
            }
            if (self.hitboxes.unread) |span| {
                self.hitboxes.unread = .{ .start = span.start +| x_shift, .end = span.end +| x_shift };
            }
        }
        const child = win.child(.{
            .x_off = 0,
            .y_off = win.height - 1,
            .width = win.width,
            .height = 1,
        });
        for (cells, 0..) |cell, col_index| {
            if (col_index >= child.width) break;
            const col: u16 = @intCast(col_index);
            if (cell.continuation) {
                child.writeCell(col, 0, .{
                    .char = .{ .grapheme = " ", .width = 1 },
                    .style = .{
                        .fg = cell.fg.toVaxis(),
                        .bg = cell.bg.toVaxis(),
                        .bold = cell.bold,
                    },
                });
                continue;
            }
            child.writeCell(col, 0, .{
                .char = .{ .grapheme = cell.grapheme, .width = cell.width },
                .style = .{
                    .fg = cell.fg.toVaxis(),
                    .bg = cell.bg.toVaxis(),
                    .bold = cell.bold,
                },
            });
        }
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
        .split => "SPLIT",
        .menu => "MENU",
        .dialog => "DIALOG",
    };
}

fn badgeStyle(mode: focus.Focus) BadgeStyle {
    const theme = tokens.activeTheme();
    return switch (mode) {
        .agent => .{ .fg = theme.agent_badge_fg, .bg = theme.agent_badge_bg },
        .vm => .{ .fg = theme.vm_badge_fg, .bg = theme.vm_badge_bg },
        .split => .{ .fg = theme.split_badge_fg, .bg = theme.split_badge_bg },
        .menu => .{ .fg = theme.menu_badge_fg, .bg = theme.menu_badge_bg },
        .dialog => .{ .fg = theme.dialog_badge_fg, .bg = theme.dialog_badge_bg },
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

fn displayWidth(text: []const u8) usize {
    var total: usize = 0;
    var it = vaxis.unicode.graphemeIterator(text);
    while (it.next()) |g| {
        const bytes = text[g.start .. g.start + g.len];
        total += vaxis.gwidth.gwidth(bytes, .unicode);
    }
    return total;
}

fn writeGlyph(
    cells: []Cell,
    arena: std.mem.Allocator,
    col: usize,
    grapheme: []const u8,
    width: usize,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
) Error!void {
    if (width == 0 or width > 2) return;
    if (col >= cells.len or col + width > cells.len) return;
    const copy = arena.dupe(u8, grapheme) catch return error.OutOfMemory;
    cells[col] = .{
        .grapheme = copy,
        .width = @intCast(width),
        .fg = fg,
        .bg = bg,
        .bold = bold,
    };
    if (width == 2) {
        cells[col + 1] = .{
            .grapheme = " ",
            .width = 0,
            .continuation = true,
            .fg = fg,
            .bg = bg,
            .bold = bold,
        };
    }
}

fn drawText(
    cells: []Cell,
    arena: std.mem.Allocator,
    col: *usize,
    text: []const u8,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    max_columns: usize,
) Error!usize {
    if (max_columns == 0 or col.* >= cells.len) return 0;
    const limit = @min(max_columns, cells.len - col.*);
    if (limit == 0) return 0;
    var iter = vaxis.gwidth.ClipIterator.init(text, limit, .unicode);
    var written: usize = 0;
    while (iter.next()) |part| {
        if (part.width == 0) continue;
        if (part.width > 2) continue;
        if (col.* + part.width > cells.len) break;
        try writeGlyph(cells, arena, col.*, part.text, part.width, fg, bg, bold);
        col.* += part.width;
        written += part.width;
    }
    return written;
}

fn drawTextTruncated(
    cells: []Cell,
    arena: std.mem.Allocator,
    col: *usize,
    text: []const u8,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    max_cells: usize,
) Error!void {
    if (max_cells == 0 or col.* >= cells.len) return;
    const start = col.*;
    const budget = @min(max_cells, cells.len - start);
    if (budget == 0) return;
    const total = displayWidth(text);
    if (total <= budget) {
        _ = try drawText(cells, arena, col, text, fg, bg, bold, budget);
        return;
    }
    if (budget <= 1) {
        try writeGlyph(cells, arena, start, ellipsis, 1, fg, bg, bold);
        col.* = start + 1;
        return;
    }
    _ = try drawText(cells, arena, col, text, fg, bg, bold, budget - 1);
    try writeGlyph(cells, arena, col.*, ellipsis, 1, fg, bg, bold);
    // Consume the full reserved budget so following segments keep their layout slots;
    // any leftover columns remain styled spaces.
    col.* = start + budget;
}

fn segsWidth(segs: []const Seg) usize {
    if (segs.len == 0) return 0;
    var total: usize = 0;
    for (segs) |seg| total += displayWidth(seg.text);
    total += (segs.len - 1) * displayWidth(separator);
    return total;
}

fn drawSegsAt(cells: []Cell, arena: std.mem.Allocator, start: usize, segs: []const Seg) Error!void {
    const theme = tokens.activeTheme();
    var col = start;
    for (segs, 0..) |seg, idx| {
        if (idx > 0) {
            if (col >= cells.len) break;
            _ = try drawText(cells, arena, &col, separator, theme.text_secondary, theme.surface_bar, false, cells.len - col);
        }
        if (col >= cells.len) break;
        _ = try drawText(cells, arena, &col, seg.text, seg.fg, seg.bg, seg.bold, cells.len - col);
    }
}

fn drawSegsClipped(cells: []Cell, arena: std.mem.Allocator, start: usize, segs: []const Seg) Error!void {
    const theme = tokens.activeTheme();
    var col = start;
    for (segs, 0..) |seg, idx| {
        if (col >= cells.len) break;
        if (idx > 0) {
            _ = try drawText(cells, arena, &col, separator, theme.text_secondary, theme.surface_bar, false, cells.len - col);
        }
        if (col >= cells.len) break;
        _ = try drawText(cells, arena, &col, seg.text, seg.fg, seg.bg, seg.bold, cells.len - col);
    }
}

fn guestTargetLabel(mode: focus.Focus) []const u8 {
    return if (mode == .vm) "agent" else "vm";
}

fn drawBadge(cells: []Cell, arena: std.mem.Allocator, mode: focus.Focus) Error!void {
    var badge_buf: [badge_width]u8 = undefined;
    const badge_text = buildBadge(mode, &badge_buf);
    const style = badgeStyle(mode);
    var col: usize = 0;
    _ = try drawText(cells, arena, &col, badge_text, style.fg, style.bg, true, @min(cells.len, badge_width));
}

fn recordSegSpans(
    segs: []const Seg,
    start_col: usize,
    cells_len: usize,
    apr_idx: usize,
    unread_idx: usize,
    hitboxes: ?*Hitboxes,
) void {
    const hb = hitboxes orelse return;
    const sep_w = displayWidth(separator);
    var col = start_col;
    for (segs, 0..) |seg, idx| {
        if (idx > 0) {
            col += sep_w;
            if (col >= cells_len) return;
        }
        if (col >= cells_len) return;
        const seg_w = displayWidth(seg.text);
        const drawn = @min(seg_w, cells_len - col);
        if (drawn > 0) {
            if (idx == apr_idx) hb.apr = .{ .start = @intCast(col), .end = @intCast(col + drawn) };
            if (idx == unread_idx) hb.unread = .{ .start = @intCast(col), .end = @intCast(col + drawn) };
        }
        col += drawn;
        if (col >= cells_len) return;
    }
}

const VmView = struct {
    text: []const u8,
    color: Rgb,
};

fn renderStandard(
    cells: []Cell,
    arena: std.mem.Allocator,
    state: *const StatusBarState,
    sbx: []const u8,
    agent: []const u8,
    tpl: ?[]const u8,
    apr: []const u8,
    unread: []const u8,
    hints: []const u8,
    vm_view: ?VmView,
    hitboxes: ?*Hitboxes,
) Error!void {
    const theme = tokens.activeTheme();
    const base_bg = theme.surface_bar;
    try drawBadge(cells, arena, state.focus);

    const unread_seg = Seg{
        .text = unread,
        .fg = if (state.unread_count == 0) theme.success else theme.danger,
        .bg = base_bg,
        .bold = true,
    };
    const apr_seg = Seg{
        .text = apr,
        .fg = if (state.open_approvals == 0) theme.success else theme.warning,
        .bg = base_bg,
        .bold = true,
    };
    const offline_seg = Seg{ .text = "OFFLINE", .fg = theme.danger, .bg = theme.danger_bg, .bold = true };
    const hints_seg = Seg{ .text = hints, .fg = theme.text_secondary, .bg = base_bg };
    const stats_seg: ?Seg = if (vm_view) |vm| .{
        .text = vm.text,
        .fg = vm.color,
        .bg = base_bg,
    } else null;
    const width = cells.len;

    const sbx_w = displayWidth(sbx);
    const agent_w = displayWidth(agent);
    const tpl_w: usize = if (tpl) |t| displayWidth(t) else 0;
    const sep_w = displayWidth(separator);

    // Responsive drop order (layout-and-tokens §3): hints, VM metrics, template,
    // agent name, then sandbox ellipsis truncation. Badge, offline indicator,
    // and approval/unread counters are always preserved.
    var include_stats = stats_seg != null and !state.offline;
    var include_hints = true;
    var include_tpl = tpl != null;
    var include_agent = true;
    // Wide layouts (W >= 120) always retain the shortcut hints; narrower
    // standard layouts drop hints first to preserve template/agent/sandbox.
    const lock_hints = width >= 120;

    var right_buf: [5]Seg = undefined;
    var right_segs: []const Seg = &[_]Seg{};
    var apr_idx: usize = 0;
    var unread_idx: usize = 0;
    var right_start: usize = 0;
    var budget: usize = 0;
    var full_left = false;
    var placeable = false;

    while (true) {
        var rc: usize = 0;
        if (state.offline) {
            right_buf[rc] = offline_seg;
            rc += 1;
        }
        if (include_stats) {
            if (stats_seg) |stat| {
                right_buf[rc] = stat;
                rc += 1;
            }
        }
        apr_idx = rc;
        right_buf[rc] = apr_seg;
        rc += 1;
        unread_idx = rc;
        right_buf[rc] = unread_seg;
        rc += 1;
        if (include_hints) {
            right_buf[rc] = hints_seg;
            rc += 1;
        }
        right_segs = right_buf[0..rc];
        const right_width = segsWidth(right_segs);
        placeable = width > 10 and right_width < width and width - right_width > 10;
        if (placeable) {
            right_start = width - right_width;
            const avail = right_start - 10;
            budget = if (avail > 1) avail - 1 else avail;
            const left_agent_w: usize = if (include_agent) sep_w + agent_w else 0;
            const left_tpl_w: usize = if (include_tpl) sep_w + tpl_w else 0;
            const left_full_w = sbx_w + left_agent_w + left_tpl_w;
            if (budget >= left_full_w) {
                full_left = true;
                break;
            }
        }
        if (include_hints and !lock_hints) {
            include_hints = false;
            continue;
        }
        if (include_stats) {
            include_stats = false;
            continue;
        }
        if (include_tpl) {
            include_tpl = false;
            continue;
        }
        if (include_agent) {
            include_agent = false;
            continue;
        }
        break;
    }

    if (placeable) {
        var col: usize = 10;
        if (full_left) {
            _ = try drawText(cells, arena, &col, sbx, theme.text_primary, base_bg, true, sbx_w);
            if (include_agent) {
                _ = try drawText(cells, arena, &col, separator, theme.text_secondary, base_bg, false, sep_w);
                _ = try drawText(cells, arena, &col, agent, theme.text_primary, base_bg, false, agent_w);
                if (include_tpl) {
                    if (tpl) |t| {
                        _ = try drawText(cells, arena, &col, separator, theme.text_secondary, base_bg, false, sep_w);
                        _ = try drawText(cells, arena, &col, t, theme.text_secondary, base_bg, false, tpl_w);
                    }
                }
            }
        } else if (budget > 0) {
            try drawTextTruncated(cells, arena, &col, sbx, theme.text_primary, base_bg, true, budget);
        }
        recordSegSpans(right_segs, right_start, width, apr_idx, unread_idx, hitboxes);
        try drawSegsAt(cells, arena, right_start, right_segs);
    } else if (width > 10) {
        recordSegSpans(right_segs, 10, width, apr_idx, unread_idx, hitboxes);
        try drawSegsClipped(cells, arena, 10, right_segs);
    }
}

fn renderNarrow(
    cells: []Cell,
    arena: std.mem.Allocator,
    state: *const StatusBarState,
    sbx: []const u8,
    apr: []const u8,
    unread_short: []const u8,
    hitboxes: ?*Hitboxes,
) Error!void {
    const theme = tokens.activeTheme();
    const base_bg = theme.surface_bar;
    try drawBadge(cells, arena, state.focus);
    const offline_seg = Seg{ .text = "OFFLINE", .fg = theme.danger, .bg = theme.danger_bg, .bold = true };
    const apr_seg = Seg{
        .text = apr,
        .fg = if (state.open_approvals == 0) theme.success else theme.warning,
        .bg = base_bg,
        .bold = true,
    };
    const unread_seg = Seg{
        .text = unread_short,
        .fg = if (state.unread_count == 0) theme.success else theme.danger,
        .bg = base_bg,
        .bold = true,
    };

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
            try drawTextTruncated(cells, arena, &col, sbx, theme.text_primary, base_bg, true, text_avail);
        }
        const apr_idx: usize = if (state.offline) 1 else 0;
        const unread_idx: usize = apr_idx + 1;
        recordSegSpans(right_segs, right_start, width, apr_idx, unread_idx, hitboxes);
        try drawSegsAt(cells, arena, right_start, right_segs);
    } else if (width > 10) {
        const apr_idx: usize = if (state.offline) 1 else 0;
        const unread_idx: usize = apr_idx + 1;
        recordSegSpans(right_segs, 10, width, apr_idx, unread_idx, hitboxes);
        try drawSegsClipped(cells, arena, 10, right_segs);
    }
}

fn fillRow(
    outer_allocator: std.mem.Allocator,
    arena: std.mem.Allocator,
    cells: []Cell,
    state: *const StatusBarState,
    hitboxes: ?*Hitboxes,
) Error!void {
    const sbx = security.display.sanitizeUiText(outer_allocator, state.sandbox_name) catch return error.OutOfMemory;
    defer outer_allocator.free(sbx);
    const agent = security.display.sanitizeUiText(outer_allocator, state.agent_name) catch return error.OutOfMemory;
    defer outer_allocator.free(agent);

    var tpl_buf: ?[]u8 = null;
    defer if (tpl_buf) |t| outer_allocator.free(t);
    if (state.template_name) |raw_tpl| {
        const clean_tpl = security.display.sanitizeUiText(outer_allocator, raw_tpl) catch return error.OutOfMemory;
        defer outer_allocator.free(clean_tpl);
        if (clean_tpl.len > 0) {
            tpl_buf = std.fmt.allocPrint(outer_allocator, "tpl:{s}", .{clean_tpl}) catch return error.OutOfMemory;
        }
    }

    var host_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
    const host_canon = state.host_shortcut.canonical(&host_buf);
    const host_clean = security.display.sanitizeUiText(outer_allocator, host_canon) catch return error.OutOfMemory;
    defer outer_allocator.free(host_clean);
    var guest_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
    const guest_canon = state.guest_shortcut.canonical(&guest_buf);
    const guest_clean = security.display.sanitizeUiText(outer_allocator, guest_canon) catch return error.OutOfMemory;
    defer outer_allocator.free(guest_clean);
    var split_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
    const split_canon = state.split_shortcut.canonical(&split_buf);
    const split_clean = security.display.sanitizeUiText(outer_allocator, split_canon) catch return error.OutOfMemory;
    defer outer_allocator.free(split_clean);

    // Exact "host menu · guest <target> · split split" layout from layout-and-tokens.md §3.
    var hint_buf: [256]u8 = undefined;
    const final_hints = std.fmt.bufPrint(
        &hint_buf,
        "{s} menu{s}{s} {s}{s}{s} split",
        .{ host_clean, hint_separator, guest_clean, guestTargetLabel(state.focus), hint_separator, split_clean },
    ) catch "";

    var apr_buf: [64]u8 = undefined;
    const apr: []const u8 = if (state.open_approvals == 0)
        "✓ 0 apr"
    else
        std.fmt.bufPrint(&apr_buf, "▲ {d} apr", .{state.open_approvals}) catch "";
    var unread_buf: [64]u8 = undefined;
    const unread_full: []const u8 = if (state.unread_count == 0)
        "✓ 0 unread"
    else
        std.fmt.bufPrint(&unread_buf, "✕ {d} unread", .{state.unread_count}) catch "";
    var unread_short_buf: [64]u8 = undefined;
    const unread_short: []const u8 = if (state.unread_count == 0)
        "✓ 0"
    else
        std.fmt.bufPrint(&unread_short_buf, "✕ {d}", .{state.unread_count}) catch "";

    var vm_buf: [96]u8 = undefined;
    var vm_view: ?VmView = null;
    if (state.vm_stats) |stats| {
        const clean_stats = stats.format(&vm_buf);
        vm_view = .{
            .text = clean_stats,
            .color = stats.severityColor(tokens.activeTheme()),
        };
    }

    if (cells.len >= min_standard_width) {
        try renderStandard(cells, arena, state, sbx, agent, tpl_buf, apr, unread_full, final_hints, vm_view, hitboxes);
    } else {
        try renderNarrow(cells, arena, state, sbx, apr, unread_short, hitboxes);
    }
}

/// Render one sanitized, truecolor status bar row of exact width `width`.
/// @implements(TUI-BAR-001#b5874d76)
/// @implements(TUI-BAR-001.I5#7c76be02)
/// @implements(TUI-BAR-001.I1#58e6563a)
/// @implements(TUI-BAR-001.I2#7d6534ea)
/// @implements(TUI-BAR-001.I3#e7d8a4f3)
/// @implements(TUI-BAR-001.I4#42ff08dd)
/// @implements(TUI-BAR-001.S1#68b98bfe)
/// @implements(TUI-BAR-001.S2#ae4afd0f)
/// @implements(TUI-BAR-001.E1#181c5201)
pub fn renderRow(allocator: std.mem.Allocator, state: *const StatusBarState, width: u16) Error!Row {
    const cells = allocator.alloc(Cell, width) catch return error.OutOfMemory;
    errdefer allocator.free(cells);
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const theme = tokens.activeTheme();
    for (cells) |*cell| cell.* = .{ .fg = theme.text_primary, .bg = theme.surface_bar };
    try fillRow(allocator, arena.allocator(), cells, state, null);
    return .{ .cells = cells, .width = width, .arena = arena };
}

// ============================================================================
// Tests
// ============================================================================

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
    var renderer = StatusBarRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(root_win, &state);

    const bottom = screen.readCell(0, 23).?;
    try std.testing.expectEqualStrings("[", bottom.char.grapheme);
    try expectEqual(vaxis.Color{ .rgb = .{ 0x38, 0xbd, 0xf8 } }, bottom.style.bg);
    const above = screen.readCell(0, 22).?;
    try expectEqual(vaxis.Color.default, above.style.bg);
    const trailing = screen.readCell(79, 23).?;
    try expectEqual(vaxis.Color{ .rgb = .{ 0x11, 0x18, 0x27 } }, trailing.style.bg);
    for (9..80) |col| {
        const cell = screen.readCell(@intCast(col), 23).?;
        try expectEqual(vaxis.Color{ .rgb = .{ 0x11, 0x18, 0x27 } }, cell.style.bg);
    }
}

test "TUI-BAR-001.I2 badges are explicit with distinct dedicated truecolor tokens" {
    // @test(TUI-BAR-001.I2#7d6534ea)
    const allocator = std.testing.allocator;
    const Case = struct { mode: focus.Focus, label: []const u8, fg: Rgb, bg: Rgb };
    const cases = [_]Case{
        .{ .mode = .agent, .label = "AGENT", .fg = tokens.agent_badge_fg, .bg = tokens.agent_badge_bg },
        .{ .mode = .vm, .label = "VM", .fg = tokens.vm_badge_fg, .bg = tokens.vm_badge_bg },
        .{ .mode = .split, .label = "SPLIT", .fg = tokens.split_badge_fg, .bg = tokens.split_badge_bg },
        .{ .mode = .menu, .label = "MENU", .fg = tokens.menu_badge_fg, .bg = tokens.menu_badge_bg },
        .{ .mode = .dialog, .label = "DIALOG", .fg = tokens.dialog_badge_fg, .bg = tokens.dialog_badge_bg },
    };
    var backgrounds: [5]Rgb = undefined;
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
    // @test(TUI-BAR-001.I3#e7d8a4f3)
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
    var row = try renderRow(allocator, &state, 140);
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
    try expect(std.mem.indexOf(u8, text, "Alt+M menu · Alt+I vm · Alt+H split") != null);

    // Configured shortcuts are rendered dynamically and VM focus flips the guest label.
    state.focus = .vm;
    state.offline = false;
    state.host_shortcut = try config.shortcut.Chord.parse("Ctrl+Space");
    state.guest_shortcut = try config.shortcut.Chord.parse("Alt+V");
    state.split_shortcut = try config.shortcut.Chord.parse("Ctrl+F1");
    var row2 = try renderRow(allocator, &state, 140);
    defer row2.deinit(allocator);
    var buf2: [1024]u8 = undefined;
    const text2 = row2.rowText(&buf2);
    try expectSafeDisplay(text2);
    try expect(std.mem.indexOf(u8, text2, "Ctrl+Space menu · Alt+V agent") != null);
    try expect(std.mem.indexOf(u8, text2, "Ctrl+F1 split") != null);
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
    var row = try renderRow(allocator, &state, 120);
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
    var row2 = try renderRow(allocator, &state, 120);
    defer row2.deinit(allocator);
    var buf2: [1024]u8 = undefined;
    const text2 = row2.rowText(&buf2);
    try expect(std.mem.indexOf(u8, text2, "[  VM   ]") != null);
    try expect(row2.at(2).?.bg.eql(tokens.vm_badge_bg));
    try expect(std.mem.indexOf(u8, text2, "Alt+I agent · Alt+H split") != null);

    // SPLIT focus uses the dedicated SPLIT badge label/color and full shortcut hints.
    state.focus = .split;
    var row3 = try renderRow(allocator, &state, 100);
    defer row3.deinit(allocator);
    var buf3: [1024]u8 = undefined;
    const text3 = row3.rowText(&buf3);
    try expect(std.mem.indexOf(u8, text3, "[ SPLIT ]") != null);
    try expect(row3.at(2).?.bg.eql(tokens.split_badge_bg));
    try expect(row3.at(2).?.fg.eql(tokens.split_badge_fg));
    try expect(std.mem.indexOf(u8, text3, "Alt+M menu · Alt+I vm · Alt+H split") != null);
}

test "TUI-BAR-001.E1 narrow layout keeps priority segments, hides secondary and truncates with ellipsis" {
    // @test(TUI-BAR-001.E1#181c5201)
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
    var row = try renderRow(allocator, &state, 120);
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
    // @test(TUI-BAR-001.I3#e7d8a4f3)
    // @test(TUI-BAR-001.E1#181c5201)
    const testutil = @import("testutil");
    const Runner = struct {
        const modes = [_]focus.Focus{ .agent, .vm, .split, .menu, .dialog };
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
        const split_chords = [_]config.shortcut.Chord{
            config.config.default_split_shortcut,
            .{ .modifier = .alt, .key = .{ .kind = .char, .value = 'S' } },
            .{ .modifier = .ctrl, .key = .{ .kind = .space } },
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
                .split_shortcut = split_chords[rng.uintLessThan(usize, split_chords.len)],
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
                .split => "SPLIT",
                .menu => "MENU",
                .dialog => "DIALOG",
            };
            if (width >= 9) {
                try expect(std.mem.indexOf(u8, text, badge_label) != null);
            }
            if (width >= 80) {
                try expect(std.mem.indexOf(u8, text, " apr") != null);
                try expect(std.mem.indexOf(u8, text, " unread") != null);
                if (width >= 120) {
                    try expect(std.mem.indexOf(u8, text, " menu · ") != null);
                }
                if (state.open_approvals == 0) {
                    try expect(std.mem.indexOf(u8, text, "✓ 0 apr") != null);
                } else {
                    try expect(std.mem.indexOf(u8, text, "▲ ") != null);
                }
                if (state.unread_count == 0) {
                    try expect(std.mem.indexOf(u8, text, "✓ 0 unread") != null);
                } else {
                    try expect(std.mem.indexOf(u8, text, "✕ ") != null);
                }
                if (state.offline) try expect(std.mem.indexOf(u8, text, "OFFLINE") != null);
            } else if (width >= 48) {
                try expect(std.mem.indexOf(u8, text, " apr") != null);
                if (state.open_approvals == 0) {
                    try expect(std.mem.indexOf(u8, text, "✓ 0 apr") != null);
                } else {
                    try expect(std.mem.indexOf(u8, text, "▲ ") != null);
                }
                if (state.unread_count == 0) {
                    try expect(std.mem.indexOf(u8, text, "✓ 0") != null);
                } else {
                    try expect(std.mem.indexOf(u8, text, "✕ ") != null);
                }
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

fn expectRowCellInvariants(row: *const Row) !void {
    var sum: usize = 0;
    for (row.cells, 0..) |cell, idx| {
        try expect(cell.width == 0 or cell.width == 1 or cell.width == 2);
        sum += cell.width;
        if (cell.continuation) {
            try expectEqual(@as(u8, 0), cell.width);
            try expectEqual(@as(usize, 0), cell.text().len);
            try expect(idx > 0);
            try expectEqual(@as(u8, 2), row.cells[idx - 1].width);
        } else {
            try expect(cell.grapheme.len > 0);
            try expect(std.unicode.utf8ValidateSlice(cell.grapheme));
            if (cell.width == 2) {
                try expect(idx + 1 < row.cells.len);
                try expect(row.cells[idx + 1].continuation);
            }
        }
    }
    try expectEqual(row.cells.len, sum);
}

fn findGrapheme(cells: []const Cell, needle: []const u8) ?usize {
    for (cells, 0..) |cell, idx| {
        if (!cell.continuation and std.mem.eql(u8, cell.grapheme, needle)) return idx;
    }
    return null;
}

test "TUI-BAR-001.I3 I4 UTF-8, CJK/emoji and combining marks render with real display columns" {
    // @test(TUI-BAR-001.I3#e7d8a4f3)
    // @test(TUI-BAR-001.I4#42ff08dd)
    const allocator = std.testing.allocator;
    const state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "café.yaml",
        .agent_name = "日本語",
        .template_name = "🚀e\u{0301}.yaml",
        .open_approvals = 2,
        .unread_count = 5,
    };
    var row = try renderRow(allocator, &state, 120);
    defer row.deinit(allocator);
    try expectRowCellInvariants(&row);
    var buf: [2048]u8 = undefined;
    const text = row.rowText(&buf);
    try expectSafeDisplay(text);
    try expect(std.mem.indexOf(u8, text, "café.yaml") != null);
    try expect(std.mem.indexOf(u8, text, "日本語") != null);
    try expect(std.mem.indexOf(u8, text, "tpl:🚀e\u{0301}.yaml") != null);
    try expect(std.mem.indexOfScalar(u8, text, '?') == null);

    const ri = findGrapheme(row.cells, "日").?;
    try expectEqual(@as(u8, 2), row.cells[ri].width);
    try expect(row.cells[ri + 1].continuation);
    const ro = findGrapheme(row.cells, "🚀").?;
    try expectEqual(@as(u8, 2), row.cells[ro].width);
    try expect(row.cells[ro + 1].continuation);
    const e_acute = findGrapheme(row.cells, "e\u{0301}").?;
    try expectEqual(@as(u8, 1), row.cells[e_acute].width);
    try expect(!row.cells[e_acute].continuation);
    try std.testing.expectEqualStrings(".", row.cells[e_acute + 1].grapheme);

    // drawIntoWindow must preserve the exact UTF-8 slices and explicit vaxis widths.
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 5, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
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
    var renderer = StatusBarRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(win, &state);

    const bottom_row: u16 = screen.height - 1;
    var found_cjk = false;
    var found_rocket = false;
    var found_combining = false;
    for (0..screen.width) |col| {
        const cell = screen.readCell(@intCast(col), bottom_row).?;
        try expect(std.unicode.utf8ValidateSlice(cell.char.grapheme));
        if (std.mem.eql(u8, cell.char.grapheme, "日")) {
            try expectEqual(@as(u8, 2), cell.char.width);
            const spacer = screen.readCell(@intCast(col + 1), bottom_row).?;
            try std.testing.expectEqualStrings(" ", spacer.char.grapheme);
            found_cjk = true;
        }
        if (std.mem.eql(u8, cell.char.grapheme, "🚀")) {
            try expectEqual(@as(u8, 2), cell.char.width);
            found_rocket = true;
        }
        if (std.mem.eql(u8, cell.char.grapheme, "e\u{0301}")) {
            try expectEqual(@as(u8, 1), cell.char.width);
            found_combining = true;
        }
        try expect(!std.mem.eql(u8, cell.char.grapheme, "?"));
    }
    try expect(found_cjk);
    try expect(found_rocket);
    try expect(found_combining);
}

test "TUI-BAR-001.E1 I4 wide glyph truncation never splits or overflows at narrow widths" {
    // @test(TUI-BAR-001.E1#181c5201)
    // @test(TUI-BAR-001.I4#42ff08dd)
    const allocator = std.testing.allocator;
    const state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "日本語日本語",
        .agent_name = "opencode",
        .open_approvals = 0,
        .unread_count = 0,
    };
    var saw_boundary_ellipsis = false;
    for (1..80) |width_usize| {
        const width: u16 = @intCast(width_usize);
        var row = try renderRow(allocator, &state, width);
        defer row.deinit(allocator);
        try expectRowCellInvariants(&row);
        var buf: [1024]u8 = undefined;
        const text = row.rowText(&buf);
        try expectSafeDisplay(text);
        if (width <= 10) {
            try expect(std.mem.indexOf(u8, text, "日") == null);
            continue;
        }
        // At the narrow boundary where only one column precedes the ellipsis,
        // the two-column glyph is omitted rather than split across columns.
        if (std.mem.indexOf(u8, text, "…") != null and std.mem.indexOf(u8, text, "日") == null) {
            saw_boundary_ellipsis = true;
        }
    }
    try expect(saw_boundary_ellipsis);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 3, .cols = 30, .x_pixel = 0, .y_pixel = 0 });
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
    var renderer = StatusBarRenderer.init(allocator);
    defer renderer.deinit();
    // Width 30 narrow layout leaves only 3 columns for sandbox text: one 2-column
    // glyph plus ellipsis, never a spill into adjacent segments.
    try renderer.drawIntoWindow(win, &state);
    var found_ellipsis = false;
    for (0..30) |col| {
        const cell = screen.readCell(@intCast(col), 2).?;
        if (std.mem.eql(u8, cell.char.grapheme, "…")) found_ellipsis = true;
        // No wide glyph may start in the final column (it would overflow width W).
        if (cell.char.width == 2) try expect(col + 2 <= 30);
    }
    try expect(found_ellipsis);
}

test "TUI-BAR-001.I3 template label is omitted when empty or sanitizes to empty" {
    // @test(TUI-BAR-001.I3#e7d8a4f3)
    const allocator = std.testing.allocator;
    const empty = StatusBarState{ .sandbox_name = "box", .agent_name = "agent", .template_name = "" };
    var row1 = try renderRow(allocator, &empty, 100);
    defer row1.deinit(allocator);
    var buf1: [512]u8 = undefined;
    try expect(std.mem.indexOf(u8, row1.rowText(&buf1), "tpl:") == null);

    const stripped = StatusBarState{ .sandbox_name = "box", .agent_name = "agent", .template_name = "\x1b[31m\x07" };
    var row2 = try renderRow(allocator, &stripped, 100);
    defer row2.deinit(allocator);
    var buf2: [512]u8 = undefined;
    try expect(std.mem.indexOf(u8, row2.rowText(&buf2), "tpl:") == null);
}

test "TUI-BAR-001.I4 property: UTF-8/wide/combining states render and draw with zero overflow" {
    // @test(TUI-BAR-001.I4#42ff08dd)
    // @test(TUI-BAR-001.E1#181c5201)
    const testutil = @import("testutil");
    const Runner = struct {
        const samples = [_][]const u8{ "café.yaml", "日本語", "🚀", "e\u{0301}", "日本語🚀e\u{0301}.yaml" };
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const width = rng.intRangeAtMost(u16, 1, 200);
            const sbx = samples[rng.uintLessThan(usize, samples.len)];
            const agent = samples[rng.uintLessThan(usize, samples.len)];
            const tpl = if (rng.boolean()) samples[rng.uintLessThan(usize, samples.len)] else null;
            const state = StatusBarState{
                .focus = .agent,
                .sandbox_name = sbx,
                .agent_name = agent,
                .template_name = tpl,
                .offline = rng.boolean(),
                .open_approvals = rng.uintLessThan(u32, 100),
                .unread_count = rng.uintLessThan(u32, 100),
            };
            var row = try renderRow(allocator, &state, width);
            defer row.deinit(allocator);
            try expectRowCellInvariants(&row);
            var buf: [2048]u8 = undefined;
            const text = row.rowText(&buf);
            try expectSafeDisplay(text);
            try expect(std.mem.indexOfScalar(u8, text, '?') == null);

            var screen = try vaxis.Screen.init(allocator, .{ .rows = 3, .cols = width, .x_pixel = 0, .y_pixel = 0 });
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
            var renderer = StatusBarRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(win, &state);
            for (0..screen.width) |col| {
                const cell = screen.readCell(@intCast(col), 2).?;
                try expect(std.unicode.utf8ValidateSlice(cell.char.grapheme));
                try expect(std.mem.indexOfScalar(u8, cell.char.grapheme, '?') == null);
                try expect(cell.char.width == 1 or cell.char.width == 2);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TUI-BAR-001.I5 records exact apr/unread column hitboxes on row H-1 standard and narrow" {
    // @test(TUI-BAR-001.I5#7c76be02)
    const allocator = std.testing.allocator;
    const Case = struct {
        width: u16,
        state: StatusBarState,
        apr_text: []const u8,
        unread_text: []const u8,
        apr_fg: Rgb,
        unread_fg: Rgb,
    };
    const cases = [_]Case{
        .{ .width = 100, .state = .{
            .focus = .agent,
            .sandbox_name = "claude-demo",
            .agent_name = "claude",
            .template_name = "zig.yaml",
            .open_approvals = 2,
            .unread_count = 5,
        }, .apr_text = "▲ 2 apr", .unread_text = "✕ 5 unread", .apr_fg = tokens.warning_color, .unread_fg = tokens.danger_color },
        .{ .width = 100, .state = .{
            .focus = .agent,
            .sandbox_name = "claude-demo",
            .agent_name = "claude",
            .open_approvals = 0,
            .unread_count = 0,
        }, .apr_text = "✓ 0 apr", .unread_text = "✓ 0 unread", .apr_fg = tokens.success_color, .unread_fg = tokens.success_color },
        .{ .width = 55, .state = .{
            .focus = .vm,
            .sandbox_name = "claude-demo-long-box",
            .agent_name = "opencode",
            .offline = true,
            .open_approvals = 12,
            .unread_count = 7,
        }, .apr_text = "▲ 12 apr", .unread_text = "✕ 7", .apr_fg = tokens.warning_color, .unread_fg = tokens.danger_color },
        .{ .width = 55, .state = .{
            .focus = .vm,
            .sandbox_name = "claude-demo-long-box",
            .agent_name = "opencode",
            .offline = true,
            .open_approvals = 0,
            .unread_count = 0,
        }, .apr_text = "✓ 0 apr", .unread_text = "✓ 0", .apr_fg = tokens.success_color, .unread_fg = tokens.success_color },
    };
    for (cases) |case| {
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 4, .cols = case.width, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        var renderer = StatusBarRenderer.init(allocator);
        defer renderer.deinit();
        try renderer.drawIntoWindow(rootWindow(&screen), &case.state);
        const row: u16 = 3;
        const apr_span = renderer.hitboxes.apr orelse return error.TestUnexpectedResult;
        const unread_span = renderer.hitboxes.unread orelse return error.TestUnexpectedResult;
        try expectEqual(row, renderer.hitboxes.row);
        try std.testing.expect(apr_span.end > apr_span.start);
        try std.testing.expect(unread_span.end > unread_span.start);
        try expect(screen.readCell(apr_span.start, row).?.style.fg.eql(case.apr_fg.toVaxis()));
        try expect(screen.readCell(unread_span.start, row).?.style.fg.eql(case.unread_fg.toVaxis()));

        var apr_buf: [64]u8 = undefined;
        var used: usize = 0;
        var col = apr_span.start;
        while (col < apr_span.end) : (col += 1) {
            const g = screen.readCell(col, row).?.char.grapheme;
            @memcpy(apr_buf[used..][0..g.len], g);
            used += g.len;
        }
        const apr_text = apr_buf[0..used];
        try std.testing.expectEqualStrings(case.apr_text, apr_text);

        var unread_buf: [64]u8 = undefined;
        used = 0;
        col = unread_span.start;
        while (col < unread_span.end) : (col += 1) {
            const g = screen.readCell(col, row).?.char.grapheme;
            @memcpy(unread_buf[used..][0..g.len], g);
            used += g.len;
        }
        const unread_text = unread_buf[0..used];
        try std.testing.expectEqualStrings(case.unread_text, unread_text);

        try expect(renderer.hitTestApprovalsOrUnread(apr_span.start, row));
        try expect(renderer.hitTestApprovalsOrUnread(apr_span.end - 1, row));
        try expect(!renderer.hitTestApprovalsOrUnread(apr_span.end, row));
        try expect(renderer.hitTestApprovalsOrUnread(unread_span.start, row));
        try expect(renderer.hitTestApprovalsOrUnread(unread_span.end - 1, row));
        try expect(!renderer.hitTestApprovalsOrUnread(unread_span.end, row));
        try expect(!renderer.hitTestApprovalsOrUnread(apr_span.start, row - 1));
        try expect(!renderer.hitTestApprovalsOrUnread(0, row));
    }
}

test "TUI-BAR-001.I5 offsets recorded hitbox column spans by win.x_off" {
    // @test(TUI-BAR-001.I5#7c76be02)
    const allocator = std.testing.allocator;
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 6, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const win = vaxis.Window{
        .x_off = 12,
        .y_off = 1,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = 80,
        .height = 2,
        .screen = &screen,
    };
    const state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "claude-demo",
        .agent_name = "claude",
        .open_approvals = 2,
        .unread_count = 5,
    };
    var renderer = StatusBarRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(win, &state);
    const row: u16 = 2;
    try expectEqual(row, renderer.hitboxes.row);
    const apr_span = renderer.hitboxes.apr orelse return error.TestUnexpectedResult;
    const unread_span = renderer.hitboxes.unread orelse return error.TestUnexpectedResult;
    try expect(apr_span.start >= 12);
    try expect(unread_span.start >= 12);
    try std.testing.expectEqualStrings("▲", screen.readCell(apr_span.start, row).?.char.grapheme);
    try std.testing.expectEqualStrings("✕", screen.readCell(unread_span.start, row).?.char.grapheme);
    try expect(renderer.hitTestApprovalsOrUnread(apr_span.start, row));
    try expect(renderer.hitTestApprovalsOrUnread(unread_span.start, row));
    try expect(!renderer.hitTestApprovalsOrUnread(apr_span.start - 12, row));
}

test "TUI-BAR-001.S4 I6 responsive VM CPU/MEM metrics show wide, hide narrow/offline, and tint thresholds" {
    // @test(TUI-BAR-001.S4#8f4fde26)
    // @test(TUI-BAR-001.I6#77931dc0)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    tokens.setActiveTheme(tokens.dark_theme);

    const gib: u64 = 1024 * 1024 * 1024;
    const base_state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "claude-demo",
        .agent_name = "claude",
        .open_approvals = 2,
        .unread_count = 5,
        .vm_stats = .{
            .cpu_percent = 18,
            .mem_used_bytes = 1_288_490_188, // 1.2G
            .mem_total_bytes = 8 * gib,
        },
    };
    var wide = try renderRow(allocator, &base_state, 140);
    defer wide.deinit(allocator);
    var wide_buf: [2048]u8 = undefined;
    const wide_text = wide.rowText(&wide_buf);
    try expect(std.mem.indexOf(u8, wide_text, "CPU 18%") != null);
    try expect(std.mem.indexOf(u8, wide_text, "MEM 1.2/8.0G") != null);
    try expect(std.mem.indexOf(u8, wide_text, "claude-demo") != null);
    try expect(std.mem.indexOf(u8, wide_text, "▲ 2 apr") != null);
    try expect(std.mem.indexOf(u8, wide_text, "✕ 5 unread") != null);

    // 78 columns hides VM metrics cleanly while preserving badge/sandbox/counters.
    var narrow = try renderRow(allocator, &base_state, 78);
    defer narrow.deinit(allocator);
    var narrow_buf: [2048]u8 = undefined;
    const narrow_text = narrow.rowText(&narrow_buf);
    try expect(std.mem.indexOf(u8, narrow_text, "CPU") == null);
    try expect(std.mem.indexOf(u8, narrow_text, "MEM") == null);
    try expect(std.mem.indexOf(u8, narrow_text, "AGENT") != null);
    try expect(std.mem.indexOf(u8, narrow_text, "claude-demo") != null);
    try expect(std.mem.indexOf(u8, narrow_text, "▲ 2 apr") != null);
    try expect(std.mem.indexOf(u8, narrow_text, "✕ 5") != null);

    // Offline hides metrics even on wide terminals.
    var offline_state = base_state;
    offline_state.offline = true;
    var offline_row = try renderRow(allocator, &offline_state, 140);
    defer offline_row.deinit(allocator);
    var offline_buf: [2048]u8 = undefined;
    const offline_text = offline_row.rowText(&offline_buf);
    try expect(std.mem.indexOf(u8, offline_text, "CPU") == null);
    try expect(std.mem.indexOf(u8, offline_text, "OFFLINE") != null);

    // >= 80% is warning-tinted, >= 95% is danger-tinted.
    var warning_state = base_state;
    warning_state.open_approvals = 0;
    warning_state.unread_count = 0;
    warning_state.vm_stats = .{
        .cpu_percent = 85,
        .mem_used_bytes = 2 * gib,
        .mem_total_bytes = 8 * gib,
    };
    var warn_row = try renderRow(allocator, &warning_state, 140);
    defer warn_row.deinit(allocator);
    var saw_warning = false;
    for (warn_row.cells) |cell| {
        if (cell.fg.eql(tokens.dark_theme.warning)) saw_warning = true;
    }
    try expect(saw_warning);
    var warn_buf: [2048]u8 = undefined;
    try expect(std.mem.indexOf(u8, warn_row.rowText(&warn_buf), "CPU 85%") != null);

    var danger_state = base_state;
    danger_state.open_approvals = 0;
    danger_state.unread_count = 0;
    danger_state.vm_stats = .{
        .cpu_percent = 10,
        .mem_used_bytes = 8_300_000_000, // ~7.7G / 8G > 95%
        .mem_total_bytes = 8 * gib,
    };
    var danger_row = try renderRow(allocator, &danger_state, 140);
    defer danger_row.deinit(allocator);
    var saw_danger = false;
    for (danger_row.cells) |cell| {
        if (cell.fg.eql(tokens.dark_theme.danger)) saw_danger = true;
    }
    try expect(saw_danger);
    var danger_buf: [2048]u8 = undefined;
    try expect(std.mem.indexOf(u8, danger_row.rowText(&danger_buf), "MEM 7.7/8.0G") != null);

    // Null sample hides metrics entirely.
    var no_stats = base_state;
    no_stats.vm_stats = null;
    var none_row = try renderRow(allocator, &no_stats, 140);
    defer none_row.deinit(allocator);
    var none_buf: [2048]u8 = undefined;
    const none_text = none_row.rowText(&none_buf);
    try expect(std.mem.indexOf(u8, none_text, "CPU") == null);
    try expect(std.mem.indexOf(u8, none_text, "MEM") == null);
}

test "TUI-BAR-001.TUI-THM-001 status bar follows active light theme surfaces and badges" {
    // @test(TUI-BAR-001.I2#7d6534ea)
    // @test(TUI-THM-001.I3#ef739505)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    tokens.setActiveTheme(tokens.light_theme);

    const state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "claude-demo",
        .agent_name = "claude",
        .open_approvals = 2,
        .unread_count = 5,
    };
    var row = try renderRow(allocator, &state, 100);
    defer row.deinit(allocator);
    try expect(row.at(2).?.bg.eql(tokens.light_theme.agent_badge_bg));
    try expect(row.at(99).?.bg.eql(tokens.light_theme.surface_bar));
    const text_theme = tokens.light_theme;
    try expect(!text_theme.surface_bar.eql(tokens.dark_theme.surface_bar));
    try expect(!text_theme.surface_bar.eql(text_theme.surface_panel));
    try expect(row.at(15).?.fg.eql(tokens.light_theme.text_primary));
    try expect(row.at(15).?.bold);
}

test "TUI-BAR-001.VmStats format handles MiB, non-finite floats, and clamps CPU values" {
    var buf: [96]u8 = undefined;
    const mib_stats = VmStats{
        .cpu_percent = 0.4,
        .mem_used_bytes = 256 * 1024 * 1024,
        .mem_total_bytes = 512 * 1024 * 1024,
    };
    try std.testing.expectEqualStrings("CPU 0% \u{00B7} MEM 256.0/512.0M", mib_stats.format(&buf));
    const clamped = VmStats{ .cpu_percent = 12345, .mem_used_bytes = 0, .mem_total_bytes = 1024 * 1024 * 1024 };
    try expect(std.mem.indexOf(u8, clamped.format(&buf), "CPU 9999%") != null);
    try expectEqual(@as(f64, 12345), clamped.peakPercent());
    const nan_stats = VmStats{ .cpu_percent = std.math.nan(f32), .mem_used_bytes = 0, .mem_total_bytes = 1024 * 1024 * 1024 };
    try expect(std.mem.indexOf(u8, nan_stats.format(&buf), "CPU 0%") != null);
    try expectEqual(@as(f64, 0), nan_stats.peakPercent());
    try expectEqual(tokens.light_theme.warning, (VmStats{ .cpu_percent = 80 }).severityColor(tokens.light_theme));
    try expectEqual(tokens.light_theme.danger, (VmStats{ .cpu_percent = 95 }).severityColor(tokens.light_theme));
    try expectEqual(tokens.light_theme.text_secondary, (VmStats{ .cpu_percent = 79.9 }).severityColor(tokens.light_theme));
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
                .vm_stats = .{
                    .cpu_percent = 18,
                    .mem_used_bytes = 1_288_490_188,
                    .mem_total_bytes = 8 * 1024 * 1024 * 1024,
                },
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
            var renderer = StatusBarRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(win, &state);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "TUI-BAR-001.I2 SPLIT badge renders active theme tokens into vaxis across dark and light" {
    // @test(TUI-BAR-001.I2#7d6534ea)
    // @test(TUI-BAR-001.I3#e7d8a4f3)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);

    const themes = [_]tokens.Theme{ tokens.dark_theme, tokens.light_theme };
    for (themes) |theme| {
        tokens.setActiveTheme(theme);
        const state = StatusBarState{
            .focus = .split,
            .sandbox_name = "claude-demo",
            .agent_name = "claude",
            .open_approvals = 0,
            .unread_count = 0,
        };
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 4, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        var renderer = StatusBarRenderer.init(allocator);
        defer renderer.deinit();
        try renderer.drawIntoWindow(rootWindow(&screen), &state);

        const row: u16 = screen.height - 1;
        var buf: [4096]u8 = undefined;
        var used: usize = 0;
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const g = screen.readCell(col, row).?.char.grapheme;
            if (used + g.len <= buf.len) {
                @memcpy(buf[used..][0..g.len], g);
                used += g.len;
            }
        }
        const text = buf[0..used];
        try expect(std.mem.indexOf(u8, text, "[ SPLIT ]") != null);
        try expect(std.mem.indexOf(u8, text, "Alt+M menu · Alt+I vm · Alt+H split") != null);
        const badge_cell = screen.readCell(1, row).?;
        try expect(badge_cell.style.fg.eql(theme.split_badge_fg.toVaxis()));
        try expect(badge_cell.style.bg.eql(theme.split_badge_bg.toVaxis()));
        try expect(badge_cell.style.bold);
        try expect(screen.readCell(99, row).?.style.bg.eql(theme.surface_bar.toVaxis()));
    }
}

test "REVIEW-BUG tui status bar drops template before hints and metrics" {
    const allocator = std.testing.allocator;
    const state = StatusBarState{
        .focus = .agent,
        .sandbox_name = "claude-demo",
        .agent_name = "claude",
        .template_name = "zig.yaml",
        .open_approvals = 2,
        .unread_count = 5,
    };
    var row = try renderRow(allocator, &state, 80);
    defer row.deinit(allocator);
    var buf: [512]u8 = undefined;
    const text = row.rowText(&buf);
    try std.testing.expect(std.mem.indexOf(u8, text, "tpl:zig.yaml") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "Alt+M menu") == null);
}
