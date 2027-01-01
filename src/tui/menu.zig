const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const focus = @import("focus.zig");
const tokens = @import("tokens.zig");

/// Minimum host terminal columns before size guard pauses PTY draws (`TRM-RND-001.E1`).
pub const min_cols: u16 = 10;
/// Minimum host terminal rows before size guard pauses PTY draws (`TRM-RND-001.E1`).
pub const min_rows: u16 = 2;

/// Host terminal width at which the host action menu uses its wide 2-column grid.
pub const wide_min_cols: u16 = 72;
/// Row count for the wide (`W >= 72`) rounded menu panel.
pub const wide_rows: u16 = 8;
/// Row count for the narrow (`W < 72`) rounded menu panel.
pub const narrow_rows: u16 = 12;

/// 24-bit truecolor RGB token (shared palette from tokens.zig).
pub const Rgb = tokens.Rgb;
/// MENU accent / header title (`#facc15` dark default).
pub const menu_border_color = tokens.menu_border_color;
/// High-contrast menu panel border (active-theme `border_menu` dark default).
pub const panel_border_color = tokens.dark_theme.border_menu;
/// MENU keycap chip background (active-theme `surface_selection` dark default).
pub const keycap_bg_color = tokens.dark_theme.surface_selection;
/// MENU dock background (`#222c44` dark default).
pub const menu_bg_color = tokens.menu_bg_color;
/// MENU badge chip background (`#facc15`).
pub const menu_badge_bg = tokens.menu_badge_bg;
/// MENU badge chip foreground (`#1f1603`).
pub const menu_badge_fg = tokens.menu_badge_fg;
/// Primary text (`#e4e8f5`).
pub const text_primary = tokens.text_primary;
/// Secondary text (`#8892b0`).
pub const text_secondary = tokens.text_secondary;
/// Approvals / warning accent (`#fbbf24`).
pub const warning_color = tokens.warning_color;
/// Blocked / destructive / offline accent (`#f87171`).
pub const danger_color = tokens.danger_color;
/// Success / RW accent (`#4ade80`).
pub const success_color = tokens.success_color;
/// Standard modal dialog border (`#22d3ee`).
pub const dialog_border_color = tokens.dialog_border_color;
/// Standard modal dialog background (`#151925`).
pub const dialog_bg_color = tokens.dialog_bg_color;

/// Single Unicode cell with truecolor foreground, background and attributes.
pub const Cell = struct {
    grapheme: []const u8 = " ",
    width: u8 = 1,
    fg: Rgb = text_primary,
    bg: Rgb = menu_bg_color,
    bold: bool = false,
    dim: bool = false,
    continuation: bool = false,
};

/// Rendered menu cell grid owned by the caller via `deinit`.
pub const Frame = struct {
    cells: []Cell,
    width: u16,
    height: u16,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *Frame, allocator: std.mem.Allocator) void {
        self.arena.deinit();
        allocator.free(self.cells);
        self.* = undefined;
    }

    pub fn at(self: *const Frame, col: u16, row: u16) ?Cell {
        if (col >= self.width or row >= self.height) return null;
        return self.cells[@as(usize, row) * self.width + col];
    }

    /// Extract a row's UTF-8 text into caller buffer (for assertions & debugging).
    pub fn rowText(self: *const Frame, row: u16, dest: []u8) []const u8 {
        if (row >= self.height) return dest[0..0];
        var len: usize = 0;
        var col: u16 = 0;
        while (col < self.width) : (col += 1) {
            const cell = self.cells[@as(usize, row) * self.width + col];
            if (cell.continuation) continue;
            if (len + cell.grapheme.len > dest.len) break;
            @memcpy(dest[len..][0..cell.grapheme.len], cell.grapheme);
            len += cell.grapheme.len;
        }
        return dest[0..len];
    }
};

/// Live badge counters shown on menu items (updated by events without focus changes).
pub const Counts = struct {
    open_approvals: u32 = 0,
    unread_count: u32 = 0,
    blocked_hosts: u32 = 0,
    secret_count: u32 = 0,
    mount_count: u32 = 0,
    skills_count: u32 = 0,
};

/// Identifiers for dialog menu rows (`a`, `n`, `s`, `f`, `e`, `k`, `t`, `c`) plus close.
pub const ItemId = enum { approvals, network, secrets, folders, editor, skills, theme, settings, close };

/// Static descriptor for one menu row.
pub const ItemSpec = struct {
    id: ItemId,
    key_char: u8,
    label: []const u8,
    dialog_kind: ?focus.DialogKind,
};

pub const menu_items = [_]ItemSpec{
    .{ .id = .approvals, .key_char = 'a', .label = "Approvals & Notifs", .dialog_kind = .approvals },
    .{ .id = .network, .key_char = 'n', .label = "Network Policy", .dialog_kind = .network },
    .{ .id = .secrets, .key_char = 's', .label = "Secrets", .dialog_kind = .secrets },
    .{ .id = .folders, .key_char = 'f', .label = "Folders", .dialog_kind = .folders },
    .{ .id = .theme, .key_char = 't', .label = "Theme", .dialog_kind = .theme },
    .{ .id = .editor, .key_char = 'e', .label = "Edit sbxenv.yaml", .dialog_kind = .editor },
    .{ .id = .skills, .key_char = 'k', .label = "Skills Store", .dialog_kind = .skills },
    .{ .id = .settings, .key_char = 'c', .label = "Settings", .dialog_kind = .settings },
};

/// Number of dialog menu rows (8).
pub const item_count = menu_items.len;
/// Legacy wide-panel row count alias.
pub const menu_total_rows: u16 = wide_rows;

/// Map a menu key char to its target dialog kind, if assigned.
pub fn dialogKindForChar(ch: u8) ?focus.DialogKind {
    return focus.DialogKind.fromMenuChar(ch);
}

/// Dynamic chrome context for the `which-key`-style menu header and footer.
pub const Context = struct {
    sandbox_name: []const u8 = "",
    host_shortcut_label: []const u8 = "Alt+M",
    guest_shortcut_label: []const u8 = "Alt+I",
    return_target: focus.PtyTarget = .agent,
};

/// Explicit error set for menu rendering and drawing.
pub const Error = error{OutOfMemory};

/// Panel row count for a host terminal width (wide 2-col vs narrow 1-col).
pub fn menuRows(host_cols: u16) u16 {
    return if (host_cols >= wide_min_cols) wide_rows else narrow_rows;
}

const StyleSeg = struct {
    text: []const u8,
    fg: Rgb,
    bg: Rgb = tokens.dark_theme.surface_elevated,
    bold: bool = false,
    dim: bool = false,
};

const Badges = struct {
    apr: []const u8,
    apr_fg: Rgb,
    unread: []const u8,
    unread_fg: Rgb,
    network: []const u8,
    network_fg: Rgb,
    secrets: ?[]const u8,
    folders: []const u8,
    skills: ?[]const u8,
};

const RenderTarget = struct {
    cells: []Cell,
    width: u16,
    height: u16,
    arena: std.mem.Allocator,
};

fn textWidth(text: []const u8) u16 {
    var total: usize = 0;
    var it = vaxis.unicode.graphemeIterator(text);
    while (it.next()) |g| {
        const bytes = text[g.start .. g.start + g.len];
        total += vaxis.gwidth.gwidth(bytes, .unicode);
    }
    return @intCast(@min(total, std.math.maxInt(u16)));
}

fn putGlyph(
    t: RenderTarget,
    col: u16,
    row: u16,
    glyph: []const u8,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
) Error!void {
    if (col >= t.width or row >= t.height) return;
    const copy = t.arena.dupe(u8, glyph) catch return error.OutOfMemory;
    t.cells[@as(usize, row) * t.width + col] = .{
        .grapheme = copy,
        .width = 1,
        .fg = fg,
        .bg = bg,
        .bold = bold,
    };
}

fn writeText(
    t: RenderTarget,
    col_in: u16,
    row: u16,
    max_cols: u16,
    text: []const u8,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    dim: bool,
) Error!u16 {
    if (max_cols == 0 or row >= t.height or col_in >= t.width) return 0;
    const limit = @min(max_cols, t.width - col_in);
    var it = vaxis.unicode.graphemeIterator(text);
    var col = col_in;
    var written: u16 = 0;
    while (it.next()) |g| {
        const bytes = text[g.start .. g.start + g.len];
        const w_raw: usize = vaxis.gwidth.gwidth(bytes, .unicode);
        if (w_raw == 0 or w_raw > 2) continue;
        const w: u16 = @intCast(w_raw);
        if (w > limit - written) break;
        if (col + w > t.width) break;
        const copy = t.arena.dupe(u8, bytes) catch return error.OutOfMemory;
        t.cells[@as(usize, row) * t.width + col] = .{
            .grapheme = copy,
            .width = @intCast(w),
            .fg = fg,
            .bg = bg,
            .bold = bold,
            .dim = dim,
        };
        if (w == 2) {
            t.cells[@as(usize, row) * t.width + col + 1] = .{
                .grapheme = " ",
                .width = 0,
                .fg = fg,
                .bg = bg,
                .bold = bold,
                .dim = dim,
                .continuation = true,
            };
        }
        col += w;
        written += w;
    }
    return written;
}

fn writeTextClipped(
    t: RenderTarget,
    col: u16,
    row: u16,
    text: []const u8,
    max_cols: u16,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    dim: bool,
) Error!void {
    if (max_cols == 0) return;
    if (textWidth(text) <= max_cols) {
        _ = try writeText(t, col, row, max_cols, text, fg, bg, bold, dim);
        return;
    }
    if (max_cols <= 1) {
        try putGlyph(t, col, row, "\u{2026}", fg, bg, bold);
        return;
    }
    const written = try writeText(t, col, row, max_cols - 1, text, fg, bg, bold, dim);
    if (written < max_cols) {
        try putGlyph(t, col + written, row, "\u{2026}", fg, bg, bold);
    }
}

fn segsWidth(segs: []const StyleSeg) u16 {
    var total: u16 = 0;
    for (segs) |seg| total +|= textWidth(seg.text);
    return total;
}

fn writeSegs(
    t: RenderTarget,
    col_in: u16,
    row: u16,
    max_cols: u16,
    segs: []const StyleSeg,
) Error!u16 {
    var col = col_in;
    var total: u16 = 0;
    for (segs) |seg| {
        if (total >= max_cols) break;
        const remaining = max_cols - total;
        const seg_w = textWidth(seg.text);
        const wrote = try writeText(t, col, row, remaining, seg.text, seg.fg, seg.bg, seg.bold, seg.dim);
        col += wrote;
        total += wrote;
        if (seg_w == 0) continue;
        if (wrote < seg_w) break;
    }
    return total;
}

fn itemSegments(
    spec: ItemSpec,
    spacing: []const u8,
    badges: Badges,
    key_buf: *[1]u8,
    segs: *[8]StyleSeg,
) []const StyleSeg {
    const theme = tokens.activeTheme();
    key_buf.* = .{spec.key_char};
    var n: usize = 0;
    segs[n] = .{ .text = key_buf[0..], .fg = theme.border_menu, .bg = theme.surface_elevated, .bold = true };
    n += 1;
    segs[n] = .{ .text = "  \u{2192}  ", .fg = theme.text_secondary, .bg = theme.surface_elevated };
    n += 1;
    segs[n] = .{ .text = spec.label, .fg = theme.text_primary, .bg = theme.surface_elevated };
    n += 1;
    switch (spec.id) {
        .approvals => {
            segs[n] = .{ .text = spacing, .fg = theme.text_primary, .bg = theme.surface_elevated };
            n += 1;
            segs[n] = .{ .text = badges.apr, .fg = badges.apr_fg, .bg = theme.surface_elevated };
            n += 1;
            segs[n] = .{ .text = spacing, .fg = theme.text_primary, .bg = theme.surface_elevated };
            n += 1;
            segs[n] = .{ .text = badges.unread, .fg = badges.unread_fg, .bg = theme.surface_elevated };
            n += 1;
        },
        .network => {
            segs[n] = .{ .text = spacing, .fg = theme.text_primary, .bg = theme.surface_elevated };
            n += 1;
            segs[n] = .{ .text = badges.network, .fg = badges.network_fg, .bg = theme.surface_elevated };
            n += 1;
        },
        .secrets => {
            if (badges.secrets) |tag| {
                segs[n] = .{ .text = spacing, .fg = theme.text_primary, .bg = theme.surface_elevated };
                n += 1;
                segs[n] = .{ .text = tag, .fg = theme.text_secondary, .bg = theme.surface_elevated, .dim = true };
                n += 1;
            }
        },
        .folders => {
            segs[n] = .{ .text = spacing, .fg = theme.text_primary, .bg = theme.surface_elevated };
            n += 1;
            segs[n] = .{ .text = badges.folders, .fg = theme.text_secondary, .bg = theme.surface_elevated, .dim = true };
            n += 1;
        },
        .editor => {},
        .skills => {
            if (badges.skills) |tag| {
                segs[n] = .{ .text = spacing, .fg = theme.text_primary, .bg = theme.surface_elevated };
                n += 1;
                segs[n] = .{ .text = tag, .fg = theme.text_secondary, .bg = theme.surface_elevated, .dim = true };
                n += 1;
            }
        },
        .theme => {},
        .settings => {},
        .close => {},
    }
    return segs[0..n];
}

fn itemWidth(spec: ItemSpec, spacing: []const u8, badges: Badges) u16 {
    var key_buf: [1]u8 = undefined;
    var segs: [8]StyleSeg = undefined;
    return segsWidth(itemSegments(spec, spacing, badges, &key_buf, &segs));
}

fn drawItem(
    t: RenderTarget,
    spec: ItemSpec,
    row: u16,
    col: u16,
    max_cols: u16,
    spacing: []const u8,
    badges: Badges,
) Error!void {
    if (max_cols == 0) return;
    var key_buf: [1]u8 = undefined;
    var segs: [8]StyleSeg = undefined;
    const list = itemSegments(spec, spacing, badges, &key_buf, &segs);
    _ = try writeSegs(t, col, row, max_cols, list);
}

fn buildBadges(
    counts: Counts,
    arena_alloc: std.mem.Allocator,
) Error!Badges {
    const theme = tokens.activeTheme();
    var badges = Badges{
        .apr = "",
        .apr_fg = theme.success,
        .unread = "",
        .unread_fg = theme.success,
        .network = "",
        .network_fg = theme.success,
        .secrets = null,
        .folders = "sbxenv.yaml",
        .skills = null,
    };
    if (counts.open_approvals > 0) {
        badges.apr = std.fmt.allocPrint(arena_alloc, "\u{25B2} {d} apr", .{counts.open_approvals}) catch return error.OutOfMemory;
        badges.apr_fg = theme.warning;
    } else {
        badges.apr = "\u{2713} 0 apr";
        badges.apr_fg = theme.success;
    }
    if (counts.unread_count > 0) {
        badges.unread = std.fmt.allocPrint(arena_alloc, "\u{2715} {d} unread", .{counts.unread_count}) catch return error.OutOfMemory;
        badges.unread_fg = theme.danger;
    } else {
        badges.unread = "\u{2713} 0 unread";
        badges.unread_fg = theme.success;
    }
    if (counts.blocked_hosts > 0) {
        badges.network = std.fmt.allocPrint(arena_alloc, "\u{2715} {d} blocked", .{counts.blocked_hosts}) catch return error.OutOfMemory;
        badges.network_fg = theme.danger;
    } else {
        badges.network = "\u{2713} ok";
        badges.network_fg = theme.success;
    }
    if (counts.secret_count > 0) {
        badges.secrets = std.fmt.allocPrint(arena_alloc, "{d} scoped", .{counts.secret_count}) catch return error.OutOfMemory;
    }
    if (counts.mount_count > 0) {
        badges.folders = std.fmt.allocPrint(arena_alloc, "{d} mounts", .{counts.mount_count}) catch return error.OutOfMemory;
    }
    if (counts.skills_count > 0) {
        badges.skills = std.fmt.allocPrint(arena_alloc, "({d})", .{counts.skills_count}) catch return error.OutOfMemory;
    }
    return badges;
}

fn drawPanelChrome(t: RenderTarget, theme: tokens.Theme) Error!void {
    if (t.width == 0 or t.height == 0) return;
    const hbar = "\u{2500}";
    const vbar = "\u{2502}";
    const border = theme.border_menu;
    const bg = theme.surface_elevated;
    for (0..t.height) |row_index| {
        const row: u16 = @intCast(row_index);
        if (row == 0 or row == t.height - 1) {
            for (0..t.width) |col_index| {
                try putGlyph(t, @intCast(col_index), row, hbar, border, bg, false);
            }
        } else {
            try putGlyph(t, 0, row, vbar, border, bg, false);
            if (t.width >= 2) try putGlyph(t, t.width - 1, row, vbar, border, bg, false);
        }
    }
    try putGlyph(t, 0, 0, "\u{256D}", border, bg, false);
    if (t.width >= 2) try putGlyph(t, t.width - 1, 0, "\u{256E}", border, bg, false);
    try putGlyph(t, 0, t.height - 1, "\u{2570}", border, bg, false);
    if (t.width >= 2) try putGlyph(t, t.width - 1, t.height - 1, "\u{256F}", border, bg, false);
}

fn buildFrame(
    self: *const MenuModel,
    allocator: std.mem.Allocator,
    arena_alloc: std.mem.Allocator,
    cells: []Cell,
    width: u16,
    height: u16,
    wide: bool,
) Error!void {
    const theme = tokens.activeTheme();
    const bg = theme.surface_elevated;
    for (cells) |*cell| cell.* = .{ .fg = theme.text_primary, .bg = bg };
    if (width == 0) return;
    const t = RenderTarget{
        .cells = cells,
        .width = width,
        .height = height,
        .arena = arena_alloc,
    };
    try drawPanelChrome(t, theme);

    // Sanitize each untrusted chrome field independently before formatting so
    // escape sequences or separators in one field cannot swallow another.
    const clean_sandbox = security.display.sanitizeUiText(allocator, self.context.sandbox_name) catch return error.OutOfMemory;
    defer allocator.free(clean_sandbox);
    const clean_host = security.display.sanitizeUiText(allocator, self.context.host_shortcut_label) catch return error.OutOfMemory;
    defer allocator.free(clean_host);
    const clean_guest = security.display.sanitizeUiText(allocator, self.context.guest_shortcut_label) catch return error.OutOfMemory;
    defer allocator.free(clean_guest);

    const right_label = if (clean_sandbox.len > 0)
        std.fmt.allocPrint(arena_alloc, "{s} \u{00B7} {s}", .{ clean_sandbox, clean_host }) catch return error.OutOfMemory
    else
        std.fmt.allocPrint(arena_alloc, "{s}", .{clean_host}) catch return error.OutOfMemory;

    // Header: rounded top border with bold accent title and right-aligned context.
    if (width >= 14) {
        var header_col: u16 = 2;
        var wrote = try writeText(t, header_col, 0, (width - 1) -| header_col, " ", theme.text_primary, bg, false, false);
        header_col += wrote;
        wrote = try writeText(t, header_col, 0, (width - 1) -| header_col, "Perithek", theme.border_menu, bg, true, false);
        header_col += wrote;
        wrote = try writeText(t, header_col, 0, (width - 1) -| header_col, " ", theme.text_primary, bg, false, false);
        header_col += wrote;
        const left_end = header_col;
        const right_budget = if (width > left_end + 4) width - left_end - 4 else 0;
        if (right_budget > 0) {
            const rw = textWidth(right_label);
            const shown = @min(rw, right_budget);
            const start = width - 3 - shown;
            if (start > left_end) try putGlyph(t, start - 1, 0, " ", theme.text_primary, bg, false);
            try writeTextClipped(t, start, 0, right_label, shown, theme.text_secondary, bg, false, false);
            if (start + shown < width - 2) try putGlyph(t, start + shown, 0, " ", theme.text_primary, bg, false);
        }
    }

    const badges = try buildBadges(self.counts, arena_alloc);
    const inner_w: u16 = if (width >= 2) width - 2 else 0;
    const pad: u16 = if (wide)
        (if (width >= 96) 3 else if (width >= 80) 2 else if (width >= 74) 1 else 0)
    else
        (if (width >= 12) 1 else 0);
    const content_x: u16 = 1 + pad;
    const content_w: u16 = inner_w -| (2 * pad);

    if (wide) {
        const spacing: []const u8 = if (width < 80) " " else "  ";
        const gap: u16 = 2;
        const left_order = [_]usize{ 0, 2, 5, 4 };
        const right_order = [_]usize{ 1, 3, 6, 7 };
        var left_need: u16 = 0;
        for (left_order) |idx| {
            left_need = @max(left_need, itemWidth(menu_items[idx], spacing, badges));
        }
        var right_need: u16 = 0;
        for (right_order) |idx| {
            right_need = @max(right_need, itemWidth(menu_items[idx], spacing, badges));
        }
        const avail = content_w -| gap;
        const min_right = @min(right_need, avail / 3);
        const left_w = @min(left_need, avail -| min_right);
        const right_avail = avail -| left_w;
        const right_w = @min(right_need, right_avail);
        const mid_x = content_x + content_w / 2;
        const min_right_x = content_x + left_w + gap;
        const right_x = if (mid_x >= min_right_x and mid_x + right_w <= content_x + content_w) mid_x else min_right_x;
        if (left_w > 0) {
            for (left_order, 0..) |idx, row_idx| {
                const row: u16 = 2 + @as(u16, @intCast(row_idx));
                if (row + 1 >= height) break;
                try drawItem(t, menu_items[idx], row, content_x, left_w, spacing, badges);
            }
        }
        if (right_w > 0 and right_x >= content_x and right_x < (width -| 1)) {
            const right_max = @min(right_w, (width - 1) - right_x);
            if (right_max > 0) {
                for (right_order, 0..) |idx, row_idx| {
                    const row: u16 = 2 + @as(u16, @intCast(row_idx));
                    if (row + 1 >= height) break;
                    try drawItem(t, menu_items[idx], row, right_x, right_max, spacing, badges);
                }
            }
        }
    } else if (content_w > 0) {
        const narrow_order = [_]usize{ 0, 1, 2, 3, 5, 6, 4, 7 };
        for (narrow_order, 0..) |idx, row_idx| {
            const row: u16 = 2 + @as(u16, @intCast(row_idx));
            if (row + 1 >= height) break;
            try drawItem(t, menu_items[idx], row, content_x, content_w, "  ", badges);
        }
    }

    // Centered bottom footer with subtle keycap chips.
    if (height >= 3 and inner_w > 0) {
        const target = switch (self.context.return_target) {
            .vm => "agent",
            .agent, .split => "vm",
        };
        const footer_segs = [_]StyleSeg{
            .{ .text = "esc", .fg = theme.text_primary, .bg = theme.surface_selection, .bold = true },
            .{ .text = "  close", .fg = theme.text_secondary, .bg = bg },
            .{ .text = "   \u{00B7}   ", .fg = theme.text_secondary, .bg = bg },
            .{ .text = clean_guest, .fg = theme.text_primary, .bg = theme.surface_selection, .bold = true },
            .{ .text = "  ", .fg = theme.text_secondary, .bg = bg },
            .{ .text = target, .fg = theme.text_secondary, .bg = bg },
        };
        const total = segsWidth(&footer_segs);
        const start = if (total <= inner_w) 1 + (inner_w - total) / 2 else 1;
        const budget = @min(inner_w, @max(@as(u16, 1), total));
        _ = try writeSegs(t, start, height - 2, budget, &footer_segs);
    }
}

/// `which-key.nvim`-style rounded bottom host action menu model and renderer.
/// @implements(TUI-NAV-001.I2#45fa698d)
/// @implements(TUI-NAV-001.I6#5959f64f)
pub const MenuModel = struct {
    counts: Counts = .{},
    context: Context = .{},
    arena: ?std.heap.ArenaAllocator = null,

    /// Allocate a menu model with a persistent frame arena (release via `deinit`).
    pub fn init(allocator: std.mem.Allocator) MenuModel {
        return .{
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
    }

    /// Release the persistent frame arena.
    pub fn deinit(self: *MenuModel) void {
        if (self.arena) |*arena| arena.deinit();
        self.arena = null;
    }

    /// Replace live badge counts.
    pub fn setCounts(self: *MenuModel, counts: Counts) void {
        self.counts = counts;
    }

    /// Reset unread counter when Approvals & Notifications is opened.
    pub fn resetUnread(self: *MenuModel) void {
        self.counts.unread_count = 0;
    }

    /// Replace dynamic header/footer context (sandbox, shortcuts, return target).
    pub fn setContext(self: *MenuModel, context: Context) void {
        self.context = context;
    }

    /// Top accent color (active theme `border_menu`).
    pub fn topBorderColor(_: *const MenuModel) Rgb {
        return tokens.activeTheme().border_menu;
    }

    /// Render the rounded `which-key` panel into a fresh `Frame` owned by `allocator`.
    /// @implements(TUI-NAV-001.I6#5959f64f)
    pub fn render(self: *const MenuModel, allocator: std.mem.Allocator, width: u16) Error!Frame {
        const wide = width >= wide_min_cols;
        const height: u16 = if (wide) wide_rows else narrow_rows;
        const area = std.math.mul(usize, @as(usize, width), @as(usize, height)) catch return error.OutOfMemory;
        const cells = allocator.alloc(Cell, area) catch return error.OutOfMemory;
        errdefer allocator.free(cells);
        var frame = Frame{
            .cells = cells,
            .width = width,
            .height = height,
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
        errdefer frame.arena.deinit();
        try buildFrame(self, allocator, frame.arena.allocator(), cells, width, height, wide);
        return frame;
    }

    /// Draw the menu dock directly into a libvaxis host window at its computed position.
    /// @implements(TUI-NAV-001.I6#5959f64f)
    pub fn drawAt(self: *MenuModel, allocator: std.mem.Allocator, host_win: vaxis.Window, mode: focus.Focus) Error!void {
        const layout = computeChromeLayout(host_win.width, host_win.height, mode, null);
        const rect = layout.menu_dock orelse return;
        const child = host_win.child(.{
            .x_off = @intCast(rect.x),
            .y_off = @intCast(rect.y),
            .width = rect.width,
            .height = rect.height,
        });
        if (child.width == 0 or child.height == 0) return;

        if (self.arena) |*arena| {
            _ = arena.reset(.retain_capacity);
        } else {
            self.arena = std.heap.ArenaAllocator.init(allocator);
        }
        const arena_ptr = if (self.arena) |*arena| arena else unreachable;
        const arena_alloc = arena_ptr.allocator();

        const wide = host_win.width >= wide_min_cols;
        const full_h: u16 = if (wide) wide_rows else narrow_rows;
        const area = std.math.mul(usize, @as(usize, child.width), @as(usize, full_h)) catch return error.OutOfMemory;
        const cells = arena_alloc.alloc(Cell, area) catch return error.OutOfMemory;
        try buildFrame(self, allocator, arena_alloc, cells, child.width, full_h, wide);

        const rows = @min(child.height, full_h);
        const cols = child.width;
        for (0..rows) |r| {
            for (0..cols) |c| {
                const cell = cells[r * child.width + c];
                if (cell.continuation) {
                    child.writeCell(@intCast(c), @intCast(r), .{
                        .char = .{ .grapheme = " ", .width = 1 },
                        .style = .{
                            .fg = cell.fg.toVaxis(),
                            .bg = cell.bg.toVaxis(),
                            .bold = cell.bold,
                            .dim = cell.dim,
                        },
                    });
                    continue;
                }
                child.writeCell(@intCast(c), @intCast(r), .{
                    .char = .{ .grapheme = cell.grapheme, .width = cell.width },
                    .style = .{
                        .fg = cell.fg.toVaxis(),
                        .bg = cell.bg.toVaxis(),
                        .bold = cell.bold,
                        .dim = cell.dim,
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

/// Dialog border accent: active `border_danger` for destructive confirmation / recovery error, else `border_dialog`.
pub fn dialogBorderColor(layer: focus.DialogLayer) Rgb {
    const theme = tokens.activeTheme();
    return switch (layer) {
        .confirm, .recovery_error => theme.border_danger,
        .root, .sub_form, .nested, .recreating => theme.border_dialog,
    };
}

/// Pure layout geometry (`TUI-NAV-001.I5`, layout-and-tokens.md §2):
/// no sidebar — viewport spans full width W; overlays are on-demand only.
/// @implements(TUI-NAV-001.I5#d726f6c2)
pub fn computeChromeLayout(host_cols: u16, host_rows: u16, mode: focus.Focus, dialog: ?focus.DialogState) ChromeLayout {
    const paused = host_cols < min_cols or host_rows < min_rows;
    const view_h: u16 = if (host_rows > 0) host_rows - 1 else 0;
    const status_y: u16 = view_h;

    var menu_dock: ?Rect = null;
    if (!paused and mode == .menu) {
        const dock_w: u16 = if (host_cols >= 24) host_cols - 2 else host_cols;
        const dock_x: u16 = if (host_cols >= 24) 1 else 0;
        const desired_h = menuRows(host_cols);
        const dock_h = @min(desired_h, status_y);
        menu_dock = .{
            .x = dock_x,
            .y = status_y - dock_h,
            .width = dock_w,
            .height = dock_h,
        };
    }

    var dialog_box: ?Rect = null;
    if (!paused and mode == .dialog) {
        const is_editor = if (dialog) |d| d.kind == .editor else false;
        if (is_editor) {
            dialog_box = .{
                .x = 0,
                .y = 0,
                .width = host_cols,
                .height = view_h,
            };
        } else {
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
    }

    return .{
        .host_cols = host_cols,
        .host_rows = host_rows,
        .paused = paused,
        .viewport = .{ .x = 0, .y = 0, .width = host_cols, .height = view_h },
        .status_bar = .{ .x = 0, .y = status_y, .width = host_cols, .height = if (host_rows > 0) 1 else 0 },
        .menu_dock = menu_dock,
        .dialog_box = dialog_box,
        .dialog_border = if (dialog) |d| dialogBorderColor(d.layer) else tokens.activeTheme().border_dialog,
    };
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;

fn testContext() Context {
    return .{
        .sandbox_name = "claude-demo",
        .host_shortcut_label = "Alt+M",
        .guest_shortcut_label = "Alt+I",
        .return_target = .agent,
    };
}

fn rowHasAsciiDash(frame: *const Frame) bool {
    if (frame.width == 0 or frame.height == 0) return false;
    var buf: [512]u8 = undefined;
    var row: u16 = 0;
    while (row < frame.height) : (row += 1) {
        const text = frame.rowText(row, &buf);
        if (std.mem.indexOf(u8, text, "--") != null) return true;
        if (std.mem.indexOfScalar(u8, text, '|') != null) return true;
    }
    var col: u16 = 0;
    while (col < frame.width) : (col += 1) {
        const top = frame.at(col, 0).?;
        const bottom = frame.at(col, frame.height - 1).?;
        if (std.mem.eql(u8, top.grapheme, "|") or std.mem.eql(u8, bottom.grapheme, "|")) return true;
    }
    return false;
}

fn frameTextContains(frame: *const Frame, row: u16, needle: []const u8) bool {
    var buf: [512]u8 = undefined;
    const text = frame.rowText(row, &buf);
    return std.mem.indexOf(u8, text, needle) != null;
}

fn frameContainsBytes(frame: *const Frame, needle: []const u8) bool {
    var buf: [512]u8 = undefined;
    var row: u16 = 0;
    while (row < frame.height) : (row += 1) {
        if (std.mem.indexOf(u8, frame.rowText(row, &buf), needle) != null) return true;
    }
    return false;
}

fn rowHasColor(frame: *const Frame, row: u16, color: Rgb) bool {
    var col: u16 = 0;
    while (col < frame.width) : (col += 1) {
        const cell = frame.at(col, row).?;
        if (cell.fg.eql(color) or cell.bg.eql(color)) return true;
    }
    return false;
}

fn rowHasColoredText(frame: *const Frame, row: u16, color: Rgb, needle: []const u8) bool {
    var buf: [512]u8 = undefined;
    const text = frame.rowText(row, &buf);
    const byte_off = std.mem.indexOf(u8, text, needle) orelse return false;
    var seen_bytes: usize = 0;
    var matched_cells: usize = 0;
    var col: u16 = 0;
    while (col < frame.width) : (col += 1) {
        const cell = frame.at(col, row).?;
        if (cell.continuation) continue;
        const start = seen_bytes;
        const end = seen_bytes + cell.grapheme.len;
        seen_bytes = end;
        if (end <= byte_off or start >= byte_off + needle.len) continue;
        if (!(cell.fg.eql(color) or cell.bg.eql(color))) return false;
        matched_cells += 1;
    }
    return matched_cells > 0;
}

test "menu items labels, single-key mapping and tokens match spec" {
    // @test(TUI-NAV-001.I2#45fa698d)
    try expectEqual(@as(usize, 8), menu_items.len);
    try expectEqualStrings("Approvals & Notifs", menu_items[0].label);
    try expectEqualStrings("Network Policy", menu_items[1].label);
    try expectEqualStrings("Secrets", menu_items[2].label);
    try expectEqualStrings("Folders", menu_items[3].label);
    try expectEqualStrings("Theme", menu_items[4].label);
    try expectEqualStrings("Edit sbxenv.yaml", menu_items[5].label);
    try expectEqualStrings("Skills Store", menu_items[6].label);
    try expectEqualStrings("Settings", menu_items[7].label);

    try expectEqual(focus.DialogKind.approvals, dialogKindForChar('a').?);
    try expectEqual(focus.DialogKind.network, dialogKindForChar('n').?);
    try expectEqual(focus.DialogKind.secrets, dialogKindForChar('s').?);
    try expectEqual(focus.DialogKind.folders, dialogKindForChar('f').?);
    try expectEqual(focus.DialogKind.editor, dialogKindForChar('e').?);
    try expectEqual(focus.DialogKind.skills, dialogKindForChar('k').?);
    try expectEqual(focus.DialogKind.theme, dialogKindForChar('t').?);
    try expectEqual(focus.DialogKind.settings, dialogKindForChar('c').?);

    try expectEqual(Rgb.fromHex(0xfacc15), menu_border_color);
    try expectEqual(tokens.dark_theme.border_menu, panel_border_color);
    try expectEqual(tokens.dark_theme.border_dialog, dialog_border_color);
    try expectEqual(Rgb.fromHex(0xf87171), dialogBorderColor(.confirm));
    try expectEqual(Rgb.fromHex(0xf87171), dialogBorderColor(.recovery_error));
    try expectEqual(tokens.dark_theme.border_dialog, dialogBorderColor(.root));
    try expectEqual(tokens.dark_theme.border_dialog, dialogBorderColor(.sub_form));
}

test "TUI-NAV-001.I6 wide menu renders rounded 2-column grid with semantic badges and zero green" {
    // @test(TUI-NAV-001.I6#5959f64f)
    // @test(TUI-NAV-001.I1#8b86f976)
    // @test(TUI-NAV-001.I2#45fa698d)
    const allocator = std.testing.allocator;
    var model = MenuModel.init(allocator);
    defer model.deinit();
    model.setContext(testContext());
    model.setCounts(.{
        .open_approvals = 2,
        .unread_count = 3,
        .blocked_hosts = 22,
        .secret_count = 4,
        .mount_count = 3,
    });

    var frame = try model.render(allocator, 100);
    defer frame.deinit(allocator);
    try expectEqual(@as(u16, 100), frame.width);
    try expectEqual(wide_rows, frame.height);

    // Rounded Unicode border, zero ASCII dashed borders anywhere.
    try expect(!rowHasAsciiDash(&frame));
    try expectEqualStrings("\u{256D}", frame.at(0, 0).?.grapheme);
    try expectEqualStrings("\u{256E}", frame.at(99, 0).?.grapheme);
    try expectEqualStrings("\u{2570}", frame.at(0, wide_rows - 1).?.grapheme);
    try expectEqualStrings("\u{256F}", frame.at(99, wide_rows - 1).?.grapheme);
    try expectEqualStrings("\u{2502}", frame.at(0, 2).?.grapheme);
    try expectEqualStrings("\u{2502}", frame.at(99, 2).?.grapheme);
    try expectEqual(panel_border_color, frame.at(0, 0).?.fg);

    // Header: bold #facc15 title + right-aligned sanitized sandbox · host shortcut.
    try expect(frameTextContains(&frame, 0, "Perithek"));
    try expect(frameTextContains(&frame, 0, "claude-demo \u{00B7} Alt+M"));
    var found_title = false;
    var col: u16 = 0;
    while (col < frame.width) : (col += 1) {
        const cell = frame.at(col, 0).?;
        if (std.mem.eql(u8, cell.grapheme, "P") and cell.fg.eql(menu_border_color) and cell.bold) {
            found_title = true;
        }
    }
    try expect(found_title);

    // Row 2: left approvals badges and right network badge.
    try expect(frameTextContains(&frame, 2, "a  \u{2192}  Approvals & Notifs"));
    try expect(frameTextContains(&frame, 2, "\u{25B2} 2 apr"));
    try expect(frameTextContains(&frame, 2, "\u{2715} 3 unread"));
    try expect(frameTextContains(&frame, 2, "n  \u{2192}  Network Policy"));
    try expect(frameTextContains(&frame, 2, "\u{2715} 22 blocked"));
    try expect(rowHasColoredText(&frame, 2, warning_color, "\u{25B2}"));
    try expect(rowHasColoredText(&frame, 2, danger_color, "\u{2715}"));
    try expect(rowHasColor(&frame, 2, text_secondary));

    // Row 3: left secrets scoped tag and right folders mounts.
    try expect(frameTextContains(&frame, 3, "s  \u{2192}  Secrets"));
    try expect(frameTextContains(&frame, 3, "4 scoped"));
    try expect(frameTextContains(&frame, 3, "f  \u{2192}  Folders"));
    try expect(frameTextContains(&frame, 3, "3 mounts"));
    try expect(!frameTextContains(&frame, 3, "sbxenv.yaml"));

    // Rows 4-5: editor, skills, theme and settings rows present with their shortcuts.
    try expect(frameTextContains(&frame, 4, "e  \u{2192}  Edit sbxenv.yaml"));
    try expect(frameTextContains(&frame, 4, "k  \u{2192}  Skills Store"));
    try expect(frameTextContains(&frame, 5, "t  \u{2192}  Theme"));
    try expect(frameTextContains(&frame, 5, "c  \u{2192}  Settings"));

    // Right border remains intact beside both columns.
    try expectEqualStrings("\u{2502}", frame.at(99, 2).?.grapheme);
    try expectEqualStrings("\u{2502}", frame.at(99, 3).?.grapheme);

    // Zero counters are green ✓ and zero secret/mount badges are omitted.
    model.setCounts(.{});
    var zero_frame = try model.render(allocator, 100);
    defer zero_frame.deinit(allocator);
    try expect(frameTextContains(&zero_frame, 2, "\u{2713} 0 apr"));
    try expect(frameTextContains(&zero_frame, 2, "\u{2713} 0 unread"));
    try expect(frameTextContains(&zero_frame, 2, "\u{2713} ok"));
    try expect(!frameTextContains(&zero_frame, 3, "0 scoped"));
    try expect(!frameTextContains(&zero_frame, 3, "0 mounts"));
    try expect(!frameTextContains(&zero_frame, 3, "[mounts:0]"));
    try expect(!frameContainsBytes(&zero_frame, "[count:0]"));
    try expect(!frameContainsBytes(&zero_frame, "[apr:"));
    try expect(frameTextContains(&zero_frame, 3, "sbxenv.yaml"));
    try expect(rowHasColoredText(&zero_frame, 2, success_color, "\u{2713}"));
    try expect(rowHasColoredText(&zero_frame, 2, success_color, "\u{2713} ok"));

    // Live updates including multi-digit/wrap-around counts.
    model.setCounts(.{
        .open_approvals = 137,
        .unread_count = 42,
        .blocked_hosts = 999,
        .secret_count = 17,
        .mount_count = 12,
    });
    var live = try model.render(allocator, 100);
    defer live.deinit(allocator);
    try expect(frameTextContains(&live, 2, "\u{25B2} 137 apr"));
    try expect(frameTextContains(&live, 2, "\u{2715} 42 unread"));
    try expect(frameTextContains(&live, 3, "17 scoped"));
    try expect(frameTextContains(&live, 2, "\u{2715} 999 blocked"));
    try expect(frameTextContains(&live, 3, "12 mounts"));
    try expectEqualStrings("\u{2502}", live.at(99, 2).?.grapheme);
    try expectEqualStrings("\u{2502}", live.at(99, 3).?.grapheme);

    // Approvals open resets unread.
    model.resetUnread();
    try expectEqual(@as(u32, 0), model.counts.unread_count);
    try expectEqual(@as(u32, 137), model.counts.open_approvals);

    // 72..80 col boundary keeps explicit 2-column gap and preserves right column on huge counts.
    model.setCounts(.{});
    var col80 = try model.render(allocator, 78);
    defer col80.deinit(allocator);
    try expect(frameTextContains(&col80, 2, "\u{2713} 0 unread  n  \u{2192}  Network Policy"));
    try expectEqualStrings("\u{2502}", col80.at(77, 2).?.grapheme);

    model.setCounts(.{ .open_approvals = 999999999, .unread_count = 999999999, .blocked_hosts = 999999 });
    var col72 = try model.render(allocator, 72);
    defer col72.deinit(allocator);
    try expect(frameTextContains(&col72, 3, "s  \u{2192}  Secrets"));
    try expectEqualStrings("\u{2502}", col72.at(71, 2).?.grapheme);
    try expectEqualStrings("\u{2502}", col72.at(71, 3).?.grapheme);
}

test "TUI-NAV-001.I6 narrow menu collapses to one column with intact rounded borders" {
    // @test(TUI-NAV-001.I6#5959f64f)
    const allocator = std.testing.allocator;
    var model = MenuModel.init(allocator);
    defer model.deinit();
    model.setContext(testContext());
    model.setCounts(.{ .open_approvals = 1, .unread_count = 2, .blocked_hosts = 3 });

    var frame = try model.render(allocator, 60);
    defer frame.deinit(allocator);
    try expectEqual(@as(u16, 60), frame.width);
    try expectEqual(narrow_rows, frame.height);
    try expect(!rowHasAsciiDash(&frame));
    try expectEqualStrings("\u{256D}", frame.at(0, 0).?.grapheme);
    try expectEqualStrings("\u{256E}", frame.at(59, 0).?.grapheme);
    try expectEqualStrings("\u{2570}", frame.at(0, narrow_rows - 1).?.grapheme);
    try expectEqualStrings("\u{256F}", frame.at(59, narrow_rows - 1).?.grapheme);
    var row: u16 = 1;
    while (row < narrow_rows - 1) : (row += 1) {
        try expectEqualStrings("\u{2502}", frame.at(0, row).?.grapheme);
        try expectEqualStrings("\u{2502}", frame.at(59, row).?.grapheme);
    }

    // Eight items stack in one column: rows 2..9.
    try expect(frameTextContains(&frame, 2, "a  \u{2192}  Approvals & Notifs"));
    try expect(!frameTextContains(&frame, 2, "Secrets"));
    try expect(frameTextContains(&frame, 3, "n  \u{2192}  Network Policy"));
    try expect(frameTextContains(&frame, 4, "s  \u{2192}  Secrets"));
    try expect(frameTextContains(&frame, 5, "f  \u{2192}  Folders"));
    try expect(frameTextContains(&frame, 6, "e  \u{2192}  Edit sbxenv.yaml"));
    try expect(frameTextContains(&frame, 7, "k  \u{2192}  Skills Store"));
    try expect(frameTextContains(&frame, 8, "t  \u{2192}  Theme"));
    try expect(frameTextContains(&frame, 9, "c  \u{2192}  Settings"));
    try expect(frameTextContains(&frame, 2, "\u{25B2} 1 apr"));
    try expect(frameTextContains(&frame, 2, "\u{2715} 2 unread"));
    try expect(frameTextContains(&frame, 3, "\u{2715} 3 blocked"));
    try expect(frameTextContains(&frame, 4, "sbxenv.yaml") == false);
    try expect(frameTextContains(&frame, 5, "sbxenv.yaml"));

    // Tiny widths clip strictly inside the border without panicking.
    var tiny = try model.render(allocator, 5);
    defer tiny.deinit(allocator);
    try expectEqual(@as(u16, 5), tiny.width);
    try expectEqual(narrow_rows, tiny.height);
    row = 1;
    while (row < narrow_rows - 1) : (row += 1) {
        try expectEqualStrings("\u{2502}", tiny.at(4, row).?.grapheme);
    }
    var empty = try model.render(allocator, 0);
    defer empty.deinit(allocator);
    try expectEqual(@as(u16, 0), empty.width);
}

test "TUI-NAV-001.I6 footer centered with dynamic guest shortcut and return target" {
    // @test(TUI-NAV-001.I6#5959f64f)
    const allocator = std.testing.allocator;
    var model = MenuModel.init(allocator);
    defer model.deinit();
    model.setContext(testContext());

    var frame = try model.render(allocator, 100);
    defer frame.deinit(allocator);
    const footer_row = wide_rows - 2;
    try expect(frameTextContains(&frame, footer_row, "esc  close   \u{00B7}   Alt+I  vm"));
    const footer_text = "esc  close   \u{00B7}   Alt+I  vm";
    const footer_w = textWidth(footer_text);
    const expected_start: u16 = 1 + (98 - footer_w) / 2;
    try expectEqualStrings("e", frame.at(expected_start, footer_row).?.grapheme);
    try expectEqualStrings("\u{2502}", frame.at(0, footer_row).?.grapheme);
    try expectEqualStrings("\u{2502}", frame.at(99, footer_row).?.grapheme);

    // Opened from VM returns to agent; custom shortcut updates header and footer.
    model.setContext(.{
        .sandbox_name = "other-box",
        .host_shortcut_label = "Ctrl+H",
        .guest_shortcut_label = "Ctrl+G",
        .return_target = .vm,
    });
    var from_vm = try model.render(allocator, 100);
    defer from_vm.deinit(allocator);
    try expect(frameTextContains(&from_vm, 0, "other-box \u{00B7} Ctrl+H"));
    try expect(frameTextContains(&from_vm, footer_row, "esc  close   \u{00B7}   Ctrl+G  agent"));
}

test "TUI-NAV-001.I6 SEC-DSP-001 menu sanitizes sandbox, host and guest fields independently" {
    // @test(TUI-NAV-001.I6#5959f64f)
    // @test(SEC-DSP-001.I1#537d2660)
    // @test(SEC-DSP-001.E1#827c213d)
    const allocator = std.testing.allocator;
    var model = MenuModel.init(allocator);
    defer model.deinit();
    model.setContext(.{
        .sandbox_name = "sbx\x1b]0;HIDDEN_SBX",
        .host_shortcut_label = "Alt+M\x1b]0;HIDDEN_HOST\x07\u{202E}",
        .guest_shortcut_label = "Alt+I\x1b]0;HIDDEN_GUEST\x07",
        .return_target = .agent,
    });

    var frame = try model.render(allocator, 110);
    defer frame.deinit(allocator);
    try expect(frameTextContains(&frame, 0, "sbx \u{00B7} Alt+M"));
    try expect(frameTextContains(&frame, wide_rows - 2, "Alt+I  vm"));
    var buf: [512]u8 = undefined;
    var row: u16 = 0;
    while (row < frame.height) : (row += 1) {
        const text = frame.rowText(row, &buf);
        try expect(std.mem.indexOf(u8, text, "HIDDEN") == null);
        try expect(std.mem.indexOf(u8, text, "HIDDEN_SBX") == null);
        try expect(std.mem.indexOf(u8, text, "HIDDEN_HOST") == null);
        try expect(std.mem.indexOf(u8, text, "HIDDEN_GUEST") == null);
        try expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
        try expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
        try expect(std.mem.indexOf(u8, text, "\u{202E}") == null);
    }
}

test "TUI-NAV-001.I6 menu drawAt renders rounded panel above status bar into libvaxis" {
    // @test(TUI-NAV-001.I5#d726f6c2)
    // @test(TUI-NAV-001.I6#5959f64f)
    const allocator = std.testing.allocator;
    var model = MenuModel.init(allocator);
    defer model.deinit();
    model.setContext(testContext());
    model.setCounts(.{ .open_approvals = 2 });

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const root = vaxis.Window{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = screen.width,
        .height = screen.height,
        .screen = &screen,
    };
    try model.drawAt(allocator, root, .menu);

    const layout = computeChromeLayout(100, 30, .menu, null);
    const dock = layout.menu_dock.?;
    try expectEqual(@as(u16, 1), dock.x);
    try expectEqual(@as(u16, 21), dock.y);
    try expectEqual(@as(u16, 98), dock.width);
    try expectEqual(wide_rows, dock.height);
    try expectEqual(@as(u16, 29), dock.bottom());

    const top_left = screen.readCell(dock.x, dock.y).?;
    try expectEqualStrings("\u{256D}", top_left.char.grapheme);
    try expectEqual(tokens.activeTheme().border_menu.toVaxis(), top_left.style.fg);
    const title_p = screen.readCell(dock.x + 3, dock.y).?;
    try expectEqualStrings("P", title_p.char.grapheme);
    try expectEqual(vaxis.Color{ .rgb = .{ 0xfa, 0xcc, 0x15 } }, title_p.style.fg);
    try expect(title_p.style.bold);
    const item_key = screen.readCell(dock.x + 1 + 3, dock.y + 2).?;
    try expectEqualStrings("a", item_key.char.grapheme);
    const bottom_right = screen.readCell(dock.x + dock.width - 1, dock.y + dock.height - 1).?;
    try expectEqualStrings("\u{256F}", bottom_right.char.grapheme);
    // Status bar row 29 and outer columns stay untouched.
    const status = screen.readCell(0, 29).?;
    try expectEqual(vaxis.Color.default, status.style.bg);
    const margin = screen.readCell(0, 24).?;
    try expectEqualStrings(" ", margin.char.grapheme);

    // Narrow host uses 1-column dock width W - 2 and narrow_rows rows.
    var narrow_screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 60, .x_pixel = 0, .y_pixel = 0 });
    defer narrow_screen.deinit(allocator);
    const narrow_root = vaxis.Window{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = narrow_screen.width,
        .height = narrow_screen.height,
        .screen = &narrow_screen,
    };
    try model.drawAt(allocator, narrow_root, .menu);
    const narrow_layout = computeChromeLayout(60, 20, .menu, null);
    const narrow_dock = narrow_layout.menu_dock.?;
    try expectEqual(@as(u16, 1), narrow_dock.x);
    try expectEqual(@as(u16, 7), narrow_dock.y);
    try expectEqual(@as(u16, 58), narrow_dock.width);
    try expectEqual(narrow_rows, narrow_dock.height);
    try expectEqualStrings("\u{256D}", narrow_screen.readCell(1, 7).?.char.grapheme);
    try expectEqualStrings("\u{256F}", narrow_screen.readCell(58, 18).?.char.grapheme);

    // When mode is AGENT, menu is not drawn.
    var screen2 = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen2.deinit(allocator);
    const root2 = vaxis.Window{
        .x_off = 0,
        .y_off = 0,
        .parent_x_off = 0,
        .parent_y_off = 0,
        .width = screen2.width,
        .height = screen2.height,
        .screen = &screen2,
    };
    try model.drawAt(allocator, root2, .agent);
    try expectEqualStrings(" ", screen2.readCell(dock.x + 3, dock.y).?.char.grapheme);
}

test "TUI-THM-001 menu renders light theme elevated surface and border tokens" {
    // @test(TUI-THM-001.I3#ef739505)
    // @test(TUI-THM-001.S1#b90d5c25)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    tokens.setActiveTheme(tokens.light_theme);

    var model = MenuModel.init(allocator);
    defer model.deinit();
    model.setContext(testContext());
    var frame = try model.render(allocator, 100);
    defer frame.deinit(allocator);
    try expectEqual(tokens.light_theme.border_menu, frame.at(0, 0).?.fg);
    try expectEqual(tokens.light_theme.surface_elevated, frame.at(50, 1).?.bg);
    try expect(!tokens.light_theme.surface_elevated.eql(tokens.light_theme.surface_panel));
    try expect(rowHasColoredText(&frame, 2, tokens.light_theme.text_primary, "Approvals & Notifs"));
    const layout = computeChromeLayout(100, 30, .dialog, .{ .kind = .theme, .layer = .root });
    try expectEqual(tokens.light_theme.border_dialog, layout.dialog_border);
}

test "TUI-NAV-001.I5 chrome layout has zero sidebar and on-demand overlays only (property)" {
    // @test(TUI-NAV-001.I5#d726f6c2)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const w = rng.intRangeAtMost(u16, 0, 300);
            const h = rng.intRangeAtMost(u16, 0, 100);
            const modes = [_]focus.Focus{ .agent, .vm, .split, .menu, .dialog };
            const dialog_kinds = [_]focus.DialogKind{ .approvals, .network, .secrets, .folders, .editor, .skills, .theme, .settings };
            for (modes) |mode| {
                const kind = dialog_kinds[rng.uintLessThan(usize, dialog_kinds.len)];
                const dstate: ?focus.DialogState = if (mode == .dialog) .{
                    .kind = kind,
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

                // Menu only on demand, strictly above the status bar, docked at x=1/W-2 when W>=24.
                if (!paused and mode == .menu) {
                    const dock = layout.menu_dock orelse return error.TestUnexpectedResult;
                    try expectEqual(layout.status_bar.y, dock.bottom());
                    try expect(dock.height >= 1);
                    try expect(dock.height <= menuRows(w));
                    try expectEqual(if (w >= 24) @as(u16, 1) else 0, dock.x);
                    try expectEqual(if (w >= 24) w - 2 else w, dock.width);
                    try expect(dock.y + dock.height <= layout.status_bar.y);
                    try expect(dock.right() <= w);
                } else {
                    try expect(layout.menu_dock == null);
                }

                // Dialog only on demand, centered inside viewport rows 0..H-2
                // (editor spans full viewport W x (H - 1) to match `perithek edit`):
                if (!paused and mode == .dialog) {
                    const box = layout.dialog_box orelse return error.TestUnexpectedResult;
                    try expect(box.bottom() <= layout.viewport.bottom());
                    try expect(box.bottom() <= layout.status_bar.y);
                    try expect(box.right() <= w);
                    try expectEqual((w - box.width) / 2, box.x);
                    try expect(box.width >= 2);
                    if (kind == .editor) {
                        try expectEqual(layout.viewport, box);
                    }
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
            var model = MenuModel.init(allocator);
            defer model.deinit();
            model.setContext(.{
                .sandbox_name = "claude-demo\x1b]0;HIDDEN\x07",
                .host_shortcut_label = "Alt+M\x1b[31mHIDDEN\x07",
                .guest_shortcut_label = "Alt+I\x1b[31mHIDDEN\x07",
                .return_target = .vm,
            });
            model.counts = .{ .open_approvals = 12345, .unread_count = 99999, .blocked_hosts = 12, .secret_count = 4, .mount_count = 8 };
            var frame = try model.render(allocator, 100);
            defer frame.deinit(allocator);
            var narrow = try model.render(allocator, 60);
            defer narrow.deinit(allocator);

            var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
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
    // @test(TUI-NAV-001.I1#8b86f976)
    // @test(TUI-NAV-001.I5#d726f6c2)
    // @test(TUI-NAV-001.I6#5959f64f)
    const l1 = computeChromeLayout(100, 30, .menu, null);
    try expect(!l1.paused);
    try expectEqual(Rect{ .x = 0, .y = 0, .width = 100, .height = 29 }, l1.viewport);
    try expectEqual(Rect{ .x = 0, .y = 29, .width = 100, .height = 1 }, l1.status_bar);
    try expectEqual(Rect{ .x = 1, .y = 21, .width = 98, .height = wide_rows }, l1.menu_dock.?);
    try expect(l1.dialog_box == null);
    try expectEqual(dialog_border_color, l1.dialog_border);

    const l_narrow = computeChromeLayout(60, 20, .menu, null);
    try expectEqual(Rect{ .x = 1, .y = 7, .width = 58, .height = narrow_rows }, l_narrow.menu_dock.?);
    const l_fallback = computeChromeLayout(23, 20, .menu, null);
    try expectEqual(Rect{ .x = 0, .y = 7, .width = 23, .height = narrow_rows }, l_fallback.menu_dock.?);
    const l_short = computeChromeLayout(16, 5, .menu, null);
    try expectEqual(Rect{ .x = 0, .y = 0, .width = 16, .height = 4 }, l_short.menu_dock.?);

    const l2 = computeChromeLayout(100, 30, .dialog, .{ .kind = .folders, .layer = .confirm });
    try expectEqual(@as(u16, 14), l2.dialog_box.?.x);
    try expectEqual(@as(u16, 4), l2.dialog_box.?.y);
    try expectEqual(@as(u16, 72), l2.dialog_box.?.width);
    try expectEqual(@as(u16, 20), l2.dialog_box.?.height);
    try expectEqual(@as(u16, 24), l2.dialog_box.?.bottom());
    try expect(l2.menu_dock == null);
    try expectEqual(danger_color, l2.dialog_border);

    // In-session WYSIWYG editor uses full viewport W x (H - 1) so terminals with
    // W >= 80 render the exact same side-by-side split layout as `perithek edit`.
    const l_ed_80 = computeChromeLayout(80, 24, .dialog, .{ .kind = .editor, .layer = .root });
    try expectEqual(Rect{ .x = 0, .y = 0, .width = 80, .height = 23 }, l_ed_80.dialog_box.?);
    try expectEqual(Rect{ .x = 0, .y = 23, .width = 80, .height = 1 }, l_ed_80.status_bar);
    const l_ed_120 = computeChromeLayout(120, 40, .dialog, .{ .kind = .editor, .layer = .root });
    try expectEqual(Rect{ .x = 0, .y = 0, .width = 120, .height = 39 }, l_ed_120.dialog_box.?);
    const l_ed_60 = computeChromeLayout(60, 24, .dialog, .{ .kind = .editor, .layer = .root });
    try expectEqual(Rect{ .x = 0, .y = 0, .width = 60, .height = 23 }, l_ed_60.dialog_box.?);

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
    var model = MenuModel.init(allocator);
    defer model.deinit();
    model.setContext(testContext());
    model.setCounts(.{ .open_approvals = 2, .unread_count = 5, .blocked_hosts = 3, .secret_count = 4, .mount_count = 1 });
    var f = try model.render(allocator, 80);
    defer f.deinit(allocator);
    try expect(f.at(80, 0) == null);
    try expect(f.at(0, wide_rows) == null);
    try expect(f.at(79, wide_rows - 1) != null);
    try expect(!rowHasAsciiDash(&f));

    try expectEqual(menu_border_color, f.at(3, 0).?.fg);
    try expect(f.at(3, 0).?.bold);
    try expect(rowHasColor(&f, 2, warning_color));
    try expect(rowHasColor(&f, 2, danger_color));
    try expect(rowHasColor(&f, 3, text_secondary));
    try expect(rowHasColor(&f, 2, text_secondary));
}
