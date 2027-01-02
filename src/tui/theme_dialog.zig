const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const tokens = @import("tokens.zig");

/// Normalized key input for the Theme modal dialog.
pub const Key = union(enum) {
    up,
    down,
    page_up,
    page_down,
    escape,
    enter,
    char: u8,
};

/// Explicit error set for the Theme modal controller.
pub const Error = error{
    OutOfMemory,
    ExplicitHostUserActionRequired,
    InvalidThemeName,
    ConfigWriteFailed,
};

pub const save_error_text = "Could not save theme config; previous file kept";

/// Normalize a libvaxis key event into a Theme dialog key.
pub fn mapKey(vkey: vaxis.Key) ?Key {
    if (vkey.mods.shift or vkey.mods.ctrl or vkey.mods.alt or
        vkey.mods.super or vkey.mods.hyper or vkey.mods.meta) return null;
    if (vkey.codepoint == vaxis.Key.up) return .up;
    if (vkey.codepoint == vaxis.Key.down) return .down;
    if (vkey.codepoint == vaxis.Key.page_up) return .page_up;
    if (vkey.codepoint == vaxis.Key.page_down) return .page_down;
    if (vkey.codepoint == vaxis.Key.escape) return .escape;
    if (vkey.codepoint == vaxis.Key.enter or vkey.codepoint == vaxis.Key.kp_enter) return .enter;
    if (vkey.codepoint >= 0x20 and vkey.codepoint < 0x7f) {
        return .{ .char = @intCast(vkey.codepoint) };
    }
    return null;
}

/// Interactive `[t]` Theme picker (`TUI-THM-001.I5`, `I6`, `TUI-NAV-001.I7`).
/// Live-previews on navigation, atomically persists on Enter, and reverts on Esc
/// without writing any files.
pub const ThemeDialog = struct {
    allocator: std.mem.Allocator,
    io: ?std.Io,
    config_path: ?[]const u8,
    configured_theme: tokens.ThemeId,
    detected_scheme: tokens.ColorScheme,
    selected: usize,
    previous_theme: tokens.Theme,
    visible_rows: usize = tokens.ThemeId.all.len,
    committed: bool = false,
    close_requested: bool = false,
    error_text: ?[]const u8 = null,
    arena: std.heap.ArenaAllocator,

    /// Create the modal initialized to the currently configured theme id.
    pub fn init(
        allocator: std.mem.Allocator,
        io: ?std.Io,
        config_path: ?[]const u8,
        configured_theme: tokens.ThemeId,
        detected_scheme: tokens.ColorScheme,
    ) ThemeDialog {
        return .{
            .allocator = allocator,
            .io = io,
            .config_path = config_path,
            .configured_theme = configured_theme,
            .detected_scheme = detected_scheme,
            .selected = configured_theme.index(),
            .previous_theme = tokens.activeTheme(),
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
    }

    /// Release the persistent frame arena.
    pub fn deinit(self: *ThemeDialog) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// Currently highlighted theme id.
    pub fn selectedId(self: *const ThemeDialog) tokens.ThemeId {
        return tokens.ThemeId.fromIndex(self.selected);
    }

    /// Currently highlighted theme identifier string.
    pub fn selectedName(self: *const ThemeDialog) []const u8 {
        return self.selectedId().name();
    }

    /// Index of the highlighted theme row.
    pub fn selectedIndex(self: *const ThemeDialog) usize {
        return self.selected;
    }

    /// Sanitized inline error text, if the last save failed.
    pub fn errorText(self: *const ThemeDialog) ?[]const u8 {
        return self.error_text;
    }

    /// Page size for PageUp/PageDown: `max(1, visible_rows - 1)`.
    pub fn pageSize(self: *const ThemeDialog) usize {
        if (self.visible_rows <= 1) return 1;
        return self.visible_rows - 1;
    }

    fn applyPreview(self: *ThemeDialog) void {
        tokens.setActiveTheme(tokens.resolveTheme(self.selectedId(), self.detected_scheme));
    }

    fn moveBy(self: *ThemeDialog, delta: i64, wrap_clamp: bool) void {
        _ = wrap_clamp;
        const last: i64 = @intCast(tokens.ThemeId.all.len - 1);
        const cur: i64 = @intCast(self.selected);
        const next = cur + delta;
        self.selected = @intCast(std.math.clamp(next, 0, last));
        self.applyPreview();
    }

    /// Revert the live preview to the palette that was active when opened.
    pub fn cancel(self: *ThemeDialog) void {
        tokens.setActiveTheme(self.previous_theme);
        self.error_text = null;
        self.committed = false;
        self.close_requested = false;
    }

    fn persist(self: *ThemeDialog) Error!void {
        self.error_text = null;
        const io = self.io orelse {
            self.error_text = save_error_text;
            self.close_requested = false;
            return;
        };
        const path = self.config_path orelse {
            self.error_text = save_error_text;
            self.close_requested = false;
            return;
        };
        config.config.saveTheme(io, self.allocator, path, self.selectedName()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.error_text = save_error_text;
                self.close_requested = false;
                return;
            },
        };
        self.configured_theme = self.selectedId();
        self.committed = true;
        self.close_requested = true;
        tokens.setActiveTheme(tokens.resolveTheme(self.selectedId(), self.detected_scheme));
    }

    /// Handle a host-user key event (`TUI-THM-001.I5`, `I6`).
    /// Rejects every non-host-user origin before mutating any state.
    pub fn handleKey(self: *ThemeDialog, key: Key, origin: security.authz.Origin) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        switch (key) {
            .up => self.moveBy(-1, false),
            .down => self.moveBy(1, false),
            .page_up => self.moveBy(-@as(i64, @intCast(self.pageSize())), false),
            .page_down => self.moveBy(@as(i64, @intCast(self.pageSize())), false),
            .escape => {
                tokens.setActiveTheme(self.previous_theme);
                self.error_text = null;
                self.committed = false;
                self.close_requested = true;
            },
            .enter => try self.persist(),
            .char => |ch| switch (ch) {
                'j' => self.moveBy(1, false),
                'k' => self.moveBy(-1, false),
                else => {},
            },
        }
    }

    /// Handle a raw libvaxis key event from the session loop.
    pub fn handleVaxisKey(
        self: *ThemeDialog,
        vkey: vaxis.Key,
        origin: security.authz.Origin,
    ) Error!void {
        const mapped = mapKey(vkey) orelse {
            if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
            return;
        };
        return self.handleKey(mapped, origin);
    }

    fn textWidth(text: []const u8) u16 {
        var total: usize = 0;
        var it = vaxis.unicode.graphemeIterator(text);
        while (it.next()) |g| {
            total += vaxis.gwidth.gwidth(text[g.start .. g.start + g.len], .unicode);
        }
        return @intCast(@min(total, std.math.maxInt(u16)));
    }

    fn writeClipped(
        win: vaxis.Window,
        arena: std.mem.Allocator,
        col_in: u16,
        row: u16,
        max_cols: u16,
        text: []const u8,
        fg: tokens.Rgb,
        bg: tokens.Rgb,
        bold: bool,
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
            if (col + w > win.width) break;
            const copy = arena.dupe(u8, bytes) catch return error.OutOfMemory;
            win.writeCell(col, row, .{
                .char = .{ .grapheme = copy, .width = @intCast(w) },
                .style = .{
                    .fg = fg.toVaxis(),
                    .bg = bg.toVaxis(),
                    .bold = bold,
                },
            });
            col += w;
            written += w;
        }
        return written;
    }

    fn drawBorder(win: vaxis.Window, border_fg: tokens.Rgb, bg: tokens.Rgb) void {
        if (win.width == 0 or win.height == 0) return;
        const style = vaxis.Cell.Style{
            .fg = border_fg.toVaxis(),
            .bg = bg.toVaxis(),
            .bold = true,
        };
        var col: u16 = 0;
        while (col < win.width) : (col += 1) {
            if (win.height == 1) {
                const glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
                win.writeCell(col, 0, .{ .char = .{ .grapheme = glyph, .width = 1 }, .style = style });
                continue;
            }
            const top_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
            const bottom_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{2570}" else if (col == win.width - 1) "\u{256F}" else "\u{2500}";
            win.writeCell(col, 0, .{ .char = .{ .grapheme = top_glyph, .width = 1 }, .style = style });
            win.writeCell(col, win.height - 1, .{ .char = .{ .grapheme = bottom_glyph, .width = 1 }, .style = style });
        }
        if (win.height > 2) {
            var border_row: u16 = 1;
            while (border_row + 1 < win.height) : (border_row += 1) {
                win.writeCell(0, border_row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = style });
                if (win.width > 1) {
                    win.writeCell(win.width - 1, border_row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = style });
                }
            }
        }
    }

    fn scrollStart(selected: usize, total: usize, rows: usize) usize {
        if (rows == 0 or total <= rows) return 0;
        if (selected >= rows) return @min(selected - rows + 1, total - rows);
        return 0;
    }

    /// Render the Theme modal into `win` using the active theme palette.
    pub fn drawIntoWindow(self: *ThemeDialog, win: vaxis.Window) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tokens.activeTheme();
        const bg = theme.surface_panel;
        const fg = theme.text_primary;
        const secondary = theme.text_secondary;
        const border = theme.border_dialog;

        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
        });
        drawBorder(win, border, bg);
        if (win.width < 8 or win.height < 4) {
            self.visible_rows = 1;
            return;
        }

        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        _ = try writeClipped(win, arena, inner_x, 1, inner_w, "Theme", fg, bg, true);
        const subtitle = "Select a color theme";
        if (inner_w > 24) {
            _ = try writeClipped(win, arena, win.width - 2 - textWidth(subtitle), 1, textWidth(subtitle), subtitle, secondary, bg, false);
        }

        const footer_row = win.height - 2;
        const has_error = self.error_text != null and win.height >= 7;
        const error_row = win.height - 3;
        const list_top: u16 = 2;
        const list_bottom: u16 = if (has_error) error_row else footer_row;
        const list_rows: usize = if (list_bottom > list_top) list_bottom - list_top else 0;
        self.visible_rows = if (list_rows > 0) list_rows else 1;

        const total = tokens.ThemeId.all.len;
        const start = scrollStart(self.selected, total, list_rows);
        var idx: usize = 0;
        while (idx < list_rows and start + idx < total) : (idx += 1) {
            const theme_index = start + idx;
            const id = tokens.ThemeId.all[theme_index];
            const row: u16 = list_top + @as(u16, @intCast(idx));
            const is_selected = theme_index == self.selected;
            const row_bg = if (is_selected) theme.surface_selection else bg;
            // Paint full row width so selected row is a clearly visible bar.
            var x: u16 = 1;
            while (x + 1 < win.width) : (x += 1) {
                win.writeCell(x, row, .{
                    .char = .{ .grapheme = " ", .width = 1 },
                    .style = .{
                        .fg = if (is_selected) fg.toVaxis() else secondary.toVaxis(),
                        .bg = row_bg.toVaxis(),
                    },
                });
            }
            var col: u16 = inner_x;
            if (is_selected) {
                col += try writeClipped(win, arena, col, row, inner_w, "\u{203A} ", fg, row_bg, true);
            } else {
                col += try writeClipped(win, arena, col, row, inner_w, "  ", secondary, row_bg, false);
            }
            const name_fg = if (is_selected) fg else secondary;
            const name_written = try writeClipped(win, arena, col, row, inner_w -| (col - inner_x), id.name(), name_fg, row_bg, is_selected);
            col += name_written;
            if (theme_index == self.configured_theme.index() and col + 10 < win.width - 2) {
                _ = try writeClipped(win, arena, col + 2, row, 9, "(current)", secondary, row_bg, false);
            }
        }

        if (self.error_text) |err_text| {
            if (has_error) {
                _ = try writeClipped(win, arena, inner_x, error_row, inner_w, err_text, theme.danger, bg, true);
            }
        }

        const hint = "j/k move \u{00B7} PgUp/PgDn \u{00B7} Enter save \u{00B7} Esc revert";
        _ = try writeClipped(win, arena, inner_x, footer_row, inner_w, hint, secondary, bg, false);
    }

    /// Convenience alias matching dialog renderer naming.
    pub fn draw(self: *ThemeDialog, win: vaxis.Window) Error!void {
        return self.drawIntoWindow(win);
    }
};

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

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
            try out.append(allocator, ' ');
            col += 1;
        } else {
            try out.appendSlice(allocator, cell.char.grapheme);
        }
    }
    return out.toOwnedSlice(allocator);
}

fn readFile(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

test "TUI-THM-001.I5 navigation live-previews every key and Enter persists atomically preserving keys" {
    // @test(TUI-THM-001.I5#b87b9d7a)
    // @test(TUI-THM-001.S2#fabff756)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = "{\"host_shortcut\":\"Alt+H\",\"guest_shortcut\":\"Alt+V\",\"split_shortcut\":\"Alt+S\",\"bell_alert\":true,\"vm_shell\":\"/bin/zsh\",\"templates_dir\":\"/opt/tpl\",\"agents\":[\"claude\",\"vibe\"],\"theme\":\"dark\"}",
    });

    tokens.setActiveThemeId(.dark, .dark);
    var dialog = ThemeDialog.init(allocator, std.testing.io, path, .dark, .dark);
    defer dialog.deinit();

    // Authz: every non-host-user origin is rejected before mutation.
    const before = dialog.selected;
    try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'j' }, .daemon_event));
    try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.{ .char = 'j' }, .agent_pty_output));
    try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.escape, .automatic_timer));
    try expectEqual(before, dialog.selected);
    try expectEqual(tokens.dark_theme, tokens.activeTheme());

    // j moves to light and live-previews it immediately.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key);
    try expectEqual(tokens.ThemeId.light, dialog.selectedId());
    try expectEqual(tokens.light_theme, tokens.activeTheme());

    // Down/Up and PageDown/PageUp work and clamp cleanly.
    try dialog.handleKey(.down, .host_user_key);
    try expectEqual(tokens.ThemeId.catppuccin_mocha, dialog.selectedId());
    try expectEqual(tokens.catppuccin_mocha_theme, tokens.activeTheme());
    try dialog.handleKey(.page_down, .host_user_key);
    try expect(dialog.selected > tokens.ThemeId.catppuccin_mocha.index());
    try expectEqual(tokens.resolveTheme(dialog.selectedId(), .dark), tokens.activeTheme());
    try dialog.handleKey(.page_down, .host_user_key);
    try expectEqual(tokens.ThemeId.high_contrast_light, dialog.selectedId());
    try dialog.handleKey(.page_up, .host_user_key);
    try dialog.handleKey(.page_up, .host_user_key);
    try expectEqual(tokens.ThemeId.auto, dialog.selectedId());
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key);
    try expectEqual(tokens.ThemeId.light, dialog.selectedId());

    // Select catppuccin-latte (index 4) via j/k and persist with Enter.
    while (dialog.selected < tokens.ThemeId.catppuccin_latte.index()) {
        try dialog.handleKey(.{ .char = 'j' }, .host_user_key);
    }
    try expectEqual(tokens.ThemeId.catppuccin_latte, dialog.selectedId());
    try expectEqual(tokens.catppuccin_latte_theme, tokens.activeTheme());
    try dialog.handleKey(.enter, .host_user_key);
    try expect(dialog.committed);
    try expect(dialog.close_requested);
    try expect(dialog.error_text == null);
    try expectEqual(tokens.catppuccin_latte_theme, tokens.activeTheme());

    const saved = try readFile(allocator, path);
    defer allocator.free(saved);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, saved, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try expectEqualStrings("catppuccin-latte", obj.get("theme").?.string);
    try expectEqualStrings("Alt+H", obj.get("host_shortcut").?.string);
    try expectEqualStrings("Alt+V", obj.get("guest_shortcut").?.string);
    try expectEqualStrings("/bin/zsh", obj.get("vm_shell").?.string);
    try expectEqualStrings("/opt/tpl", obj.get("templates_dir").?.string);
    try expect(obj.get("bell_alert").?.bool);
    try expectEqual(@as(usize, 2), obj.get("agents").?.array.items.len);
}

test "TUI-THM-001.I5 S3 Esc reverts preview, writes zero files and returns focus" {
    // @test(TUI-THM-001.I5#b87b9d7a)
    // @test(TUI-THM-001.S3#c3fdfdf1)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);

    tokens.setActiveThemeId(.dark, .dark);
    var dialog = ThemeDialog.init(allocator, std.testing.io, path, .dark, .dark);
    defer dialog.deinit();

    try dialog.handleKey(.{ .char = 'j' }, .host_user_key); // light
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key); // catppuccin-mocha
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key); // catppuccin-latte
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key); // tokyo-night
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key); // gruvbox-dark
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key); // gruvbox-light
    try expectEqual(tokens.ThemeId.gruvbox_light, dialog.selectedId());
    try expectEqual(tokens.gruvbox_light_theme, tokens.activeTheme());

    try dialog.handleKey(.escape, .host_user_key);
    try expectEqual(tokens.dark_theme, tokens.activeTheme());
    try expect(!dialog.committed);
    try expect(dialog.close_requested);
    try expectError(error.FileNotFound, readFile(allocator, path));
}

test "TUI-THM-001.E2 save failure keeps config file intact and shows sanitized inline error" {
    // @test(TUI-THM-001.E2#f05b8b92)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek/config.json");
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);

    tokens.setActiveThemeId(.dark, .dark);
    var dialog = ThemeDialog.init(allocator, std.testing.io, path, .dark, .dark);
    defer dialog.deinit();
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key);
    try dialog.handleKey(.enter, .host_user_key);
    try expect(!dialog.committed);
    try expect(!dialog.close_requested);
    const err_text = dialog.errorText() orelse return error.TestUnexpectedResult;
    try expect(std.mem.indexOf(u8, err_text, "Could not save") != null);
    try expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    try expect(std.mem.indexOfScalar(u8, err_text, 0x07) == null);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 72, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.drawIntoWindow(rootWindow(&screen));
    const line = try rowText(allocator, &screen, 17);
    defer allocator.free(line);
    try expect(std.mem.indexOf(u8, line, "Could not save") != null);
    try expect(std.mem.indexOfScalar(u8, line, 0x1b) == null);
}

test "TUI-THM-001.I5 renders light theme selection using active surfaces and borders" {
    // @test(TUI-THM-001.I5#b87b9d7a)
    // @test(TUI-THM-001.S1#b90d5c25)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    tokens.setActiveTheme(tokens.light_theme);
    var dialog = ThemeDialog.init(allocator, null, null, .light, .light);
    defer dialog.deinit();

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 72, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.drawIntoWindow(rootWindow(&screen));

    const border = screen.readCell(0, 0).?;
    try expectEqual(tokens.light_theme.border_dialog.toVaxis(), border.style.fg);
    const interior = screen.readCell(2, 1).?;
    try expectEqual(tokens.light_theme.surface_panel.toVaxis(), interior.style.bg);
    // Theme names rendered; selected row uses distinct selection surface.
    var saw_gruvbox_light = false;
    for (0..20) |r| {
        const line = try rowText(allocator, &screen, @intCast(r));
        defer allocator.free(line);
        if (std.mem.indexOf(u8, line, "gruvbox-light") != null) saw_gruvbox_light = true;
    }
    try expect(saw_gruvbox_light);
    const selected_row: u16 = @intCast(2 + tokens.ThemeId.light.index());
    const selected_cell = screen.readCell(2, selected_row).?;
    try expectEqual(tokens.light_theme.surface_selection.toVaxis(), selected_cell.style.bg);
    const selection_surface = tokens.light_theme.surface_selection;
    try expect(!selection_surface.eql(tokens.light_theme.surface_panel));
    try expect(!selection_surface.eql(tokens.light_theme.surface_bar));
}

test "TUI-THM-001.I5 I6 property: every key/theme navigation and authz stays safe" {
    // @test(TUI-THM-001.I5#b87b9d7a)
    // @test(TUI-THM-001.I6#dc7006d4)
    const testutil = @import("testutil");
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const ids = tokens.ThemeId.all;
            const start = ids[rng.uintLessThan(usize, ids.len)];
            const scheme: tokens.ColorScheme = if (rng.boolean()) .light else .dark;
            var dialog = ThemeDialog.init(allocator, null, null, start, scheme);
            defer dialog.deinit();
            const keys = [_]Key{
                .{ .char = 'j' }, .{ .char = 'k' }, .up, .down, .page_up, .page_down,
            };
            for (0..16) |_| {
                if (rng.boolean()) {
                    const k = keys[rng.uintLessThan(usize, keys.len)];
                    try dialog.handleKey(k, .host_user_key);
                    try expectEqual(dialog.selected, dialog.selectedIndex());
                    try expectEqual(tokens.resolveTheme(dialog.selectedId(), scheme), tokens.activeTheme());
                } else {
                    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
                    const origin = origins[rng.uintLessThan(usize, origins.len)];
                    try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.down, origin));
                }
            }
            // Esc always restores the palette active at init.
            try dialog.handleKey(.escape, .host_user_key);
            try expectEqual(tokens.activeTheme(), dialog.previous_theme);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "ThemeDialog draw is OOM safe" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const previous = tokens.activeTheme();
            defer tokens.setActiveTheme(previous);
            tokens.setActiveTheme(tokens.dark_theme);
            var dialog = ThemeDialog.init(allocator, null, null, .dark, .dark);
            defer dialog.deinit();
            dialog.error_text = save_error_text;
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 72, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            try dialog.drawIntoWindow(rootWindow(&screen));
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG tui theme dialog accepts modified escape, enter and arrow keys" {
    try std.testing.expect(mapKey(.{ .codepoint = vaxis.Key.enter, .mods = .{ .ctrl = true } }) == null);
    try std.testing.expect(mapKey(.{ .codepoint = vaxis.Key.escape, .mods = .{ .alt = true } }) == null);
    try std.testing.expect(mapKey(.{ .codepoint = vaxis.Key.up, .mods = .{ .alt = true } }) == null);
}
