const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const tokens = @import("tokens.zig");

/// Normalized key input for the `[c]` Settings modal.
pub const Key = union(enum) {
    up,
    down,
    left,
    right,
    page_up,
    page_down,
    tab,
    shift_tab,
    escape,
    enter,
    space,
    char: u8,
    chord: config.shortcut.Chord,
    save,
};

/// Explicit error set for the Settings modal controller.
pub const Error = error{
    OutOfMemory,
    ExplicitHostUserActionRequired,
    InvalidShortcut,
    DuplicateShortcut,
    InvalidSplitSize,
    ConfigWriteFailed,
};

pub const save_error_text = "Could not save settings config; previous file kept";
pub const invalid_shortcut_text = "Invalid shortcut; press modifier + key";
pub const duplicate_shortcut_text = "Shortcut already assigned to another action";
pub const size_hint_text = "split_size_percent must be 20..70";

/// Editable snapshot of the live split layout and all seven shortcut bindings.
pub const Draft = struct {
    split_position: config.SplitPosition = config.config.default_split_position,
    split_size_percent: u8 = config.config.default_split_size_percent,
    host_shortcut: config.shortcut.Chord = config.config.default_host_shortcut,
    guest_shortcut: config.shortcut.Chord = config.config.default_guest_shortcut,
    split_shortcut: config.shortcut.Chord = config.config.default_split_shortcut,
    focus_up_shortcut: config.shortcut.Chord = config.config.default_focus_up_shortcut,
    focus_down_shortcut: config.shortcut.Chord = config.config.default_focus_down_shortcut,
    focus_left_shortcut: config.shortcut.Chord = config.config.default_focus_left_shortcut,
    focus_right_shortcut: config.shortcut.Chord = config.config.default_focus_right_shortcut,
};

/// Stable field order for Settings navigation and PageUp/PageDown scrolling.
pub const Field = enum(usize) {
    split_position = 0,
    split_size_percent = 1,
    host_shortcut = 2,
    guest_shortcut = 3,
    split_shortcut = 4,
    focus_up_shortcut = 5,
    focus_down_shortcut = 6,
    focus_left_shortcut = 7,
    focus_right_shortcut = 8,
};

pub const field_count: usize = 9;

const field_labels = [_][]const u8{
    "Split position",
    "Split size",
    "Host menu",
    "Guest VM",
    "Split console",
    "Focus up",
    "Focus down",
    "Focus left",
    "Focus right",
};

fn positionOrdinal(position: config.SplitPosition) usize {
    return switch (position) {
        .bottom => 0,
        .top => 1,
        .left => 2,
        .right => 3,
    };
}

fn positionFromOrdinal(ordinal: usize) config.SplitPosition {
    return switch (ordinal % 4) {
        0 => .bottom,
        1 => .top,
        2 => .left,
        else => .right,
    };
}

fn chordForField(draft: Draft, index: usize) config.shortcut.Chord {
    return switch (index) {
        2 => draft.host_shortcut,
        3 => draft.guest_shortcut,
        4 => draft.split_shortcut,
        5 => draft.focus_up_shortcut,
        6 => draft.focus_down_shortcut,
        7 => draft.focus_left_shortcut,
        else => draft.focus_right_shortcut,
    };
}

fn setChordForField(draft: *Draft, index: usize, chord: config.shortcut.Chord) void {
    switch (index) {
        2 => draft.host_shortcut = chord,
        3 => draft.guest_shortcut = chord,
        4 => draft.split_shortcut = chord,
        5 => draft.focus_up_shortcut = chord,
        6 => draft.focus_down_shortcut = chord,
        7 => draft.focus_left_shortcut = chord,
        else => draft.focus_right_shortcut = chord,
    }
}

fn chordDuplicateForField(draft: Draft, field_index: usize, candidate: config.shortcut.Chord) bool {
    var idx: usize = 2;
    while (idx < field_count) : (idx += 1) {
        if (idx == field_index) continue;
        if (chordForField(draft, idx).eql(candidate)) return true;
    }
    return false;
}

fn isPlainEscape(key: vaxis.Key) bool {
    return key.codepoint == vaxis.Key.escape and
        !key.mods.shift and !key.mods.ctrl and !key.mods.alt and
        !key.mods.super and !key.mods.hyper and !key.mods.meta;
}

fn noPlainMods(key: vaxis.Key) bool {
    return !key.mods.shift and !key.mods.ctrl and !key.mods.alt and
        !key.mods.super and !key.mods.hyper and !key.mods.meta;
}

/// Extract a single printable ASCII character produced by a key event.
fn shiftedPrintableAscii(text: []const u8) ?u21 {
    if (text.len != 1) return null;
    const b = text[0];
    return if (b >= 0x20 and b < 0x7f) b else null;
}

/// Resolve the character a shifted key event actually produced (Kitty reports
/// unshifted codepoints with shifted_codepoint/text; legacy keys send the
/// shifted codepoint directly).
fn shiftedKeyCodepoint(key: vaxis.Key) ?u21 {
    if (key.text) |text| {
        if (shiftedPrintableAscii(text)) |cp| return cp;
    }
    if (key.shifted_codepoint) |cp| {
        if (cp >= 0x20 and cp < 0x7f) return cp;
    }
    return null;
}

/// Convert a configured chord into a canonical vaxis key matching shape.
pub fn chordFromVaxisKey(key: vaxis.Key) ?config.shortcut.Chord {
    if (key.mods.super or key.mods.hyper or key.mods.meta) return null;
    const alt = key.mods.alt;
    const ctrl = key.mods.ctrl;
    var shift = key.mods.shift;
    var cp = key.codepoint;
    if (shift) {
        if (shiftedKeyCodepoint(key)) |shifted_cp| {
            cp = shifted_cp;
            shift = false;
        } else if (cp >= 'a' and cp <= 'z') {
            cp -= 'a' - 'A';
        }
    }
    const mod_count: u8 = @as(u8, @intFromBool(alt)) + @as(u8, @intFromBool(ctrl)) + @as(u8, @intFromBool(shift));
    if (mod_count != 1) return null;
    const modifier_text: []const u8 = if (alt) "Alt" else if (ctrl) "Ctrl" else "Shift";
    var key_buf: [12]u8 = undefined;
    const key_text: []const u8 = switch (cp) {
        vaxis.Key.up => "Up",
        vaxis.Key.down => "Down",
        vaxis.Key.left => "Left",
        vaxis.Key.right => "Right",
        vaxis.Key.space => "Space",
        vaxis.Key.tab => "Tab",
        vaxis.Key.enter, vaxis.Key.kp_enter => "Enter",
        else => blk: {
            if (cp >= vaxis.Key.f1 and cp <= vaxis.Key.f12) {
                const n: u8 = @intCast(cp - vaxis.Key.f1 + 1);
                break :blk std.fmt.bufPrint(&key_buf, "F{d}", .{n}) catch return null;
            }
            if (cp >= 0x21 and cp < 0x7f) {
                const ch: u8 = @intCast(cp);
                key_buf[0] = ch;
                break :blk key_buf[0..1];
            }
            return null;
        },
    };
    var full_buf: [32]u8 = undefined;
    const text = std.fmt.bufPrint(&full_buf, "{s}+{s}", .{ modifier_text, key_text }) catch return null;
    return config.shortcut.Chord.parse(text) catch null;
}

/// Normalize a libvaxis key event into a Settings dialog key.
pub fn mapKey(vkey: vaxis.Key) ?Key {
    if (vkey.codepoint == vaxis.Key.up and noPlainMods(vkey)) return .up;
    if (vkey.codepoint == vaxis.Key.down and noPlainMods(vkey)) return .down;
    if (vkey.codepoint == vaxis.Key.left and noPlainMods(vkey)) return .left;
    if (vkey.codepoint == vaxis.Key.right and noPlainMods(vkey)) return .right;
    if (vkey.codepoint == vaxis.Key.page_up and noPlainMods(vkey)) return .page_up;
    if (vkey.codepoint == vaxis.Key.page_down and noPlainMods(vkey)) return .page_down;
    if (vkey.codepoint == vaxis.Key.tab) {
        if (noPlainMods(vkey)) return .tab;
        if (vkey.mods.shift and !vkey.mods.ctrl and !vkey.mods.alt and
            !vkey.mods.super and !vkey.mods.hyper and !vkey.mods.meta) return .shift_tab;
        return null;
    }
    if (isPlainEscape(vkey)) return .escape;
    if ((vkey.codepoint == vaxis.Key.enter or vkey.codepoint == vaxis.Key.kp_enter) and noPlainMods(vkey)) return .enter;
    if (vkey.codepoint == vaxis.Key.space and noPlainMods(vkey)) return .space;
    if (vkey.mods.ctrl or vkey.mods.alt or vkey.mods.super or vkey.mods.hyper or vkey.mods.meta) return null;
    var cp = vkey.codepoint;
    if (vkey.mods.shift) {
        if (shiftedKeyCodepoint(vkey)) |shifted_cp| {
            cp = shifted_cp;
        } else if (cp >= 'a' and cp <= 'z') {
            cp -= 'a' - 'A';
        }
    }
    if (cp >= 0x20 and cp < 0x7f) {
        return .{ .char = @intCast(cp) };
    }
    return null;
}

/// Interactive `[c] Settings` modal (`TUI-NAV-001.I2`, `I7`, `CFG-HST-001.I8`).
/// Live-applies draft changes for immediate layout/shortcut preview, writes
/// `config.json` atomically on save, and reverts live state on Esc with zero writes.
pub const SettingsDialog = struct {
    allocator: std.mem.Allocator,
    io: ?std.Io,
    config_path: ?[]const u8,
    initial: Draft,
    draft: Draft,
    selected: usize = 0,
    recording: bool = false,
    visible_rows: usize = field_count,
    committed: bool = false,
    close_requested: bool = false,
    changed: bool = false,
    error_text: ?[]const u8 = null,
    arena: std.heap.ArenaAllocator,

    pub fn init(
        allocator: std.mem.Allocator,
        io: ?std.Io,
        config_path: ?[]const u8,
        initial: Draft,
    ) SettingsDialog {
        return .{
            .allocator = allocator,
            .io = io,
            .config_path = config_path,
            .initial = initial,
            .draft = initial,
            .arena = std.heap.ArenaAllocator.init(allocator),
        };
    }

    pub fn deinit(self: *SettingsDialog) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn selectedIndex(self: *const SettingsDialog) usize {
        return self.selected;
    }

    pub fn selectedField(self: *const SettingsDialog) Field {
        return @fromBackingInt(@intCast(self.selected));
    }

    pub fn errorText(self: *const SettingsDialog) ?[]const u8 {
        return self.error_text;
    }

    pub fn isRecording(self: *const SettingsDialog) bool {
        return self.recording;
    }

    pub fn currentDraft(self: *const SettingsDialog) Draft {
        return self.draft;
    }

    pub fn pageSize(self: *const SettingsDialog) usize {
        if (self.visible_rows <= 1) return 1;
        return self.visible_rows - 1;
    }

    /// Consume the live-preview dirty flag so the session can apply Router/Manager updates.
    pub fn takeChanged(self: *SettingsDialog) bool {
        const result = self.changed;
        self.changed = false;
        return result;
    }

    /// Restore the draft to the values captured when the modal opened.
    pub fn cancel(self: *SettingsDialog) void {
        const before = self.draft;
        self.draft = self.initial;
        self.recording = false;
        self.error_text = null;
        self.committed = false;
        self.close_requested = false;
        if (!std.meta.eql(before, self.draft)) self.changed = true;
    }

    fn moveBy(self: *SettingsDialog, delta: i64) void {
        const last: i64 = @intCast(field_count - 1);
        const cur: i64 = @intCast(self.selected);
        const next = std.math.clamp(cur + delta, 0, last);
        self.selected = @intCast(next);
    }

    fn setPosition(self: *SettingsDialog, position: config.SplitPosition) void {
        if (self.draft.split_position == position) return;
        self.draft.split_position = position;
        self.changed = true;
    }

    fn cyclePosition(self: *SettingsDialog, forward: bool) void {
        const ord = positionOrdinal(self.draft.split_position);
        const next = if (forward) (ord + 1) % 4 else (ord + 3) % 4;
        self.setPosition(positionFromOrdinal(next));
    }

    fn adjustSize(self: *SettingsDialog, delta: i64) void {
        const cur: i64 = @intCast(self.draft.split_size_percent);
        const min: i64 = @intCast(config.config.min_split_size_percent);
        const max: i64 = @intCast(config.config.max_split_size_percent);
        const next: u8 = @intCast(std.math.clamp(cur + delta, min, max));
        if (next == self.draft.split_size_percent) return;
        self.draft.split_size_percent = next;
        self.changed = true;
    }

    fn adjustLeft(self: *SettingsDialog) void {
        switch (self.selectedField()) {
            .split_position => self.cyclePosition(false),
            .split_size_percent => self.adjustSize(-5),
            else => {},
        }
    }

    fn adjustRight(self: *SettingsDialog) void {
        switch (self.selectedField()) {
            .split_position => self.cyclePosition(true),
            .split_size_percent => self.adjustSize(5),
            else => {},
        }
    }

    fn adjustSpace(self: *SettingsDialog) void {
        switch (self.selectedField()) {
            .split_position => self.cyclePosition(true),
            .split_size_percent => self.adjustSize(5),
            else => {},
        }
    }

    fn applyRecordedChord(self: *SettingsDialog, chord: config.shortcut.Chord) Error!void {
        if (self.selected < 2) return error.InvalidShortcut;
        if (chordDuplicateForField(self.draft, self.selected, chord)) {
            self.error_text = duplicate_shortcut_text;
            return error.DuplicateShortcut;
        }
        if (self.error_text != null) self.error_text = null;
        if (!chordForField(self.draft, self.selected).eql(chord)) {
            setChordForField(&self.draft, self.selected, chord);
            self.changed = true;
        }
        self.recording = false;
    }

    fn persist(self: *SettingsDialog) Error!void {
        self.error_text = null;
        if (self.draft.split_size_percent < config.config.min_split_size_percent or
            self.draft.split_size_percent > config.config.max_split_size_percent)
        {
            self.error_text = size_hint_text;
            return error.InvalidSplitSize;
        }
        var idx: usize = 2;
        while (idx < field_count) : (idx += 1) {
            if (chordDuplicateForField(self.draft, idx, chordForField(self.draft, idx))) {
                self.error_text = duplicate_shortcut_text;
                return error.DuplicateShortcut;
            }
        }
        const io = self.io orelse {
            self.error_text = save_error_text;
            return error.ConfigWriteFailed;
        };
        const path = self.config_path orelse {
            self.error_text = save_error_text;
            return error.ConfigWriteFailed;
        };
        config.config.saveSettings(io, self.allocator, path, .{
            .host_shortcut = self.draft.host_shortcut,
            .guest_shortcut = self.draft.guest_shortcut,
            .split_shortcut = self.draft.split_shortcut,
            .split_position = self.draft.split_position,
            .split_size_percent = self.draft.split_size_percent,
            .focus_up_shortcut = self.draft.focus_up_shortcut,
            .focus_down_shortcut = self.draft.focus_down_shortcut,
            .focus_left_shortcut = self.draft.focus_left_shortcut,
            .focus_right_shortcut = self.draft.focus_right_shortcut,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.error_text = save_error_text;
                return error.ConfigWriteFailed;
            },
        };
        self.committed = true;
        self.close_requested = true;
    }

    fn activate(self: *SettingsDialog) Error!void {
        switch (self.selectedField()) {
            .split_position, .split_size_percent => try self.persist(),
            else => {
                self.recording = true;
                self.error_text = null;
            },
        }
    }

    /// Handle a normalized host-user key (`j`/`k`/arrows/PgUp/PgDn/Tab/Shift+Tab/Space/Enter/Esc/s).
    /// Every non-host-user origin is rejected before mutation.
    /// @implements(TUI-NAV-001.I8#020bb9bb)
    pub fn handleKey(self: *SettingsDialog, key: Key, origin: security.authz.Origin) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (self.recording) {
            switch (key) {
                .escape => {
                    self.recording = false;
                    self.error_text = null;
                },
                .chord => |chord| try self.applyRecordedChord(chord),
                else => {
                    self.error_text = invalid_shortcut_text;
                    return error.InvalidShortcut;
                },
            }
            return;
        }
        switch (key) {
            .up => self.moveBy(-1),
            .down => self.moveBy(1),
            .left => self.adjustLeft(),
            .right => self.adjustRight(),
            .page_up => self.moveBy(-@as(i64, @intCast(self.pageSize()))),
            .page_down => self.moveBy(@as(i64, @intCast(self.pageSize()))),
            .tab => self.moveBy(1),
            .shift_tab => self.moveBy(-1),
            .space => self.adjustSpace(),
            .enter => try self.activate(),
            .escape => {
                self.cancel();
                self.close_requested = true;
            },
            .save => try self.persist(),
            .chord => {},
            .char => |ch| switch (ch) {
                'j' => self.moveBy(1),
                'k' => self.moveBy(-1),
                's', 'S' => try self.persist(),
                else => {},
            },
        }
    }

    /// Handle a raw libvaxis key event from the session loop. While recording,
    /// raw chords pass through without being interpreted as navigation.
    pub fn handleVaxisKey(
        self: *SettingsDialog,
        vkey: vaxis.Key,
        origin: security.authz.Origin,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (self.recording) {
            if (isPlainEscape(vkey)) {
                self.recording = false;
                self.error_text = null;
                return;
            }
            if (chordFromVaxisKey(vkey)) |chord| {
                return self.applyRecordedChord(chord);
            }
            self.error_text = invalid_shortcut_text;
            return error.InvalidShortcut;
        }
        if (vkey.mods.ctrl and !vkey.mods.alt and !vkey.mods.shift and !vkey.mods.super and !vkey.mods.hyper and !vkey.mods.meta and
            vkey.codepoint < 128 and std.ascii.toLower(@intCast(vkey.codepoint)) == 's')
        {
            try self.persist();
            return;
        }
        const mapped = mapKey(vkey) orelse return;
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
            var row: u16 = 1;
            while (row + 1 < win.height) : (row += 1) {
                win.writeCell(0, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = style });
                win.writeCell(win.width - 1, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = style });
            }
        }
    }

    fn scrollStart(selected: usize, total: usize, rows: usize) usize {
        if (rows == 0 or total <= rows) return 0;
        if (selected < rows) return 0;
        return @min(selected - rows + 1, total - rows);
    }

    fn valueForField(self: *const SettingsDialog, arena: std.mem.Allocator, index: usize) Error![]const u8 {
        switch (index) {
            0 => return self.draft.split_position.label(),
            1 => return std.fmt.allocPrint(arena, "{d}%", .{self.draft.split_size_percent}) catch return error.OutOfMemory,
            else => {
                var buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
                const text = chordForField(self.draft, index).canonical(&buf);
                return arena.dupe(u8, text) catch return error.OutOfMemory;
            },
        }
    }

    /// Draw the Settings modal into `win` using the active `Theme` tokens.
    pub fn drawIntoWindow(self: *SettingsDialog, win: vaxis.Window) Error!void {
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
        const title = "Settings";
        _ = try writeClipped(win, arena, inner_x, 1, inner_w, title, fg, bg, true);
        const subtitle = "Split layout & shortcuts";
        const sub_w = textWidth(subtitle);
        if (inner_w >= textWidth(title) + 2 + sub_w) {
            _ = try writeClipped(win, arena, win.width - 2 - sub_w, 1, sub_w, subtitle, secondary, bg, false);
        }

        const footer_row = win.height - 2;
        const has_error = self.error_text != null and win.height >= 7;
        const error_row = win.height - 3;
        const list_top: u16 = 2;
        const list_bottom: u16 = if (has_error) error_row else footer_row;
        const list_rows: usize = if (list_bottom > list_top) list_bottom - list_top else 0;
        self.visible_rows = if (list_rows > 0) list_rows else 1;

        const start = scrollStart(self.selected, field_count, list_rows);
        var idx: usize = 0;
        while (idx < list_rows and start + idx < field_count) : (idx += 1) {
            const field_index = start + idx;
            const row: u16 = list_top + @as(u16, @intCast(idx));
            const is_selected = field_index == self.selected;
            const row_bg = if (is_selected) theme.surface_selection else bg;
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
            const label_fg = if (is_selected) fg else secondary;
            col += try writeClipped(win, arena, col, row, inner_w -| (col - inner_x), field_labels[field_index], label_fg, row_bg, is_selected);
            const value_text: []const u8 = if (self.recording and is_selected)
                "Press chord... (Esc cancel)"
            else
                try self.valueForField(arena, field_index);
            if (col + 2 < win.width - 2) {
                const value_fg = if (self.recording and is_selected) theme.warning else if (is_selected) fg else secondary;
                _ = try writeClipped(win, arena, col + 2, row, (win.width - 2) -| (col + 2), value_text, value_fg, row_bg, is_selected or (self.recording and is_selected));
            }
        }

        if (self.error_text) |err_text| {
            if (has_error) {
                _ = try writeClipped(win, arena, inner_x, error_row, inner_w, err_text, theme.danger, bg, true);
            }
        }

        const hint = if (self.recording)
            "Enter chord (modifier+key) \u{00B7} Esc cancel recording"
        else
            "j/k move \u{00B7} \u{2190}/\u{2192}/Space adjust \u{00B7} Enter record \u{00B7} s save \u{00B7} Esc revert";
        _ = try writeClipped(win, arena, inner_x, footer_row, inner_w, hint, secondary, bg, false);
    }

    pub fn draw(self: *SettingsDialog, win: vaxis.Window) Error!void {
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

fn testInitial() Draft {
    return .{};
}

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

fn screenText(allocator: std.mem.Allocator, screen: *vaxis.Screen) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (0..screen.height) |row| {
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            try out.appendSlice(allocator, cell.char.grapheme);
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

fn readTmpConfig(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

test "Settings authorization, navigation, PageUp/PageDown, position cycling and size bounds" {
    // @test(TUI-NAV-001.I2#45fa698d)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var dialog = SettingsDialog.init(allocator, null, null, testInitial());
    defer dialog.deinit();

    // Every non-host-user origin is rejected before any mutation.
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    for (origins) |origin| {
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.down, origin));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.right, origin));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.enter, origin));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.save, origin));
        try expectError(error.ExplicitHostUserActionRequired, dialog.handleVaxisKey(.{ .codepoint = 'j' }, origin));
    }
    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    try expect(dialog.errorText() == null);

    // j/k and arrow navigation clamp without marking live changes.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key);
    try expectEqual(@as(usize, 1), dialog.selectedIndex());
    try dialog.handleKey(.down, .host_user_key);
    try expectEqual(@as(usize, 2), dialog.selectedIndex());
    try dialog.handleKey(.up, .host_user_key);
    try dialog.handleKey(.{ .char = 'k' }, .host_user_key);
    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    try dialog.handleKey(.up, .host_user_key);
    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    try expect(!dialog.takeChanged());

    // Page size is max(1, visible_rows - 1) and clamps strictly at field bounds.
    dialog.visible_rows = 5;
    try expectEqual(@as(usize, 4), dialog.pageSize());
    try dialog.handleKey(.page_down, .host_user_key);
    try expectEqual(@as(usize, 4), dialog.selectedIndex());
    try dialog.handleKey(.page_down, .host_user_key);
    try expectEqual(@as(usize, 8), dialog.selectedIndex());
    try dialog.handleKey(.page_down, .host_user_key);
    try expectEqual(@as(usize, 8), dialog.selectedIndex());
    try dialog.handleKey(.page_up, .host_user_key);
    try expectEqual(@as(usize, 4), dialog.selectedIndex());
    try dialog.handleKey(.page_up, .host_user_key);
    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    try dialog.handleKey(.page_up, .host_user_key);
    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    dialog.visible_rows = 1;
    try expectEqual(@as(usize, 1), dialog.pageSize());

    // split_position cycles bottom -> top -> left -> right -> bottom with Right/Space; Left reverses.
    try dialog.handleKey(.right, .host_user_key);
    try expectEqual(config.SplitPosition.top, dialog.currentDraft().split_position);
    try expect(dialog.takeChanged());
    try dialog.handleKey(.space, .host_user_key);
    try expectEqual(config.SplitPosition.left, dialog.currentDraft().split_position);
    try dialog.handleKey(.right, .host_user_key);
    try expectEqual(config.SplitPosition.right, dialog.currentDraft().split_position);
    try dialog.handleKey(.right, .host_user_key);
    try expectEqual(config.SplitPosition.bottom, dialog.currentDraft().split_position);
    try dialog.handleKey(.left, .host_user_key);
    try expectEqual(config.SplitPosition.right, dialog.currentDraft().split_position);
    try dialog.handleKey(.space, .host_user_key);
    try expectEqual(config.SplitPosition.bottom, dialog.currentDraft().split_position);

    // split_size_percent moves by 5 and clamps to 20..70; Space increments.
    try dialog.handleKey(.down, .host_user_key);
    try expectEqual(Field.split_size_percent, dialog.selectedField());
    try dialog.handleKey(.right, .host_user_key);
    try expectEqual(@as(u8, 40), dialog.currentDraft().split_size_percent);
    try expect(dialog.takeChanged());
    for (0..10) |_| try dialog.handleKey(.right, .host_user_key);
    try expectEqual(@as(u8, 70), dialog.currentDraft().split_size_percent);
    for (0..12) |_| try dialog.handleKey(.left, .host_user_key);
    try expectEqual(@as(u8, 20), dialog.currentDraft().split_size_percent);
    try dialog.handleKey(.space, .host_user_key);
    try expectEqual(@as(u8, 25), dialog.currentDraft().split_size_percent);
    // Navigation and no-op adjustments do not mark dirty.
    try expect(dialog.takeChanged());
    try dialog.handleKey(.left, .host_user_key);
    try expect(dialog.takeChanged());
}

test "Settings shortcut recording captures chords with syntax and 7-way duplicate validation" {
    // @test(TUI-NAV-001.I2#45fa698d)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    // @test(CFG-HST-001.I5#d78d89d1)
    const allocator = std.testing.allocator;
    var dialog = SettingsDialog.init(allocator, null, null, testInitial());
    defer dialog.deinit();

    // chordFromVaxisKey syntax matrix.
    const alt_z = chordFromVaxisKey(.{ .codepoint = 'z', .mods = .{ .alt = true } });
    try expect(alt_z != null);
    var alt_z_buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
    try expectEqualStrings("Alt+Z", alt_z.?.canonical(&alt_z_buf));
    try expect(chordFromVaxisKey(.{ .codepoint = vaxis.Key.up, .mods = .{ .alt = true } }) != null);
    try expect(chordFromVaxisKey(.{ .codepoint = vaxis.Key.left, .mods = .{ .shift = true } }) != null);
    try expect(chordFromVaxisKey(.{ .codepoint = ' ', .mods = .{ .ctrl = true } }) != null);
    try expect(chordFromVaxisKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }) != null);
    try expect(chordFromVaxisKey(.{ .codepoint = vaxis.Key.f12, .mods = .{ .alt = true } }) != null);
    try expect(chordFromVaxisKey(.{ .codepoint = 'a', .mods = .{ .shift = true } }) == null);
    try expect(chordFromVaxisKey(.{ .codepoint = 'i', .mods = .{ .ctrl = true } }) == null);
    try expect(chordFromVaxisKey(.{ .codepoint = 'm', .mods = .{ .ctrl = true } }) == null);
    try expect(chordFromVaxisKey(.{ .codepoint = 'a', .mods = .{ .alt = true, .shift = true } }) == null);
    try expect(chordFromVaxisKey(.{ .codepoint = 'a' }) == null);
    try expect(chordFromVaxisKey(.{ .codepoint = 'a', .mods = .{ .alt = true, .super = true } }) == null);
    try expect(chordFromVaxisKey(.{ .codepoint = 0x2103, .mods = .{ .alt = true } }) == null);

    // Move to Host menu row (index 2) and start recording with Enter.
    try dialog.handleKey(.down, .host_user_key);
    try dialog.handleKey(.down, .host_user_key);
    try expectEqual(Field.host_shortcut, dialog.selectedField());
    try dialog.handleKey(.enter, .host_user_key);
    try expect(dialog.isRecording());

    // Authz applies during recording too.
    try expectError(error.ExplicitHostUserActionRequired, dialog.handleVaxisKey(.{ .codepoint = 'x', .mods = .{ .alt = true } }, .daemon_event));
    try expect(dialog.isRecording());

    // Syntax validation: no modifier stays recording with inline error.
    try expectError(error.InvalidShortcut, dialog.handleVaxisKey(.{ .codepoint = 'x' }, .host_user_key));
    try expect(dialog.isRecording());
    try expectEqualStrings(invalid_shortcut_text, dialog.errorText().?);

    // 7-way duplicate check against every other bound shortcut.
    const others = [_]config.shortcut.Chord{
        testInitial().guest_shortcut,
        testInitial().split_shortcut,
        testInitial().focus_up_shortcut,
        testInitial().focus_down_shortcut,
        testInitial().focus_left_shortcut,
        testInitial().focus_right_shortcut,
    };
    for (others) |existing| {
        try expectError(error.DuplicateShortcut, dialog.handleKey(.{ .chord = existing }, .host_user_key));
        try expect(dialog.isRecording());
        try expectEqualStrings(duplicate_shortcut_text, dialog.errorText().?);
    }

    // Valid recorded chord clears error, exits recording and marks live changed.
    try dialog.handleVaxisKey(.{ .codepoint = 'z', .mods = .{ .alt = true } }, .host_user_key);
    try expect(!dialog.isRecording());
    try expect(dialog.errorText() == null);
    try expect(dialog.takeChanged());
    try expect(dialog.currentDraft().host_shortcut.eql(try config.shortcut.Chord.parse("Alt+Z")));

    // Every one of the seven shortcut fields is recordable with a distinct valid chord.
    const candidates = [_]config.shortcut.Chord{
        try config.shortcut.Chord.parse("Alt+5"),
        try config.shortcut.Chord.parse("Alt+6"),
        try config.shortcut.Chord.parse("Alt+1"),
        try config.shortcut.Chord.parse("Alt+2"),
        try config.shortcut.Chord.parse("Ctrl+Space"),
        try config.shortcut.Chord.parse("Shift+F2"),
        try config.shortcut.Chord.parse("Alt+3"),
        try config.shortcut.Chord.parse("Alt+4"),
        try config.shortcut.Chord.parse("Alt+5"),
    };
    // Start from index 2; use fresh dialogs to test each shortcut row individually.
    for (2..field_count) |field_index| {
        var one = SettingsDialog.init(allocator, null, null, testInitial());
        defer one.deinit();
        for (0..field_index) |_| try one.handleKey(.down, .host_user_key);
        try one.handleKey(.enter, .host_user_key);
        try expect(one.isRecording());
        try one.handleKey(.{ .chord = candidates[field_index] }, .host_user_key);
        try expect(!one.isRecording());
        try expect(one.takeChanged());
        const got = switch (field_index) {
            2 => one.currentDraft().host_shortcut,
            3 => one.currentDraft().guest_shortcut,
            4 => one.currentDraft().split_shortcut,
            5 => one.currentDraft().focus_up_shortcut,
            6 => one.currentDraft().focus_down_shortcut,
            7 => one.currentDraft().focus_left_shortcut,
            else => one.currentDraft().focus_right_shortcut,
        };
        try expect(got.eql(candidates[field_index]));
    }

    // Escape during recording cancels only recording, not the modal.
    try dialog.handleKey(.enter, .host_user_key);
    try expect(dialog.isRecording());
    try dialog.handleKey(.escape, .host_user_key);
    try expect(!dialog.isRecording());
    try expect(dialog.errorText() == null);
    try expect(!dialog.close_requested);
}

test "Settings live draft saves atomically via config.saveSettings and Esc reverts with zero writes" {
    // @test(TUI-NAV-001.I2#45fa698d)
    // @test(CFG-HST-001.I8#a773fd09)
    // @test(TUI-NAV-001.I3#d6169625)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "perithek");
    const base = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    defer allocator.free(base);
    const path = try std.fmt.allocPrint(allocator, "{s}/perithek/config.json", .{base});
    defer allocator.free(path);
    const initial_json = "{\"bell_alert\":true,\"vm_shell\":\"/bin/zsh\",\"templates_dir\":\"/opt/tpl\",\"agents\":[\"claude\",\"vibe\"],\"theme\":\"dark\"}";
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "perithek/config.json",
        .data = initial_json,
    });

    // Draft changes live-preview in memory without touching disk until save.
    var dialog = SettingsDialog.init(allocator, std.testing.io, path, testInitial());
    defer dialog.deinit();
    try dialog.handleKey(.right, .host_user_key); // split_position -> top
    try expect(dialog.takeChanged());
    try dialog.handleKey(.down, .host_user_key);
    try dialog.handleKey(.right, .host_user_key); // size 35 -> 40
    try expect(dialog.takeChanged());
    try dialog.handleKey(.down, .host_user_key); // Host menu
    try dialog.handleKey(.enter, .host_user_key);
    try dialog.handleKey(.{ .chord = try config.shortcut.Chord.parse("Alt+Z") }, .host_user_key);
    try expect(dialog.takeChanged());
    const before_save = try readTmpConfig(allocator, path);
    defer allocator.free(before_save);
    try expectEqualStrings(initial_json, before_save);
    try expect(!dialog.committed);
    try expect(!dialog.close_requested);

    // Save via s persists atomically and preserves unrelated fields.
    try dialog.handleKey(.{ .char = 's' }, .host_user_key);
    try expect(dialog.committed);
    try expect(dialog.close_requested);
    try expect(dialog.errorText() == null);
    const saved = try readTmpConfig(allocator, path);
    defer allocator.free(saved);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, saved, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try expectEqualStrings("top", obj.get("split_position").?.string);
    try expectEqual(@as(i64, 40), obj.get("split_size_percent").?.integer);
    try expectEqualStrings("Alt+Z", obj.get("host_shortcut").?.string);
    try expectEqualStrings("Alt+I", obj.get("guest_shortcut").?.string);
    try expectEqualStrings("Alt+H", obj.get("split_shortcut").?.string);
    try expect(obj.get("bell_alert").?.bool);
    try expectEqualStrings("/bin/zsh", obj.get("vm_shell").?.string);
    try expectEqualStrings("/opt/tpl", obj.get("templates_dir").?.string);
    try expectEqualStrings("dark", obj.get("theme").?.string);
    try expectEqual(@as(usize, 2), obj.get("agents").?.array.items.len);

    // Esc reverts draft to initial and performs zero disk writes.
    var revert = SettingsDialog.init(allocator, std.testing.io, path, testInitial());
    defer revert.deinit();
    const saved_before_revert = try readTmpConfig(allocator, path);
    defer allocator.free(saved_before_revert);
    try revert.handleKey(.right, .host_user_key);
    try revert.handleKey(.down, .host_user_key);
    try revert.handleKey(.space, .host_user_key);
    try revert.handleKey(.down, .host_user_key);
    try revert.handleKey(.enter, .host_user_key);
    try revert.handleKey(.{ .chord = try config.shortcut.Chord.parse("Alt+Q") }, .host_user_key);
    try expect(revert.takeChanged());
    try revert.handleKey(.escape, .host_user_key);
    try expect(revert.close_requested);
    try expect(!revert.committed);
    try expect(std.meta.eql(testInitial(), revert.currentDraft()));
    const after_revert = try readTmpConfig(allocator, path);
    defer allocator.free(after_revert);
    try expectEqualStrings(saved_before_revert, after_revert);

    // Enter on a non-shortcut field commits atomically and closes.
    var commit = SettingsDialog.init(allocator, std.testing.io, path, testInitial());
    defer commit.deinit();
    try commit.handleKey(.left, .host_user_key); // bottom -> right
    try commit.handleKey(.enter, .host_user_key);
    try expect(commit.committed);
    try expect(commit.close_requested);
    const committed = try readTmpConfig(allocator, path);
    defer allocator.free(committed);
    var parsed2 = try std.json.parseFromSlice(std.json.Value, allocator, committed, .{});
    defer parsed2.deinit();
    try expectEqualStrings("right", parsed2.value.object.get("split_position").?.string);

    // Save failure keeps modal open with inline error and previous file intact.
    var fail = SettingsDialog.init(allocator, std.testing.io, null, testInitial());
    defer fail.deinit();
    try fail.handleKey(.right, .host_user_key);
    try expectError(error.ConfigWriteFailed, fail.handleKey(.save, .host_user_key));
    try expect(fail.errorText() != null);
    try expectEqualStrings(save_error_text, fail.errorText().?);
    try expect(!fail.committed);
    try expect(!fail.close_requested);
    const unchanged = try readTmpConfig(allocator, path);
    defer allocator.free(unchanged);
    try expectEqualStrings(committed, unchanged);
}

test "Settings modal renders active Theme tokens across light and dark themes" {
    // @test(TUI-NAV-001.I2#45fa698d)
    // @test(TUI-THM-001.I3#ef739505)
    const allocator = std.testing.allocator;
    const previous = tokens.activeTheme();
    defer tokens.setActiveTheme(previous);

    const themes = [_]tokens.Theme{ tokens.dark_theme, tokens.light_theme };
    for (themes) |theme| {
        tokens.setActiveTheme(theme);
        var dialog = SettingsDialog.init(allocator, null, null, testInitial());
        defer dialog.deinit();
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 22, .cols = 76, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try dialog.drawIntoWindow(rootWindow(&screen));

        const corner = screen.readCell(0, 0).?;
        try expectEqualStrings("\u{256D}", corner.char.grapheme);
        try expect(corner.style.fg.eql(theme.border_dialog.toVaxis()));
        try expect(corner.style.bg.eql(theme.surface_panel.toVaxis()));
        // Selected row uses surface_selection bar across inner width.
        const selected_cell = screen.readCell(2, 2).?;
        try expect(selected_cell.style.bg.eql(theme.surface_selection.toVaxis()));
        const unselected = screen.readCell(2, 4).?;
        try expect(unselected.style.bg.eql(theme.surface_panel.toVaxis()));

        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try expect(std.mem.indexOf(u8, text, "Settings") != null);
        try expect(std.mem.indexOf(u8, text, "Split position") != null);
        try expect(std.mem.indexOf(u8, text, "bottom") != null);
        try expect(std.mem.indexOf(u8, text, "Split size") != null);
        try expect(std.mem.indexOf(u8, text, "35%") != null);
        try expect(std.mem.indexOf(u8, text, "Host menu") != null);
        try expect(std.mem.indexOf(u8, text, "Alt+M") != null);
        try expect(std.mem.indexOf(u8, text, "Enter record") != null);

        // Recording state shows inline prompt and error rendering uses danger token.
        dialog.selected = 2;
        try dialog.handleKey(.enter, .host_user_key);
        dialog.handleVaxisKey(.{ .codepoint = 'a' }, .host_user_key) catch {};
        try dialog.drawIntoWindow(rootWindow(&screen));
        const text2 = try screenText(allocator, &screen);
        defer allocator.free(text2);
        try expect(std.mem.indexOf(u8, text2, "Press chord") != null);
        try expect(std.mem.indexOf(u8, text2, invalid_shortcut_text) != null);
        var found_danger = false;
        for (0..screen.height) |row| {
            const cell = screen.readCell(2, @intCast(row)).?;
            if (cell.style.fg.eql(theme.danger.toVaxis())) found_danger = true;
        }
        try expect(found_danger);
        try expect(!theme.surface_panel.eql(tokens.dark_theme.surface_panel) or !theme.surface_panel.eql(tokens.light_theme.surface_panel));
    }
    // Explicit light/dark surface distinction check.
    try expect(!tokens.dark_theme.surface_panel.eql(tokens.light_theme.surface_panel));
    try expect(!tokens.dark_theme.surface_selection.eql(tokens.light_theme.surface_selection));
}

test "Settings modal draw is OOM safe" {
    const Runner = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var dialog = SettingsDialog.init(allocator, null, null, testInitial());
            defer dialog.deinit();
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 72, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            try dialog.drawIntoWindow(rootWindow(&screen));
            try dialog.handleKey(.down, .host_user_key);
            try dialog.drawIntoWindow(rootWindow(&screen));
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{});
}

test "TUI-NAV-001.I8 SettingsDialog Tab/Shift+Tab moves focus without advancing at bounds" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var dialog = SettingsDialog.init(allocator, null, null, testInitial());
    defer dialog.deinit();

    try expectEqual(Key.tab, mapKey(.{ .codepoint = vaxis.Key.tab }).?);
    try expectEqual(Key.shift_tab, mapKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try expect(mapKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true, .alt = true } }) == null);

    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    try dialog.handleKey(.shift_tab, .host_user_key);
    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    try dialog.handleVaxisKey(.{ .codepoint = vaxis.Key.tab }, .host_user_key);
    try expectEqual(@as(usize, 1), dialog.selectedIndex());
    try dialog.handleVaxisKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }, .host_user_key);
    try expectEqual(@as(usize, 0), dialog.selectedIndex());
    try dialog.handleKey(.down, .host_user_key);
    try dialog.handleKey(.down, .host_user_key);
    try expectEqual(@as(usize, 2), dialog.selectedIndex());
    try dialog.handleKey(.shift_tab, .host_user_key);
    try expectEqual(@as(usize, 1), dialog.selectedIndex());

    try expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.shift_tab, .daemon_event));
    try expectError(error.ExplicitHostUserActionRequired, dialog.handleVaxisKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }, .daemon_event));
    try expectEqual(@as(usize, 1), dialog.selectedIndex());
}

test "REVIEW-BUG tui settings dialog ignores shifted Kitty key text and shifted save" {
    const alt_shift_1 = vaxis.Key{
        .codepoint = '1',
        .mods = .{ .alt = true, .shift = true },
        .shifted_codepoint = '!',
        .text = "!",
    };
    const chord = chordFromVaxisKey(alt_shift_1) orelse return error.TestUnexpectedResult;
    var buf: [config.shortcut.Chord.max_canonical_len]u8 = undefined;
    try std.testing.expectEqualStrings("Alt+!", chord.canonical(&buf));

    const shift_s = vaxis.Key{
        .codepoint = 's',
        .mods = .{ .shift = true },
        .shifted_codepoint = 'S',
        .text = "S",
    };
    const mapped = mapKey(shift_s) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Key{ .char = 'S' }, mapped);
}
