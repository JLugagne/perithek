const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const config = @import("config");
const terminal = @import("terminal");
const tui = @import("tui");
const vaxis = @import("vaxis");
const templates = @import("templates.zig");
const store_mod = @import("store.zig");
const editor_dialog = @import("editor_dialog.zig");
const editor_model = @import("editor_model.zig");

/// Outcome of the startup template dialog state machine.
pub const Outcome = enum { active, selected, cancelled, edit_template };

/// Error set for dialog state transitions and rendering.
pub const Error = error{OutOfMemory};

/// Inputs for constructing the startup template selection dialog.
pub const Options = struct {
    templates_dir: ?[]const u8 = null,
    home: []const u8 = "",
    agents: []const []const u8 = &.{},
    cli_agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8 = "",
    local_path: []const u8 = "./sbxenv.yaml",
    resolved_mounts: []const terminal.cli.WorkspaceMount = &.{},
};

/// Normalized host key events consumed by the dialog state machine.
pub const Key = union(enum) {
    up,
    down,
    page_up,
    page_down,
    tab,
    shift_tab,
    enter,
    escape,
    backspace,
    char: u8,
};

fn mapVaxisKey(vkey: vaxis.Key) ?Key {
    if (vkey.mods.ctrl or vkey.mods.alt or vkey.mods.super or vkey.mods.meta) return null;
    if (vkey.codepoint == vaxis.Key.up) return .up;
    if (vkey.codepoint == vaxis.Key.down) return .down;
    if (vkey.codepoint == vaxis.Key.page_up) return .page_up;
    if (vkey.codepoint == vaxis.Key.page_down) return .page_down;
    if (vkey.codepoint == vaxis.Key.tab) return if (vkey.mods.shift) .shift_tab else .tab;
    if (vkey.codepoint == vaxis.Key.escape) return .escape;
    if (vkey.codepoint == vaxis.Key.enter or vkey.codepoint == vaxis.Key.kp_enter) return .enter;
    if (vkey.codepoint == vaxis.Key.backspace) return .backspace;
    if (vkey.text) |text| {
        if (text.len == 1 and text[0] >= 0x20 and text[0] < 0x7f) return .{ .char = text[0] };
    }
    if (vkey.mods.shift) {
        if (vkey.shifted_codepoint) |shifted| {
            if (shifted >= 0x20 and shifted < 0x7f) return .{ .char = @intCast(shifted) };
        }
        if (vkey.codepoint >= 'a' and vkey.codepoint <= 'z') {
            return .{ .char = std.ascii.toUpper(@intCast(vkey.codepoint)) };
        }
    }
    if (vkey.codepoint >= 0x20 and vkey.codepoint < 0x7f) return .{ .char = @intCast(vkey.codepoint) };
    return null;
}

fn defaultModeFor(candidate: *const templates.Candidate) templates.Mode {
    return if (candidate.kind == .template_dir) .override else .copy;
}

fn materializeErrorText(err: templates.MaterializeError) []const u8 {
    return switch (err) {
        error.OutOfMemory => "out of memory while writing sbxenv.yaml",
        error.InvalidAgentName => "invalid agent name",
        error.InvalidTemplate => "template cannot be used in this mode",
        error.TemplateReadFailed => "template could not be read",
        error.MalformedTemplate => "template is malformed YAML",
        error.InvalidSandboxName => "sandbox name is invalid",
        error.InvalidWorkspaceMount => "folder mount is invalid",
        error.WriteFailed => "failed to write local sbxenv.yaml",
    };
}

/// Pure startup template selection state machine plus `vaxis` renderer.
/// @implements(FLD-TPL-001#36e0f73f)
/// @implements(FLD-TPL-001.I3#a7990dc2)
/// @implements(FLD-TPL-001.S4#04ab428f)
pub const Dialog = struct {
    allocator: std.mem.Allocator,
    options: Options,
    discovery: templates.Discovery,
    selected: usize = 0,
    mode: templates.Mode = .copy,
    manual_agent: []u8 = &.{},
    editing_agent: bool = false,
    edit_buf: [64]u8 = undefined,
    edit_len: usize = 0,
    error_text: ?[]u8 = null,
    outcome: Outcome = .active,
    visible_rows: usize = 1,
    render_arena: std.heap.ArenaAllocator,

    /// Discovers candidates and initializes the dialog selection.
    pub fn init(allocator: std.mem.Allocator, io: std.Io, options: Options) Error!Dialog {
        const discovery = templates.discover(
            allocator,
            io,
            options.templates_dir,
            options.home,
        ) catch return error.OutOfMemory;
        var dialog = Dialog{
            .allocator = allocator,
            .options = options,
            .discovery = discovery,
            .render_arena = std.heap.ArenaAllocator.init(allocator),
        };
        errdefer dialog.deinit();
        if (dialog.discovery.items.len > 0) {
            dialog.selected = 0;
            dialog.mode = defaultModeFor(&dialog.discovery.items[0]);
        }
        try dialog.ensureDefaultManualAgent();
        return dialog;
    }

    /// Releases discovery, agent text, error text, and render arena.
    pub fn deinit(self: *Dialog) void {
        if (self.error_text) |text| self.allocator.free(text);
        allocatorFreeOptional(self.allocator, self.manual_agent);
        self.discovery.deinit(self.allocator);
        self.render_arena.deinit();
        self.* = undefined;
    }

    /// Product of the highlighted candidate and current mode.
    pub fn selectedCandidate(self: *const Dialog) ?*const templates.Candidate {
        if (self.selected >= self.discovery.items.len) return null;
        return &self.discovery.items[self.selected];
    }

    /// Resolved agent precedence: CLI `-a`, then source `agent:`, then dialog input.
    pub fn resolvedAgent(self: *const Dialog) []const u8 {
        if (self.options.cli_agent) |agent| return agent;
        if (self.selectedCandidate()) |candidate| {
            if (candidate.declared_agent) |declared| {
                if (declared.len > 0) return declared;
            }
        }
        return self.manual_agent;
    }

    /// Whether `a` may cycle or edit the agent for the highlighted source.
    pub fn canEditAgent(self: *const Dialog) bool {
        if (self.options.cli_agent != null) return false;
        const candidate = self.selectedCandidate() orelse return false;
        if (candidate.declared_agent) |declared| {
            if (declared.len > 0) return false;
        }
        return true;
    }

    fn freeManualAgent(self: *Dialog) void {
        allocatorFreeOptional(self.allocator, self.manual_agent);
        self.manual_agent = &.{};
    }

    fn setManualAgent(self: *Dialog, value: []const u8) Error!void {
        const copy = self.allocator.dupe(u8, value) catch return error.OutOfMemory;
        self.freeManualAgent();
        self.manual_agent = copy;
    }

    fn clearError(self: *Dialog) void {
        if (self.error_text) |text| {
            self.allocator.free(text);
            self.error_text = null;
        }
    }

    fn setError(self: *Dialog, message: []const u8) Error!void {
        const sanitized = security.display.sanitizeUiText(self.allocator, message) catch return error.OutOfMemory;
        if (sanitized.len == 0) {
            self.allocator.free(sanitized);
            const fallback = self.allocator.dupe(u8, "template selection failed") catch return error.OutOfMemory;
            self.clearError();
            self.error_text = fallback;
            return;
        }
        self.clearError();
        self.error_text = sanitized;
    }

    fn candidateNeedsManualAgent(candidate: *const templates.Candidate) bool {
        if (candidate.declared_agent) |declared| {
            if (declared.len > 0) return false;
        }
        return true;
    }

    fn ensureDefaultManualAgent(self: *Dialog) Error!void {
        if (self.options.cli_agent != null) return;
        if (self.manual_agent.len > 0) return;
        const candidate = self.selectedCandidate() orelse return;
        if (!candidateNeedsManualAgent(candidate)) return;
        if (self.options.agents.len == 0) return;
        try self.setManualAgent(self.options.agents[0]);
    }

    /// Page size for PageUp/PageDown: `max(1, visible_rows - 1)`.
    pub fn pageSize(self: *const Dialog) usize {
        if (self.visible_rows <= 1) return 1;
        return self.visible_rows - 1;
    }

    fn moveSelection(self: *Dialog, delta: isize) Error!void {
        if (self.discovery.items.len == 0) return;
        const len_i: isize = @intCast(self.discovery.items.len);
        const current: isize = @intCast(self.selected);
        const next = @mod(current + delta, len_i);
        self.selected = @intCast(next);
        self.mode = defaultModeFor(&self.discovery.items[self.selected]);
        self.editing_agent = false;
        self.edit_len = 0;
        self.clearError();
        try self.ensureDefaultManualAgent();
    }

    fn moveSelectionClamped(self: *Dialog, delta: isize) Error!void {
        if (self.discovery.items.len == 0) return;
        const last: isize = @intCast(self.discovery.items.len - 1);
        const current: isize = @intCast(self.selected);
        self.selected = @intCast(std.math.clamp(current + delta, 0, last));
        self.mode = defaultModeFor(&self.discovery.items[self.selected]);
        self.editing_agent = false;
        self.edit_len = 0;
        self.clearError();
        try self.ensureDefaultManualAgent();
    }

    fn beginEditingAgent(self: *Dialog) Error!void {
        self.editing_agent = true;
        self.edit_len = 0;
        const source = self.manual_agent;
        const n = @min(source.len, self.edit_buf.len);
        @memcpy(self.edit_buf[0..n], source[0..n]);
        self.edit_len = n;
        self.clearError();
    }

    fn cycleOrEditAgent(self: *Dialog) Error!void {
        if (!self.canEditAgent()) return;
        if (self.manual_agent.len == 0) {
            if (self.options.agents.len > 0) {
                try self.setManualAgent(self.options.agents[0]);
                return;
            }
            try self.beginEditingAgent();
            return;
        }
        for (self.options.agents, 0..) |preset, idx| {
            if (std.mem.eql(u8, preset, self.manual_agent)) {
                if (idx + 1 < self.options.agents.len) {
                    try self.setManualAgent(self.options.agents[idx + 1]);
                    return;
                }
                try self.beginEditingAgent();
                return;
            }
        }
        try self.beginEditingAgent();
    }

    fn confirm(self: *Dialog, io: std.Io) Error!Outcome {
        const candidate = self.selectedCandidate() orelse {
            try self.setError("no template selected");
            return .active;
        };
        const agent = self.resolvedAgent();
        if (agent.len == 0) {
            try self.setError("agent name is required; press a to set one");
            return .active;
        }
        if (!terminal.cli.validateAgentName(agent)) {
            try self.setError("invalid agent name; press a to edit");
            return .active;
        }
        var materialized = templates.materialize(self.allocator, io, .{
            .local_path = self.options.local_path,
            .templates_dir = self.options.templates_dir,
            .candidate = candidate,
            .mode = self.mode,
            .agent = agent,
            .cli_name = self.options.cli_name,
            .workdir_basename = self.options.workdir_basename,
            .additional_workspaces = self.options.resolved_mounts,
        }) catch |err| {
            try self.setError(materializeErrorText(err));
            return .active;
        };
        materialized.deinit(self.allocator);
        self.clearError();
        self.outcome = .selected;
        return .selected;
    }

    fn handleEditingKey(self: *Dialog, io: std.Io, key: Key) Error!Outcome {
        switch (key) {
            .char => |ch| {
                if (ch >= 0x20 and ch <= 0x7e and self.edit_len < self.edit_buf.len - 1) {
                    self.edit_buf[self.edit_len] = ch;
                    self.edit_len += 1;
                }
            },
            .backspace => {
                if (self.edit_len > 0) self.edit_len -= 1;
            },
            .escape => {
                self.editing_agent = false;
                self.edit_len = 0;
                self.clearError();
            },
            .enter => {
                const typed = self.edit_buf[0..self.edit_len];
                if (!terminal.cli.validateAgentName(typed)) {
                    try self.setError("invalid agent name; press Esc to cancel edit");
                    return .active;
                }
                try self.setManualAgent(typed);
                self.editing_agent = false;
                self.edit_len = 0;
                self.clearError();
                return self.confirm(io);
            },
            .up, .down, .page_up, .page_down, .tab, .shift_tab => {},
        }
        return self.outcome;
    }

    /// Processes one host-authorized key after checking origin.
    pub fn handleKeyAuthorized(self: *Dialog, io: std.Io, key: Key, origin: security.authz.Origin) (Error || error{ExplicitHostUserActionRequired})!Outcome {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        return self.handleKey(io, key);
    }

    /// Processes one host-authorized `vaxis.Key` event (including `Tab` + `Shift`).
    pub fn handleVaxisKey(self: *Dialog, io: std.Io, vkey: vaxis.Key, origin: security.authz.Origin) (Error || error{ExplicitHostUserActionRequired})!Outcome {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        const key = mapVaxisKey(vkey) orelse return self.outcome;
        return self.handleKey(io, key);
    }

    /// Processes one normalized key, returning the resulting dialog outcome.
    /// @implements(TUI-NAV-001.I8#020bb9bb)
    pub fn handleKey(self: *Dialog, io: std.Io, key: Key) Error!Outcome {
        if (self.outcome != .active) return self.outcome;
        if (self.editing_agent) return self.handleEditingKey(io, key);
        switch (key) {
            .up => try self.moveSelection(-1),
            .down => try self.moveSelection(1),
            .page_up => try self.moveSelectionClamped(-@as(isize, @intCast(self.pageSize()))),
            .page_down => try self.moveSelectionClamped(@intCast(self.pageSize())),
            .tab, .shift_tab => {
                self.clearError();
                const candidate = self.selectedCandidate() orelse return self.outcome;
                if (candidate.kind == .template_dir) {
                    self.mode = if (self.mode == .override) .copy else .override;
                } else {
                    self.mode = .copy;
                }
            },
            .escape => {
                self.clearError();
                self.outcome = .cancelled;
            },
            .enter => return self.confirm(io),
            .backspace => {},
            .char => |ch| switch (ch) {
                'j' => try self.moveSelection(1),
                'k' => try self.moveSelection(-1),
                'a' => try self.cycleOrEditAgent(),
                'e' => {
                    self.clearError();
                    self.outcome = .edit_template;
                },
                else => {},
            },
        }
        return self.outcome;
    }

    fn drawText(
        win: vaxis.Window,
        arena: std.mem.Allocator,
        col: u16,
        row: u16,
        text: []const u8,
        max_cols: u16,
        fg: tui.tokens.Rgb,
        bg: tui.tokens.Rgb,
        bold: bool,
    ) Error!void {
        if (max_cols == 0 or row >= win.height or col >= win.width) return;
        const limit: usize = @min(@as(usize, max_cols), @as(usize, win.width - col));
        if (limit == 0) return;
        var iterator = vaxis.gwidth.ClipIterator.init(text, limit, .unicode);
        var x = col;
        const style = vaxis.Cell.Style{
            .fg = fg.toVaxis(),
            .bg = bg.toVaxis(),
            .bold = bold,
        };
        while (iterator.next()) |part| {
            if (part.width == 0) continue;
            if (part.width > 2) continue;
            if (@as(usize, x) + part.width > win.width) break;
            const grapheme = arena.dupe(u8, part.text) catch return error.OutOfMemory;
            const width: u8 = @intCast(part.width);
            win.writeCell(x, row, .{
                .char = .{ .grapheme = grapheme, .width = width },
                .style = style,
            });
            if (width == 2 and x + 1 < win.width) {
                win.writeCell(x + 1, row, .{
                    .char = .{ .grapheme = " ", .width = 1 },
                    .style = style,
                });
            }
            x += width;
        }
    }

    /// Renders the two-pane startup dialog into `win` using sanitized display width.
    /// @implements(FLD-TPL-001.E2#319b78e3)
    /// @implements(TUI-NAV-001.I7#ac3ac8ac)
    pub fn renderIntoWindow(self: *Dialog, win: vaxis.Window) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.render_arena.reset(.retain_capacity);
        const arena = self.render_arena.allocator();
        const theme = tui.tokens.activeTheme();
        const bg = theme.surface_panel;
        const fg = theme.text_primary;
        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
        });
        if (win.width < 2 or win.height < 2) return;

        const border_fg = theme.border_dialog;
        var col: u16 = 0;
        while (col < win.width) : (col += 1) {
            const top_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
            const bottom_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{2570}" else if (col == win.width - 1) "\u{256F}" else "\u{2500}";
            win.writeCell(col, 0, .{
                .char = .{ .grapheme = top_glyph, .width = 1 },
                .style = .{ .fg = border_fg.toVaxis(), .bg = bg.toVaxis(), .bold = true },
            });
            win.writeCell(col, win.height - 1, .{
                .char = .{ .grapheme = bottom_glyph, .width = 1 },
                .style = .{ .fg = border_fg.toVaxis(), .bg = bg.toVaxis(), .bold = true },
            });
        }
        var row_index: u16 = 1;
        while (row_index + 1 < win.height) : (row_index += 1) {
            win.writeCell(0, row_index, .{
                .char = .{ .grapheme = "\u{2502}", .width = 1 },
                .style = .{ .fg = border_fg.toVaxis(), .bg = bg.toVaxis(), .bold = true },
            });
            if (win.width > 1) {
                win.writeCell(win.width - 1, row_index, .{
                    .char = .{ .grapheme = "\u{2502}", .width = 1 },
                    .style = .{ .fg = border_fg.toVaxis(), .bg = bg.toVaxis(), .bold = true },
                });
            }
        }

        if (win.width < 6 or win.height < 8) return;
        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;

        const body_top: u16 = 3;
        const split_rows = win.height >= 9;
        const footer_row: u16 = win.height - 2;
        const status_row: u16 = if (split_rows) win.height - 3 else win.height - 2;
        const badge_row: u16 = if (split_rows) win.height - 4 else win.height - 3;
        const message_row: u16 = footer_row;
        const body_end: u16 = badge_row;
        const list_rows: usize = if (body_end > body_top) body_end - body_top else 0;
        self.visible_rows = if (list_rows > 0) list_rows else 1;

        const title = if (self.discovery.items.len > list_rows and list_rows > 0) blk: {
            break :blk std.fmt.allocPrint(
                arena,
                "Startup template selection  {d}/{d}",
                .{ self.selected + 1, self.discovery.items.len },
            ) catch return error.OutOfMemory;
        } else "Startup template selection";
        try drawText(win, arena, inner_x, 1, title, inner_w, fg, bg, true);

        if (self.discovery.templates_dir_absent) {
            const hint_raw = if (self.options.templates_dir) |dir| blk: {
                if (dir.len == 0) break :blk "templates_dir not configured; set templates_dir in config.json";
                break :blk std.fmt.allocPrint(
                    arena,
                    "templates_dir absent: {s} (set templates_dir in config.json)",
                    .{dir},
                ) catch return error.OutOfMemory;
            } else "templates_dir not configured; set templates_dir in config.json";
            const hint = security.display.sanitizeUiText(arena, hint_raw) catch return error.OutOfMemory;
            try drawText(win, arena, inner_x, 2, hint, inner_w, theme.warning, bg, false);
        }

        const left_w: u16 = @min(@max(@as(u16, 8), inner_w / 3), inner_w -| 1);
        const sep_x: u16 = inner_x + left_w;
        const right_x: u16 = sep_x + 1;
        const right_w: u16 = if (right_x < win.width - 1) (win.width - 1) - right_x else 0;

        var body_row = body_top;
        while (body_row < body_end) : (body_row += 1) {
            win.writeCell(sep_x, body_row, .{
                .char = .{ .grapheme = "\u{2502}", .width = 1 },
                .style = .{ .fg = border_fg.toVaxis(), .bg = bg.toVaxis() },
            });
        }

        if (list_rows > 0 and self.discovery.items.len > 0) {
            const start = if (self.selected >= list_rows) self.selected - list_rows + 1 else 0;
            for (self.discovery.items[start..], 0..) |*candidate, i| {
                if (i >= list_rows) break;
                const selected = start + i == self.selected;
                const raw_name = candidate.display_name;
                const safe_name = security.display.sanitizeUiText(arena, raw_name) catch return error.OutOfMemory;
                const line_raw = std.fmt.allocPrint(
                    arena,
                    "{s}{s}",
                    .{ if (selected) "> " else "  ", safe_name },
                ) catch return error.OutOfMemory;
                const line = security.display.sanitizeUiText(arena, line_raw) catch return error.OutOfMemory;
                const y: u16 = body_top + @as(u16, @intCast(i));
                const row_bg = if (selected) theme.surface_selection else bg;
                if (selected) {
                    var paint_x: u16 = 1;
                    while (paint_x < sep_x) : (paint_x += 1) {
                        win.writeCell(paint_x, y, .{
                            .char = .{ .grapheme = " ", .width = 1 },
                            .style = .{ .bg = row_bg.toVaxis() },
                        });
                    }
                }
                try drawText(
                    win,
                    arena,
                    inner_x,
                    y,
                    line,
                    left_w,
                    if (selected) theme.warning else fg,
                    row_bg,
                    selected,
                );
            }
        }

        if (right_w > 0 and body_end > body_top) {
            if (self.selectedCandidate()) |candidate| {
                var lines = std.mem.splitScalar(u8, candidate.preview, '\n');
                var line_index: usize = 0;
                while (lines.next()) |raw_line| {
                    if (line_index >= list_rows) break;
                    const clean = security.display.sanitizeUiText(arena, raw_line) catch return error.OutOfMemory;
                    try drawText(
                        win,
                        arena,
                        right_x,
                        body_top + @as(u16, @intCast(line_index)),
                        clean,
                        right_w,
                        theme.text_secondary,
                        bg,
                        false,
                    );
                    line_index += 1;
                }
            }
        }

        const mode_label = if (self.mode == .override) "[Override]" else "[Copy]";
        const agent_display = if (self.editing_agent)
            self.edit_buf[0..self.edit_len]
        else if (self.resolvedAgent().len > 0)
            self.resolvedAgent()
        else
            "<not set>";
        const badge_raw = std.fmt.allocPrint(
            arena,
            "{s}  agent: {s}{s}",
            .{ mode_label, agent_display, if (self.editing_agent) "_" else "" },
        ) catch return error.OutOfMemory;
        const badge_text = security.display.sanitizeUiText(arena, badge_raw) catch return error.OutOfMemory;
        try drawText(
            win,
            arena,
            inner_x,
            badge_row,
            badge_text,
            inner_w,
            theme.success,
            bg,
            true,
        );

        if (self.error_text) |error_raw| {
            const error_clean = security.display.sanitizeUiText(arena, error_raw) catch return error.OutOfMemory;
            try drawText(win, arena, inner_x, status_row, error_clean, inner_w, theme.danger, bg, true);
        }
        if (split_rows or self.error_text == null) {
            const hint = "Up/Down move  PgUp/PgDn  Tab/Shift+Tab mode  a agent  Enter select  Esc cancel";
            try drawText(win, arena, inner_x, message_row, hint, inner_w, theme.text_secondary, bg, false);
        }
    }
};

fn allocatorFreeOptional(allocator: std.mem.Allocator, slice: []u8) void {
    if (slice.len > 0) allocator.free(slice);
}

const KeyParserState = enum { normal, escape, csi, ss3 };

const KeyParser = struct {
    state: KeyParserState = .normal,
    csi_param: u16 = 0,
    csi_param_seen: bool = false,
    csi_first_param_done: bool = false,
    csi_private: bool = false,

    fn emit(out: *std.ArrayList(Key), allocator: std.mem.Allocator, key: Key) Error!void {
        out.append(allocator, key) catch return error.OutOfMemory;
    }

    fn resetCsi(self: *KeyParser) void {
        self.csi_param = 0;
        self.csi_param_seen = false;
        self.csi_first_param_done = false;
        self.csi_private = false;
    }

    fn feedByte(self: *KeyParser, allocator: std.mem.Allocator, byte: u8, out: *std.ArrayList(Key)) Error!void {
        switch (self.state) {
            .normal => try self.feedNormal(allocator, byte, out),
            .escape => {
                if (byte == '[') {
                    self.resetCsi();
                    self.state = .csi;
                } else if (byte == 'O') {
                    self.state = .ss3;
                } else if (byte == 0x1b) {
                    try emit(out, allocator, .escape);
                    self.state = .escape;
                } else {
                    try emit(out, allocator, .escape);
                    self.state = .normal;
                    try self.feedNormal(allocator, byte, out);
                }
            },
            .csi => {
                if (byte >= '0' and byte <= '9') {
                    if (!self.csi_first_param_done and !self.csi_private) {
                        self.csi_param_seen = true;
                        if (self.csi_param > 999) {
                            self.csi_param = 9999;
                        } else {
                            self.csi_param = self.csi_param * 10 + @as(u16, byte - '0');
                        }
                    }
                } else if (byte == ';') {
                    self.csi_first_param_done = true;
                } else if (byte >= 0x3c and byte <= 0x3f) {
                    self.csi_private = true;
                } else if (byte >= 0x40 and byte <= 0x7e) {
                    const first_param = if (self.csi_param_seen and !self.csi_private) self.csi_param else 0;
                    switch (byte) {
                        'A' => {
                            if (!self.csi_private) try emit(out, allocator, .up);
                        },
                        'B' => {
                            if (!self.csi_private) try emit(out, allocator, .down);
                        },
                        'Z' => {
                            if (!self.csi_private) try emit(out, allocator, .shift_tab);
                        },
                        '~' => switch (first_param) {
                            5 => try emit(out, allocator, .page_up),
                            6 => try emit(out, allocator, .page_down),
                            else => {},
                        },
                        else => {},
                    }
                    self.resetCsi();
                    self.state = .normal;
                }
            },
            .ss3 => {
                switch (byte) {
                    'A' => try emit(out, allocator, .up),
                    'B' => try emit(out, allocator, .down),
                    else => {},
                }
                self.state = .normal;
            },
        }
    }

    fn feedNormal(self: *KeyParser, allocator: std.mem.Allocator, byte: u8, out: *std.ArrayList(Key)) Error!void {
        switch (byte) {
            0x1b => self.state = .escape,
            '\t' => try emit(out, allocator, .tab),
            '\r', '\n' => try emit(out, allocator, .enter),
            0x7f, 0x08 => try emit(out, allocator, .backspace),
            0x20...0x7e => try emit(out, allocator, .{ .char = byte }),
            else => {},
        }
    }

    fn feed(self: *KeyParser, allocator: std.mem.Allocator, bytes: []const u8, out: *std.ArrayList(Key)) Error!void {
        for (bytes) |byte| try self.feedByte(allocator, byte, out);
    }

    fn isPendingEscape(self: *const KeyParser) bool {
        return self.state == .escape;
    }

    fn finishPending(self: *KeyParser, allocator: std.mem.Allocator, out: *std.ArrayList(Key)) Error!void {
        if (self.state == .escape) {
            try emit(out, allocator, .escape);
        }
        self.resetCsi();
        self.state = .normal;
    }
};

const max_frame_write_retries: usize = 64;
const max_write_backoff_ms: u64 = 10;

fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
}

fn writeFrameAll(fd: c_int, bytes: []const u8) bool {
    if (fd < 0) return false;
    var offset: usize = 0;
    var retries: usize = 0;
    while (offset < bytes.len) {
        const rc = std.c.write(fd, bytes[offset..].ptr, bytes.len - offset);
        if (rc > 0) {
            offset += @intCast(rc);
            retries = 0;
            continue;
        }
        if (rc == 0) return false;
        const err = std.posix.errno(rc);
        if (err == .INTR) continue;
        if (err == .AGAIN) {
            if (retries >= max_frame_write_retries) return false;
            retries += 1;
            const shift: u6 = @intCast(@min(retries, 4));
            sleepMs(@min(@as(u64, 1) << shift, max_write_backoff_ms));
            continue;
        }
        return false;
    }
    return true;
}

const TermDims = struct { rows: u16, cols: u16 };

fn queryTermSize(fd: c_int, fallback_rows: u16, fallback_cols: u16) TermDims {
    var ws: std.posix.winsize = undefined;
    const ReqType = switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => c_ulong,
        else => c_int,
    };
    const req: ReqType = @intCast(std.c.T.IOCGWINSZ);
    if (std.c.ioctl(fd, req, &ws) == 0 and ws.row > 0 and ws.col > 0) {
        return .{ .rows = ws.row, .cols = ws.col };
    }
    return .{ .rows = fallback_rows, .cols = fallback_cols };
}

fn renderFrame(
    vx: *vaxis.Vaxis,
    dialog: *Dialog,
    frame_aw: *std.Io.Writer.Allocating,
) Error!void {
    const win = vx.window();
    try dialog.renderIntoWindow(win);
    vx.render(&frame_aw.writer) catch return error.OutOfMemory;
}

fn runPickerLoop(
    allocator: std.mem.Allocator,
    dialog: *Dialog,
    request: terminal.cli.TemplatePickerRequest,
) terminal.cli.TemplatePickerError!Outcome {
    var session = terminal.cli.TerminalSession.init(request.streams);
    var sig_guard = terminal.cli.SignalGuard.init() catch {
        return error.Failed;
    };
    defer sig_guard.deinit();
    session.enter(allocator, "perithek · templates") catch return error.Failed;
    defer session.deinit();

    const dims = queryTermSize(request.streams.stdin_fd, 24, 80);
    var fallback_env_map = std.process.Environ.Map.init(allocator);
    defer fallback_env_map.deinit();
    const env_map_ptr = request.env_map orelse &fallback_env_map;
    var vx = vaxis.Vaxis.init(request.io, allocator, env_map_ptr, .{}) catch return error.Failed;
    vx.state.alt_screen = true;
    var vx_scratch = std.Io.Writer.Allocating.init(allocator);
    var frame_aw = std.Io.Writer.Allocating.init(allocator);
    defer {
        vx.deinit(allocator, &vx_scratch.writer);
        frame_aw.deinit();
        vx_scratch.deinit();
    }
    vx.resize(allocator, &frame_aw.writer, .{
        .rows = dims.rows,
        .cols = dims.cols,
        .x_pixel = 0,
        .y_pixel = 0,
    }) catch return error.Failed;
    frame_aw.writer.end = 0;

    renderFrame(&vx, dialog, &frame_aw) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
    };
    if (!writeFrameAll(request.streams.stdout_fd, frame_aw.written())) return error.Failed;
    frame_aw.writer.end = 0;

    var parser = KeyParser{};
    var keys: std.ArrayList(Key) = .empty;
    defer keys.deinit(allocator);

    while (dialog.outcome == .active) {
        var fds = [_]std.posix.pollfd{
            .{ .fd = request.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = sig_guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = std.posix.poll(&fds, 30) catch return error.Failed;

        if (sig_guard.pendingSignal()) |_| {
            dialog.outcome = .cancelled;
            break;
        }
        var dirty = false;
        if (sig_guard.takeResizePending()) {
            const new_dims = queryTermSize(request.streams.stdin_fd, dims.rows, dims.cols);
            vx.resize(allocator, &frame_aw.writer, .{
                .rows = new_dims.rows,
                .cols = new_dims.cols,
                .x_pixel = 0,
                .y_pixel = 0,
            }) catch return error.Failed;
            frame_aw.writer.end = 0;
            dirty = true;
        }

        if ((fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            var in_buf: [1024]u8 = undefined;
            const rc = std.c.read(request.streams.stdin_fd, &in_buf, in_buf.len);
            if (rc > 0) {
                parser.feed(allocator, in_buf[0..@intCast(rc)], &keys) catch return error.OutOfMemory;
                if (parser.isPendingEscape()) {
                    var esc_fds = [_]std.posix.pollfd{
                        .{ .fd = request.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 },
                    };
                    const ready = std.posix.poll(&esc_fds, 20) catch 0;
                    if (ready == 0 or (esc_fds[0].revents & std.posix.POLL.IN) == 0) {
                        parser.finishPending(allocator, &keys) catch return error.OutOfMemory;
                    }
                }
                for (keys.items) |key| {
                    _ = dialog.handleKey(request.io, key) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                    };
                    if (dialog.outcome != .active) break;
                }
                keys.clearRetainingCapacity();
                dirty = true;
            } else if (rc == 0) {
                dialog.outcome = .cancelled;
                break;
            } else {
                const err = std.posix.errno(rc);
                if (err != .INTR and err != .AGAIN) return error.Failed;
            }
        } else if (parser.isPendingEscape()) {
            parser.finishPending(allocator, &keys) catch return error.OutOfMemory;
            for (keys.items) |key| {
                _ = dialog.handleKey(request.io, key) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                };
                if (dialog.outcome != .active) break;
            }
            keys.clearRetainingCapacity();
            dirty = true;
        }

        if (dirty and dialog.outcome == .active) {
            renderFrame(&vx, dialog, &frame_aw) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
            };
            if (!writeFrameAll(request.streams.stdout_fd, frame_aw.written())) return error.Failed;
            frame_aw.writer.end = 0;
        }
    }
    return dialog.outcome;
}

/// Production `terminal.cli.TemplatePicker` adapter driving the host TTY dialog.
pub fn picker() terminal.cli.TemplatePicker {
    return .{ .ctx = null, .vtable = &picker_vtable };
}

fn pickerPick(
    _: ?*anyopaque,
    allocator: std.mem.Allocator,
    request: terminal.cli.TemplatePickerRequest,
) terminal.cli.TemplatePickerError!terminal.cli.TemplatePickerOutcome {
    var dialog = Dialog.init(allocator, request.io, .{
        .templates_dir = request.templates_dir,
        .home = request.home,
        .agents = request.agents,
        .cli_agent = request.cli_agent,
        .cli_name = request.cli_name,
        .workdir_basename = request.workdir_basename,
        .local_path = request.local_path,
        .resolved_mounts = request.resolved_mounts,
    }) catch return error.OutOfMemory;
    defer dialog.deinit();
    const outcome = runPickerLoop(allocator, &dialog, request) catch |err| {
        if (err == error.OutOfMemory) {
            writeStderr(request.streams.stderr_fd, "perithek: out of memory in template dialog\n");
            return error.OutOfMemory;
        }
        writeStderr(request.streams.stderr_fd, "perithek: failed to run template dialog\n");
        return error.Failed;
    };
    switch (outcome) {
        .selected => return .selected,
        .cancelled, .active => return .cancelled,
        .edit_template => {
            const candidate = dialog.selectedCandidate() orelse return .cancelled;
            const agent = dialog.resolvedAgent();
            if (agent.len == 0 or !terminal.cli.validateAgentName(agent)) {
                writeStderr(request.streams.stderr_fd, "perithek: agent name is required before editing\n");
                return error.Failed;
            }
            const model = editor_model.EditorModel.initFromCandidate(
                allocator,
                request.io,
                .{
                    .local_path = request.local_path,
                    .templates_dir = request.templates_dir,
                },
                candidate,
                dialog.mode,
                agent,
                request.cli_name,
                request.workdir_basename,
            ) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                writeStderr(request.streams.stderr_fd, "perithek: unable to initialize editor from template\n");
                return error.Failed;
            };
            const result = editor_dialog.runEditorModel(allocator, .{
                .io = request.io,
                .streams = request.streams,
                .local_path = request.local_path,
                .templates_dir = request.templates_dir,
                .home = request.home,
                .agents = request.agents,
                .cli_agent = request.cli_agent,
                .cli_name = request.cli_name,
                .workdir_basename = request.workdir_basename,
                .env_map = request.env_map,
            }, model);
            if (result == .run) return .selected;
            if (result == .exit_zero) {
                if (std.Io.Dir.cwd().access(request.io, request.local_path, .{})) |_| {
                    return .selected;
                } else |_| {
                    return .cancelled;
                }
            }
            return .cancelled;
        },
    }
}

fn writeStderr(fd: c_int, text: []const u8) void {
    if (fd < 0) return;
    _ = writeFrameAll(fd, text);
}

const picker_vtable = terminal.cli.TemplatePicker.VTable{ .pick = pickerPick };

fn testAbsPath(tmp: *std.testing.TmpDir, allocator: std.mem.Allocator, sub: []const u8) ![]u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(std.testing.io, &buf);
    if (sub.len == 0) return allocator.dupe(u8, buf[0..n]);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], sub });
}

fn screenText(allocator: std.mem.Allocator, screen: *vaxis.Screen) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var row: u16 = 0;
    while (row < screen.height) : (row += 1) {
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, row).?;
            if (cell.char.grapheme.len > 0) try out.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

fn makeWindow(screen: *vaxis.Screen) vaxis.Window {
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

fn expectDisplaySafe(text: []const u8) !void {
    try std.testing.expect(std.unicode.utf8ValidateSlice(text));
    try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "HIDDEN") == null);
    var it = std.unicode.Utf8View.initUnchecked(text).iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp == '\n') continue;
        if (cp <= 0x1F or cp == 0x7F) return error.UnsafeDisplay;
        if (cp >= 0x80 and cp <= 0x9F) return error.UnsafeDisplay;
        if (cp >= 0x202A and cp <= 0x202E) return error.UnsafeDisplay;
        if (cp >= 0x2066 and cp <= 0x2069) return error.UnsafeDisplay;
    }
}

test "FLD-TPL-001.I3 I4 dialog navigation resets mode and Tab only toggles template-dir candidates" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    // @test(FLD-TPL-001.I4#523e4304)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "home");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/alpha.yaml", .data = "kits:\n  - go\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/zig.yaml", .data = "agent: pi\nkits:\n  - zig\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "home/.sbxenv.yaml", .data = "kits:\n  - base\n" });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const home = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    const presets = [_][]const u8{ "claude", "opencode" };
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .home = home,
        .agents = &presets,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();

    try std.testing.expectEqual(@as(usize, 4), dialog.discovery.items.len);
    try std.testing.expectEqual(@as(usize, 0), dialog.selected);
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);
    try std.testing.expect(dialog.canEditAgent());

    _ = try dialog.handleKey(std.testing.io, .{ .char = 'j' });
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);
    try std.testing.expect(!dialog.canEditAgent());
    try std.testing.expectEqualStrings("pi", dialog.resolvedAgent());

    _ = try dialog.handleKey(std.testing.io, .down);
    try std.testing.expectEqual(@as(usize, 2), dialog.selected);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    try std.testing.expect(dialog.canEditAgent());

    _ = try dialog.handleKey(std.testing.io, .tab);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);

    _ = try dialog.handleKey(std.testing.io, .down);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    try std.testing.expect(dialog.canEditAgent());
    _ = try dialog.handleKey(std.testing.io, .tab);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);

    _ = try dialog.handleKey(std.testing.io, .{ .char = 'j' });
    try std.testing.expectEqual(@as(usize, 0), dialog.selected);
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);
    _ = try dialog.handleKey(std.testing.io, .tab);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    _ = try dialog.handleKey(std.testing.io, .up);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    _ = try dialog.handleKey(std.testing.io, .{ .char = 'k' });
    try std.testing.expectEqual(@as(usize, 2), dialog.selected);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    _ = try dialog.handleKey(std.testing.io, .up);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected);
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);
}

test "FLD-TPL-001.I3 dialog cycles presets and edits any open-ended agent name inline" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work");
    const local_path = try testAbsPath(&tmp, allocator, "work/sbxenv.yaml");
    defer allocator.free(local_path);

    // Presets cycle then enter inline edit for a custom name.
    const presets = [_][]const u8{ "claude", "opencode" };
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .agents = &presets,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();
    try std.testing.expect(dialog.canEditAgent());
    try std.testing.expectEqualStrings("claude", dialog.resolvedAgent());
    _ = try dialog.handleKey(std.testing.io, .{ .char = 'a' });
    try std.testing.expectEqualStrings("opencode", dialog.resolvedAgent());
    _ = try dialog.handleKey(std.testing.io, .{ .char = 'a' });
    try std.testing.expect(dialog.editing_agent);
    for (0..8) |_| _ = try dialog.handleKey(std.testing.io, .backspace);
    for ("vibe") |ch| _ = try dialog.handleKey(std.testing.io, .{ .char = ch });
    const outcome = try dialog.handleKey(std.testing.io, .enter);
    try std.testing.expectEqual(Outcome.selected, outcome);
    try std.testing.expect(dialog.outcome == .selected);
    const written = try tmp.dir.readFileAlloc(std.testing.io, "work/sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try std.testing.expect(std.mem.indexOf(u8, written, "agent: vibe") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "name: vibe-api") != null);

    // With no presets, 'a' opens inline editing directly for every open-ended name.
    for ([_][]const u8{ "vibe", "pi", "claude", "opencode" }) |agent_name| {
        tmp.dir.deleteFile(std.testing.io, "work/sbxenv.yaml") catch {};
        var d = try Dialog.init(allocator, std.testing.io, .{
            .agents = &.{},
            .workdir_basename = "api",
            .local_path = local_path,
        });
        defer d.deinit();
        _ = try d.handleKey(std.testing.io, .{ .char = 'a' });
        try std.testing.expect(d.editing_agent);
        for (agent_name) |ch| _ = try d.handleKey(std.testing.io, .{ .char = ch });
        const res = try d.handleKey(std.testing.io, .enter);
        try std.testing.expectEqual(Outcome.selected, res);
        const content = try tmp.dir.readFileAlloc(std.testing.io, "work/sbxenv.yaml", allocator, .limited(1024 * 1024));
        defer allocator.free(content);
        const needle = try std.fmt.allocPrint(allocator, "agent: {s}", .{agent_name});
        defer allocator.free(needle);
        try std.testing.expect(std.mem.indexOf(u8, content, needle) != null);
    }
}

test "FLD-TPL-001.I3 CLI agent or source-declared agent disables agent editing" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/declared.yaml", .data = "agent: pi\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/plain.yaml", .data = "kits:\n  - go\n" });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    const presets = [_][]const u8{ "claude", "opencode" };

    var cli_dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .agents = &presets,
        .cli_agent = "claude",
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer cli_dialog.deinit();
    try std.testing.expect(!cli_dialog.canEditAgent());
    try std.testing.expectEqualStrings("claude", cli_dialog.resolvedAgent());
    _ = try cli_dialog.handleKey(std.testing.io, .{ .char = 'a' });
    try std.testing.expectEqualStrings("claude", cli_dialog.resolvedAgent());
    try std.testing.expect(!cli_dialog.editing_agent);

    var source_dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .agents = &presets,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer source_dialog.deinit();
    try std.testing.expectEqualStrings("declared.yaml", source_dialog.discovery.items[0].display_name);
    try std.testing.expect(!source_dialog.canEditAgent());
    try std.testing.expectEqualStrings("pi", source_dialog.resolvedAgent());
    _ = try source_dialog.handleKey(std.testing.io, .{ .char = 'a' });
    try std.testing.expectEqualStrings("pi", source_dialog.resolvedAgent());
    _ = try source_dialog.handleKey(std.testing.io, .{ .char = 'j' });
    try std.testing.expectEqualStrings("plain.yaml", source_dialog.discovery.items[source_dialog.selected].display_name);
    try std.testing.expect(source_dialog.canEditAgent());
}

test "FLD-TPL-001.S1 dialog Enter writes override-mode local sbxenv.yaml with header" {
    // @test(FLD-TPL-001.S1#b44c0a23)
    // @test(FLD-TPL-001.I5#3fe56d76)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/zig.yaml",
        .data = "schemaVersion: 1\nname: template-name\nagent: claude\nkits:\n  - zig\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .cli_name = "dev-box",
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);
    const outcome = try dialog.handleKey(std.testing.io, .enter);
    try std.testing.expectEqual(Outcome.selected, outcome);
    const written = try tmp.dir.readFileAlloc(std.testing.io, "sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try std.testing.expect(std.mem.startsWith(u8, written, "# perithek-template: zig.yaml\n"));
    try std.testing.expect(std.mem.indexOf(u8, written, "name: dev-box") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "agent: claude") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "template-name") == null);
}

test "FLD-TPL-001.S2 dialog Enter copies home sbxenv with edited agent and preserves sections" {
    // @test(FLD-TPL-001.S2#72fbac2c)
    // @test(FLD-TPL-001.I7#797b6dd9)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "home");
    try tmp.dir.createDirPath(std.testing.io, "work");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "home/.sbxenv.yaml",
        .data = "schemaVersion: 1\nname: old-name\nkits:\n  - go\nenv:\n  FOO: bar\n",
    });
    const home = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home);
    const local_path = try testAbsPath(&tmp, allocator, "work/sbxenv.yaml");
    defer allocator.free(local_path);
    const presets = [_][]const u8{"claude"};

    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .home = home,
        .agents = &presets,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();
    try std.testing.expectEqual(@as(usize, 2), dialog.discovery.items.len);
    try std.testing.expectEqualStrings("~/.sbxenv.yaml", dialog.discovery.items[0].display_name);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    try std.testing.expect(dialog.canEditAgent());
    _ = try dialog.handleKey(std.testing.io, .{ .char = 'a' });
    try std.testing.expectEqualStrings("claude", dialog.resolvedAgent());
    const outcome = try dialog.handleKey(std.testing.io, .enter);
    try std.testing.expectEqual(Outcome.selected, outcome);
    const written = try tmp.dir.readFileAlloc(std.testing.io, "work/sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try std.testing.expect(!std.mem.startsWith(u8, written, "# perithek-template:"));
    try std.testing.expect(std.mem.indexOf(u8, written, "name: claude-api") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "agent: claude") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "old-name") == null);
    try std.testing.expect(std.mem.indexOf(u8, written, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, written, "FOO: bar") != null);
}

test "FLD-TPL-001.S4 Esc cancels with zero disk writes and zero spawns" {
    // @test(FLD-TPL-001.S4#04ab428f)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work");
    const local_path = try testAbsPath(&tmp, allocator, "work/sbxenv.yaml");
    defer allocator.free(local_path);

    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();
    const outcome = try dialog.handleKey(std.testing.io, .escape);
    try std.testing.expectEqual(Outcome.cancelled, outcome);
    try std.testing.expect(dialog.outcome == .cancelled);
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "work/sbxenv.yaml", allocator, .limited(1024 * 1024)));
}

test "FLD-TPL-001.E1 dialog copy error and invalid agent show sanitized inline error with zero writes" {
    // @test(FLD-TPL-001.E1#29556af3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.createDirPath(std.testing.io, "work");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/broken.yaml",
        .data = "schemaVersion: [unclosed\nagent: claude\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/plain.yaml",
        .data = "kits:\n  - go\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "work/sbxenv.yaml");
    defer allocator.free(local_path);

    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();
    try std.testing.expectEqualStrings("broken.yaml", dialog.discovery.items[0].display_name);
    _ = try dialog.handleKey(std.testing.io, .tab);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    const outcome = try dialog.handleKey(std.testing.io, .enter);
    try std.testing.expectEqual(Outcome.active, outcome);
    try std.testing.expect(dialog.error_text != null);
    try std.testing.expect(dialog.error_text.?.len > 0);
    try expectDisplaySafe(dialog.error_text.?);
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "work/sbxenv.yaml", allocator, .limited(1024 * 1024)));

    // Move to plain template (no agent) and press Enter with no agent selected.
    _ = try dialog.handleKey(std.testing.io, .{ .char = 'j' });
    try std.testing.expectEqualStrings("plain.yaml", dialog.discovery.items[dialog.selected].display_name);
    _ = try dialog.handleKey(std.testing.io, .tab);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    const outcome2 = try dialog.handleKey(std.testing.io, .enter);
    try std.testing.expectEqual(Outcome.active, outcome2);
    try std.testing.expect(dialog.error_text != null);
    try expectDisplaySafe(dialog.error_text.?);
    try std.testing.expectError(error.FileNotFound, tmp.dir.readFileAlloc(std.testing.io, "work/sbxenv.yaml", allocator, .limited(1024 * 1024)));
}

test "FLD-TPL-001.E2 I3 S3 vaxis dialog renders two panes, badges, sanitized wide preview and absent-dir hint" {
    // @test(FLD-TPL-001.E2#319b78e3)
    // @test(FLD-TPL-001.I3#a7990dc2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/日本語.yaml",
        .data = "# \x1b]2;HIDDEN\x07\xe2\x80\xae\nagent: claude\nkits:\n  - go\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const missing_dir = try testAbsPath(&tmp, allocator, "missing-tpl");
    defer allocator.free(missing_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);

    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();
    // Mutate preview to prove the renderer sanitizes every preview line itself.
    allocator.free(dialog.discovery.items[0].preview);
    dialog.discovery.items[0].preview = try allocator.dupe(
        u8,
        "line\x1b]2;HIDDEN\x07\xe2\x80\xaeend\nkits: [go, zig]\n",
    );

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(makeWindow(&screen));
    try std.testing.expectEqualStrings("\u{256D}", screen.readCell(0, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256E}", screen.readCell(99, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{2570}", screen.readCell(0, 23).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256F}", screen.readCell(99, 23).?.char.grapheme);
    try std.testing.expectEqualStrings(" ", screen.readCell(1, 1).?.char.grapheme);
    const text = try screenText(allocator, &screen);
    defer allocator.free(text);
    try expectDisplaySafe(text);
    try std.testing.expect(std.mem.indexOf(u8, text, "日本語.yaml") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "[Override]") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "lineend") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "kits: [go, zig]") != null);
    // Adversarial control characters make the template YAML malformed, so no
    // declared agent is extracted and the badge remains editable/unset.
    try std.testing.expect(std.mem.indexOf(u8, text, "agent: <not set>") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, text, '?') == null);

    // Wide filename glyph has width 2 and never splits or overflows.
    var found_wide = false;
    for (0..screen.height) |row| {
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row)).?;
            if (std.mem.eql(u8, cell.char.grapheme, "日")) {
                try std.testing.expectEqual(@as(u8, 2), cell.char.width);
                found_wide = true;
            }
            if (cell.char.width == 2) try std.testing.expect(col + 2 <= screen.width);
        }
    }
    try std.testing.expect(found_wide);

    // Absent templates dir opens dialog with Minimal blank and E2 hint path/config option.
    var absent = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = missing_dir,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer absent.deinit();
    var screen2 = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen2.deinit(allocator);
    try absent.renderIntoWindow(makeWindow(&screen2));
    const text2 = try screenText(allocator, &screen2);
    defer allocator.free(text2);
    try expectDisplaySafe(text2);
    try std.testing.expect(std.mem.indexOf(u8, text2, "Minimal blank") != null);
    try std.testing.expect(std.mem.indexOf(u8, text2, "[Copy]") != null);
    try std.testing.expect(std.mem.indexOf(u8, text2, missing_dir) != null or std.mem.indexOf(u8, text2, "templates_dir") != null);

    // Narrow widths clip cleanly without escaping the window.
    for ([_]u16{ 20, 40, 60, 80 }) |width| {
        var narrow = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = width, .x_pixel = 0, .y_pixel = 0 });
        defer narrow.deinit(allocator);
        try dialog.renderIntoWindow(makeWindow(&narrow));
        var r: u16 = 0;
        while (r < narrow.height) : (r += 1) {
            var c: u16 = 0;
            while (c < narrow.width) : (c += 1) {
                const cell = narrow.readCell(c, r).?;
                if (cell.char.width == 2) try std.testing.expect(c + 2 <= narrow.width);
            }
        }
    }
}

test "FLD-TPL-001.I3 Minimal blank defaults manual agent to first preset so Enter selects immediately" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "work");
    const local_path = try testAbsPath(&tmp, allocator, "work/sbxenv.yaml");
    defer allocator.free(local_path);
    const presets = [_][]const u8{ "claude", "opencode" };
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .agents = &presets,
        .workdir_basename = "api",
        .local_path = local_path,
    });
    defer dialog.deinit();
    try std.testing.expectEqualStrings("Minimal blank", dialog.selectedCandidate().?.display_name);
    try std.testing.expectEqualStrings("claude", dialog.resolvedAgent());
    const outcome = try dialog.handleKey(std.testing.io, .enter);
    try std.testing.expectEqual(Outcome.selected, outcome);
    const written = try tmp.dir.readFileAlloc(std.testing.io, "work/sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(written);
    try std.testing.expect(std.mem.indexOf(u8, written, "agent: claude") != null);
}

test "FLD-TPL-001.I3 property: dialog navigation always keeps valid selection and mode invariants" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    // @test(FLD-TPL-001.I4#523e4304)
    const testutil = @import("testutil");
    const Runner = struct {
        const synthetic_presets = [_][]const u8{ "claude", "opencode" };

        fn syntheticDialog(allocator: std.mem.Allocator) !Dialog {
            const items = try allocator.alloc(templates.Candidate, 4);
            var built: usize = 0;
            errdefer {
                for (items[0..built]) |*c| c.deinit(allocator);
                allocator.free(items);
            }
            const names = [_][]const u8{ "alpha.yaml", "beta.yaml" };
            for (names, 0..) |name, i| {
                items[i] = .{
                    .kind = .template_dir,
                    .display_name = try allocator.dupe(u8, name),
                    .filename = try allocator.dupe(u8, name),
                    .preview = try allocator.dupe(u8, "kits: [go]\n"),
                };
                built += 1;
            }
            items[2] = .{
                .kind = .home,
                .display_name = try allocator.dupe(u8, templates.home_display_name),
                .source_path = try allocator.dupe(u8, "/nonexistent/home/.sbxenv.yaml"),
                .preview = try allocator.dupe(u8, "kits: [base]\n"),
            };
            built += 1;
            items[3] = .{
                .kind = .minimal_blank,
                .display_name = try allocator.dupe(u8, templates.minimal_display_name),
                .preview = try allocator.dupe(u8, "workspace: .\n"),
            };
            built += 1;
            return Dialog{
                .allocator = allocator,
                .options = .{
                    .agents = &synthetic_presets,
                    .workdir_basename = "api",
                },
                .discovery = .{ .items = items, .templates_dir_absent = true },
                .mode = .override,
                .render_arena = std.heap.ArenaAllocator.init(allocator),
            };
        }

        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var dialog = try syntheticDialog(allocator);
            defer dialog.deinit();
            var step: usize = 0;
            while (step < 60) : (step += 1) {
                const choice = rng.uintLessThan(u8, 10);
                const key: Key = switch (choice) {
                    0 => .up,
                    1 => .down,
                    2 => .tab,
                    3 => .{ .char = 'j' },
                    4 => .{ .char = 'k' },
                    5 => .{ .char = 'a' },
                    6 => .backspace,
                    7 => .{ .char = 'x' },
                    8 => .{ .char = 'a' },
                    else => .tab,
                };
                _ = try dialog.handleKey(std.testing.io, key);
                try std.testing.expect(dialog.selected < dialog.discovery.items.len);
                const cand = &dialog.discovery.items[dialog.selected];
                if (cand.kind == .template_dir) {
                    try std.testing.expect(dialog.mode == .override or dialog.mode == .copy);
                } else {
                    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
                }
                if (dialog.editing_agent) {
                    try std.testing.expect(dialog.options.cli_agent == null);
                    try std.testing.expect(cand.declared_agent == null);
                }
                if (dialog.canEditAgent()) {
                    try std.testing.expect(dialog.options.cli_agent == null);
                    try std.testing.expect(cand.declared_agent == null);
                }
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

// ============================================================================
// Startup-header failure integration (real store + runCli)
// ============================================================================

const TestPty = struct {
    master: c_int = -1,
    slave: c_int = -1,

    fn open() !TestPty {
        var master: c_int = -1;
        var slave: c_int = -1;
        var winsize = std.posix.winsize{ .row = 24, .col = 80, .xpixel = 0, .ypixel = 0 };
        if (openpty(&master, &slave, null, null, &winsize) != 0) return error.OpenPtyFailed;
        return .{ .master = master, .slave = slave };
    }

    fn deinit(self: *TestPty) void {
        if (self.master >= 0) _ = std.c.close(self.master);
        if (self.slave >= 0) _ = std.c.close(self.slave);
        self.master = -1;
        self.slave = -1;
    }
};

extern "c" fn openpty(
    amaster: *c_int,
    aslave: *c_int,
    name: ?[*:0]u8,
    termp: ?*const std.posix.termios,
    winp: ?*const std.posix.winsize,
) c_int;

const CountingPicker = struct {
    calls: usize = 0,

    fn pick(ctx: ?*anyopaque, _: std.mem.Allocator, _: terminal.cli.TemplatePickerRequest) terminal.cli.TemplatePickerError!terminal.cli.TemplatePickerOutcome {
        const self: *CountingPicker = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        return .selected;
    }

    fn asPicker(self: *CountingPicker) terminal.cli.TemplatePicker {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable = terminal.cli.TemplatePicker.VTable{ .pick = pick };
};

test "FLD-TPL-001.E1 startup template header failure exits non-zero without fallback to home sbxenv" {
    // @test(FLD-TPL-001.E1#29556af3)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "project");
    try tmp.dir.createDirPath(std.testing.io, "home");
    try tmp.dir.createDirPath(std.testing.io, "xdg/perithek");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "project/sbxenv.yaml",
        .data = "# perithek-template: missing.yaml\nschemaVersion: 1\n",
    });
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "home/.sbxenv.yaml",
        .data = "schemaVersion: 1\nagent: claude\n",
    });
    const project_abs = try testAbsPath(&tmp, allocator, "project");
    defer allocator.free(project_abs);
    const home_abs = try testAbsPath(&tmp, allocator, "home");
    defer allocator.free(home_abs);
    const local_abs = try std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{project_abs});
    defer allocator.free(local_abs);
    const xdg_abs = try testAbsPath(&tmp, allocator, "xdg");
    defer allocator.free(xdg_abs);
    const tmpl_abs = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tmpl_abs);
    const config_json = try std.fmt.allocPrint(allocator, "{{\"templates_dir\":\"{s}\"}}", .{tmpl_abs});
    defer allocator.free(config_json);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "xdg/perithek/config.json", .data = config_json });

    const project_dir = try tmp.dir.openDir(std.testing.io, "project", .{});
    defer project_dir.close(std.testing.io);

    var host = try TestPty.open();
    defer host.deinit();
    var err_pipe: [2]c_int = .{ -1, -1 };
    if (std.c.pipe(&err_pipe) != 0) return error.PipeFailed;
    defer {
        if (err_pipe[0] >= 0) _ = std.c.close(err_pipe[0]);
        if (err_pipe[1] >= 0) _ = std.c.close(err_pipe[1]);
    }

    var picker_ctx = CountingPicker{};
    const st = store_mod.envStore();
    const code = terminal.cli.runCli(allocator, .{
        .io = std.testing.io,
        .streams = .{ .stdin_fd = host.slave, .stdout_fd = host.slave, .stderr_fd = err_pipe[1] },
        .env = .{ .xdg_config_home = xdg_abs, .home = home_abs },
        .base_dir = project_dir,
        .local_path = local_abs,
        .env_store = st,
        .template_picker = picker_ctx.asPicker(),
    }, &.{ "perithek", "run", "--agent", "claude" });

    try std.testing.expect(code != 0);
    try std.testing.expectEqual(@as(usize, 0), picker_ctx.calls);
    const after = try tmp.dir.readFileAlloc(std.testing.io, "project/sbxenv.yaml", allocator, .limited(1024 * 1024));
    defer allocator.free(after);
    try std.testing.expectEqualStrings("# perithek-template: missing.yaml\nschemaVersion: 1\n", after);
    // Home sbxenv must not have been copied as a fallback.
    try std.testing.expect(std.mem.indexOf(u8, after, "agent: claude") == null);
    _ = std.c.close(err_pipe[1]);
    err_pipe[1] = -1;
    var err_buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (total < err_buf.len) {
        const rc = std.c.read(err_pipe[0], err_buf[total..].ptr, err_buf.len - total);
        if (rc <= 0) break;
        total += @intCast(rc);
    }
    try std.testing.expect(total > 0);
}

test "FLD-TPL-001.I3 TUI-NAV-001.I7 Startup template dialog PageUp/PageDown moves by page, parses CSI 5~/6~, and enforces host authz" {
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    for (0..7) |i| {
        const name = try std.fmt.allocPrint(allocator, "templates/tpl-{d}.yaml", .{i});
        defer allocator.free(name);
        var content_buf: [64]u8 = undefined;
        const content = try std.fmt.bufPrint(&content_buf, "agent: claude\nkits:\n  - k{d}\n", .{i});
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = content });
    }
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .workdir_basename = "demo",
        .local_path = local_path,
    });
    defer dialog.deinit();
    const total_items = dialog.discovery.items.len;
    try std.testing.expect(total_items >= 7);
    dialog.visible_rows = 3; // page size = 2

    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKeyAuthorized(std.testing.io, .page_down, .daemon_event),
    );
    try std.testing.expectEqual(@as(usize, 0), dialog.selected);
    _ = try dialog.handleKeyAuthorized(std.testing.io, .page_down, .host_user_key);
    try std.testing.expectEqual(@as(usize, 2), dialog.selected);
    _ = try dialog.handleKeyAuthorized(std.testing.io, .page_down, .host_user_key);
    try std.testing.expectEqual(@as(usize, 4), dialog.selected);
    _ = try dialog.handleKeyAuthorized(std.testing.io, .page_down, .host_user_key);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected);
    _ = try dialog.handleKeyAuthorized(std.testing.io, .page_down, .host_user_key);
    const clamped = @min(@as(usize, 8), total_items - 1);
    try std.testing.expectEqual(clamped, dialog.selected);
    _ = try dialog.handleKeyAuthorized(std.testing.io, .page_up, .host_user_key);
    try std.testing.expectEqual(clamped -| 2, dialog.selected);

    var parser = KeyParser{};
    var keys: std.ArrayList(Key) = .empty;
    defer keys.deinit(allocator);
    try parser.feed(allocator, "\x1b[6~\x1b[5~", &keys);
    try std.testing.expectEqual(@as(usize, 2), keys.items.len);
    try std.testing.expectEqual(Key.page_down, keys.items[0]);
    try std.testing.expectEqual(Key.page_up, keys.items[1]);
}

test "FLD-TPL-001.I3 TUI-NAV-001.I7 KeyParser parses PageUp/PageDown CSI first parameter and rejects F-keys" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const Case = struct { bytes: []const u8, expected: ?Key };
    const cases = [_]Case{
        .{ .bytes = "\x1b[5~", .expected = .page_up },
        .{ .bytes = "\x1b[6~", .expected = .page_down },
        .{ .bytes = "\x1b[5;2~", .expected = .page_up },
        .{ .bytes = "\x1b[6;2~", .expected = .page_down },
        .{ .bytes = "\x1b[15~", .expected = null },
        .{ .bytes = "\x1b[25~", .expected = null },
        .{ .bytes = "\x1b[26~", .expected = null },
        .{ .bytes = "\x1b[1;5~", .expected = null },
    };
    for (cases) |case| {
        var parser = KeyParser{};
        var keys: std.ArrayList(Key) = .empty;
        defer keys.deinit(allocator);
        try parser.feed(allocator, case.bytes, &keys);
        if (case.expected) |expected| {
            try std.testing.expectEqual(@as(usize, 1), keys.items.len);
            try std.testing.expectEqual(expected, keys.items[0]);
        } else {
            try std.testing.expectEqual(@as(usize, 0), keys.items.len);
        }
    }
}

test "FLD-TPL-001.I3 TUI-NAV-001.I7 Startup template dialog rendered window advances on PageUp/PageDown" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    for (0..9) |i| {
        const name = try std.fmt.allocPrint(allocator, "templates/tpl-{d}.yaml", .{i});
        defer allocator.free(name);
        var content_buf: [64]u8 = undefined;
        const content = try std.fmt.bufPrint(&content_buf, "agent: claude\nkits:\n  - k{d}\n", .{i});
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = content });
    }
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .workdir_basename = "demo",
        .local_path = local_path,
    });
    defer dialog.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 10, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(makeWindow(&screen));
    try std.testing.expectEqual(@as(usize, 3), dialog.visible_rows); // page size = 2
    {
        var text_buf: [4096]u8 = undefined;
        var len: usize = 0;
        for (0..screen.height) |r| {
            var c: u16 = 0;
            while (c < screen.width) : (c += 1) {
                const cell = screen.readCell(c, @intCast(r)).?;
                if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len < text_buf.len) {
                    @memcpy(text_buf[len .. len + cell.char.grapheme.len], cell.char.grapheme);
                    len += cell.char.grapheme.len;
                }
                if (cell.char.width == 2) c += 1;
            }
            text_buf[len] = '\n';
            len += 1;
        }
        const initial = text_buf[0..len];
        try std.testing.expect(std.mem.indexOf(u8, initial, "tpl-0.yaml") != null);
        try std.testing.expect(std.mem.indexOf(u8, initial, "tpl-4.yaml") == null);
    }
    _ = try dialog.handleKey(std.testing.io, .page_down);
    _ = try dialog.handleKey(std.testing.io, .page_down);
    try std.testing.expectEqual(@as(usize, 4), dialog.selected);
    try dialog.renderIntoWindow(makeWindow(&screen));
    {
        var text_buf: [4096]u8 = undefined;
        var len: usize = 0;
        for (0..screen.height) |r| {
            var c: u16 = 0;
            while (c < screen.width) : (c += 1) {
                const cell = screen.readCell(c, @intCast(r)).?;
                if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len < text_buf.len) {
                    @memcpy(text_buf[len .. len + cell.char.grapheme.len], cell.char.grapheme);
                    len += cell.char.grapheme.len;
                }
                if (cell.char.width == 2) c += 1;
            }
            text_buf[len] = '\n';
            len += 1;
        }
        const advanced = text_buf[0..len];
        try std.testing.expect(std.mem.indexOf(u8, advanced, "tpl-0.yaml") == null);
        try std.testing.expect(std.mem.indexOf(u8, advanced, "tpl-4.yaml") != null);
    }
    _ = try dialog.handleKey(std.testing.io, .page_up);
    _ = try dialog.handleKey(std.testing.io, .page_up);
    try std.testing.expectEqual(@as(usize, 0), dialog.selected);
    try dialog.renderIntoWindow(makeWindow(&screen));
    {
        var text_buf: [4096]u8 = undefined;
        var len: usize = 0;
        for (0..screen.height) |r| {
            var c: u16 = 0;
            while (c < screen.width) : (c += 1) {
                const cell = screen.readCell(c, @intCast(r)).?;
                if (cell.char.grapheme.len > 0 and len + cell.char.grapheme.len < text_buf.len) {
                    @memcpy(text_buf[len .. len + cell.char.grapheme.len], cell.char.grapheme);
                    len += cell.char.grapheme.len;
                }
                if (cell.char.width == 2) c += 1;
            }
            text_buf[len] = '\n';
            len += 1;
        }
        const back = text_buf[0..len];
        try std.testing.expect(std.mem.indexOf(u8, back, "tpl-0.yaml") != null);
    }
}

test "FLD-TPL-001.E2 Startup template dialog renders active light theme surfaces, selection, and border" {
    // @test(FLD-TPL-001.E2#319b78e3)
    const allocator = std.testing.allocator;
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    const light = tui.tokens.light_theme;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/alpha.yaml", .data = "agent: claude\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/beta.yaml", .data = "agent: pi\n" });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .workdir_basename = "demo",
        .local_path = local_path,
    });
    defer dialog.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(makeWindow(&screen));
    try std.testing.expectEqual(light.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(1, 1).?.style.bg);
    try std.testing.expectEqual(light.surface_selection.toVaxis(), screen.readCell(2, 3).?.style.bg);
    // Selection fill is clipped strictly to the left pane: divider and right preview retain their styles.
    try std.testing.expectEqualStrings("\u{2502}", screen.readCell(34, 3).?.char.grapheme);
    try std.testing.expectEqual(light.border_dialog.toVaxis(), screen.readCell(34, 3).?.style.fg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(35, 3).?.style.bg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(34, 3).?.style.bg);
    try std.testing.expect(dialog.visible_rows >= 1);
}

test "FLD-TPL-001.I3 TUI-NAV-001.I7 Startup template dialog page keys and renderer pass checkAllAllocationFailures" {
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/alpha.yaml", .data = "agent: claude\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/beta.yaml", .data = "agent: pi\n" });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const Runner = struct {
        fn run(alloc: std.mem.Allocator, tpl_dir: []const u8, local_file: []const u8, scr: *vaxis.Screen) !void {
            var dialog = try Dialog.init(alloc, std.testing.io, .{
                .templates_dir = tpl_dir,
                .workdir_basename = "demo",
                .local_path = local_file,
            });
            defer dialog.deinit();
            dialog.visible_rows = 2;
            _ = try dialog.handleKey(std.testing.io, .page_down);
            try dialog.renderIntoWindow(makeWindow(scr));
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Runner.run, .{ templates_dir, local_path, &screen });
}

test "FLD-TPL-001.I3 e shortcut opens WYSIWYG editor pre-populated from highlighted template" {
    // @test(FLD-TPL-001.I3#a7990dc2)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/go.yaml",
        .data = "schemaVersion: 1\nagent: claude\nworkspace: .\nkits:\n  - go\n",
    });
    const tdir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(tdir);
    const local = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local);
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = tdir,
        .workdir_basename = "app",
        .local_path = local,
    });
    defer dialog.deinit();
    const cand = dialog.selectedCandidate().?;
    try std.testing.expectEqualStrings("go.yaml", cand.display_name);
    const outcome = try dialog.handleKey(std.testing.io, .{ .char = 'e' });
    try std.testing.expectEqual(Outcome.edit_template, outcome);
    // The highlighted candidate and mode are preserved for editor pre-population.
    const selected = dialog.selectedCandidate().?;
    try std.testing.expectEqualStrings("go.yaml", selected.display_name);
    dialog.mode = .copy;
    var model = try editor_model.EditorModel.initFromCandidate(
        allocator,
        std.testing.io,
        .{ .local_path = local, .templates_dir = tdir },
        selected,
        dialog.mode,
        dialog.resolvedAgent(),
        dialog.options.cli_name,
        dialog.options.workdir_basename,
    );
    defer model.deinit();
    const preview = try model.previewAlloc(allocator);
    defer allocator.free(preview);
    try std.testing.expect(std.mem.indexOf(u8, preview, "kits:") != null);
    try std.testing.expect(std.mem.indexOf(u8, preview, "- go") != null);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(std.testing.io, "sbxenv.yaml", .{}));
}

test "FLD-TPL-001.I3 TUI-NAV-001.I8 template dialog parses CSI Z, maps vaxis Shift+Tab, and reverse-toggles mode" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var parser = KeyParser{};
    var keys: std.ArrayList(Key) = .empty;
    defer keys.deinit(allocator);
    try parser.feed(allocator, "\x1b[Z", &keys);
    try std.testing.expectEqual(@as(usize, 1), keys.items.len);
    try std.testing.expectEqual(Key.shift_tab, keys.items[0]);
    try std.testing.expectEqual(
        Key.shift_tab,
        mapVaxisKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?,
    );
    try std.testing.expectEqual(Key.tab, mapVaxisKey(.{ .codepoint = vaxis.Key.tab }).?);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "templates/alpha.yaml", .data = "agent: claude\n" });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const local_path = try testAbsPath(&tmp, allocator, "sbxenv.yaml");
    defer allocator.free(local_path);
    var dialog = try Dialog.init(allocator, std.testing.io, .{
        .templates_dir = templates_dir,
        .workdir_basename = "demo",
        .local_path = local_path,
    });
    defer dialog.deinit();
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 90, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try dialog.renderIntoWindow(makeWindow(&screen));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "[Override]") != null);
    }

    _ = try dialog.handleKeyAuthorized(std.testing.io, .shift_tab, .host_user_key);
    try std.testing.expectEqual(templates.Mode.copy, dialog.mode);
    try dialog.renderIntoWindow(makeWindow(&screen));
    {
        const text = try screenText(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "[Copy]") != null);
    }
    _ = try dialog.handleVaxisKey(std.testing.io, .{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }, .host_user_key);
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);

    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKeyAuthorized(std.testing.io, .shift_tab, .daemon_event),
    );
    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleVaxisKey(std.testing.io, .{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }, .daemon_event),
    );
    try std.testing.expectEqual(templates.Mode.override, dialog.mode);
}

test "REVIEW-BUG folders template dialog mapVaxisKey treats modified characters as plain actions" {
    try std.testing.expect(mapVaxisKey(.{ .codepoint = 'e', .mods = .{ .ctrl = true } }) == null);
}

test "REVIEW-BUG folders template dialog init leaks discovery on OOM" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(std.testing.io, "templates");
    try tmp.dir.writeFile(std.testing.io, .{
        .sub_path = "templates/alpha.yaml",
        .data = "schemaVersion: 1\nworkspace: .\nkits:\n  - go\n",
    });
    const templates_dir = try testAbsPath(&tmp, allocator, "templates");
    defer allocator.free(templates_dir);
    const agents = [_][]const u8{ "claude", "opencode" };
    const Runner = struct {
        fn run(a: std.mem.Allocator, td: []const u8, ags: []const []const u8) !void {
            var dialog = Dialog.init(a, std.testing.io, .{
                .templates_dir = td,
                .agents = ags,
            }) catch |err| return err;
            defer dialog.deinit();
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Runner.run, .{ templates_dir, &agents });
}
