const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");
const vaxis = @import("vaxis");
const approvals = @import("approvals.zig");
const notifications = @import("notifications.zig");

/// Focused section inside the Notifications and Approvals dialog.
pub const Section = enum { approvals, feed };

/// Normalized host key input consumed by the dialog state machine.
pub const Key = union(enum) {
    up,
    down,
    page_up,
    page_down,
    left,
    right,
    tab,
    shift_tab,
    escape,
    enter,
    backspace,
    space,
    char: u8,
};

/// Dialog operation error set (reuses approval store errors).
pub const Error = approvals.Error;

/// Host allow callback invoked by `a` on a selected blocked-host entry.
pub const AllowHostCallback = struct {
    ctx: ?*anyopaque = null,
    call: ?*const fn (ctx: ?*anyopaque, host: []const u8) void = null,

    /// Invoke the callback with the selected host when registered.
    pub fn invoke(self: AllowHostCallback, host: []const u8) void {
        if (self.call) |func| func(self.ctx, host);
    }
};

/// Notifications and Approvals modal state machine combining pinned approvals
/// and the bounded notification feed (`NET-APR-001`, `NET-NTF-001`).
/// @implements(NET-APR-001#68209b08)
/// @implements(NET-APR-001.I3#c1d58a35)
/// @implements(NET-APR-001.I5#48c99ef5)
/// @implements(NET-NTF-001#1d8f1e2f)
/// @implements(NET-NTF-001.I4#0856a3be)
/// @implements(NET-NTF-001.I5#fb24092c)
/// @implements(NET-NTF-001.S2#c4772b87)
pub const NotifsDialog = struct {
    allocator: std.mem.Allocator,
    approvals: approvals.ApprovalStore,
    feed: notifications.NotificationFeed = .{},
    section: Section = .approvals,
    status_bar: ?*tui.status_bar.StatusBarState = null,
    osc2: ?*tui.osc2.Osc2Controller = null,
    unread_count: u32 = 0,
    loading: tui.loader.Display = .{},
    visible_rows: usize = 1,
    approvals_visible_rows: usize = 1,
    feed_visible_rows: usize = 1,

    /// Initialize the dialog for one active sandbox.
    pub fn init(allocator: std.mem.Allocator, sandbox_name: []const u8) Error!NotifsDialog {
        const store = try approvals.ApprovalStore.init(allocator, sandbox_name);
        return .{
            .allocator = allocator,
            .approvals = store,
        };
    }

    /// Free approvals, checklist marks and internal state.
    pub fn deinit(self: *NotifsDialog) void {
        self.approvals.deinit();
        self.* = undefined;
    }

    /// Load open approvals via the backend and filter to the active sandbox.
    pub fn loadFromBackend(self: *NotifsDialog, backend: sandbox.backend.SbxBackend) Error!void {
        try self.approvals.loadFromBackend(backend);
    }

    /// Sync approvals from the background EventWorker snapshot.
    pub fn syncFromEventWorker(self: *NotifsDialog, worker: *sandbox.events.EventWorker) Error!void {
        try self.approvals.syncFromEventWorker(worker);
    }

    /// Push a blocked-host alert into the notification feed.
    pub fn pushBlocked(
        self: *NotifsDialog,
        host: []const u8,
        timestamp: u64,
        reason: ?[]const u8,
    ) notifications.Error!void {
        try self.feed.pushBlocked(self.allocator, host, timestamp, reason);
    }

    /// Push a diagnostic notification into the notification feed.
    pub fn pushDiagnostic(
        self: *NotifsDialog,
        message: []const u8,
        timestamp: u64,
    ) notifications.Error!void {
        try self.feed.pushDiagnostic(self.allocator, message, timestamp);
    }

    /// Attach optional external TUI counter holders updated after responses.
    pub fn attachTui(
        self: *NotifsDialog,
        status_bar: ?*tui.status_bar.StatusBarState,
        osc2: ?*tui.osc2.Osc2Controller,
    ) void {
        self.status_bar = status_bar;
        self.osc2 = osc2;
    }

    /// Supply the current unread count used when updating OSC 2 counters.
    pub fn setUnreadCount(self: *NotifsDialog, unread_count: u32) void {
        self.unread_count = unread_count;
    }

    /// Push approval count / unread count to attached status bar and OSC 2.
    /// @implements(NET-APR-001.I5#48c99ef5)
    pub fn syncTuiCounters(self: *NotifsDialog) void {
        if (self.status_bar) |bar| self.approvals.applyToStatusBar(bar);
        if (self.osc2) |osc| self.approvals.applyToOsc2(osc, self.unread_count);
    }

    /// Page size for PageUp/PageDown: `max(1, active_visible_rows - 1)`.
    pub fn pageSize(self: *const NotifsDialog) usize {
        const active = switch (self.section) {
            .approvals => self.approvals_visible_rows,
            .feed => self.feed_visible_rows,
        };
        if (active <= 1) return 1;
        return active - 1;
    }

    /// Handle one normalized key event. `Tab` switches sections; navigation and
    /// action keys apply to the focused section.
    /// @implements(TUI-NAV-001.I7#ac3ac8ac)
    /// @implements(TUI-NAV-001.I8#020bb9bb)
    /// @implements(NET-APR-001.I3#c1d58a35)
    /// @implements(NET-APR-001.I5#48c99ef5)
    /// @implements(NET-NTF-001.I5#fb24092c)
    pub fn handleKey(
        self: *NotifsDialog,
        key: Key,
        origin: security.authz.Origin,
        backend: sandbox.backend.SbxBackend,
        allow_host_callback: AllowHostCallback,
    ) Error!void {
        if (origin != .host_user_key) return error.ExplicitHostUserActionRequired;
        if (key == .tab or key == .shift_tab) {
            self.section = if (self.section == .approvals) .feed else .approvals;
            return;
        }
        switch (self.section) {
            .approvals => switch (key) {
                .char => |ch| switch (ch) {
                    'j' => self.approvals.moveDown(),
                    'k' => self.approvals.moveUp(),
                    ' ' => try self.approvals.toggleCheckedSelected(),
                    'A' => try self.approvals.toggleCheckAll(),
                    'y' => {
                        const outcome = try self.approvals.approveBatch(backend, origin);
                        if (outcome.succeeded > 0) {
                            _ = self.approvals.consumeCounterUpdate();
                            self.syncTuiCounters();
                        }
                    },
                    'x' => {
                        const outcome = try self.approvals.dismissBatch(backend, origin);
                        if (outcome.succeeded > 0) {
                            _ = self.approvals.consumeCounterUpdate();
                            self.syncTuiCounters();
                        }
                    },
                    else => {},
                },
                .space => try self.approvals.toggleCheckedSelected(),
                .enter => {
                    const outcome = try self.approvals.approveBatch(backend, origin);
                    if (outcome.succeeded > 0) {
                        _ = self.approvals.consumeCounterUpdate();
                        self.syncTuiCounters();
                    }
                },
                .down => self.approvals.moveDown(),
                .up => self.approvals.moveUp(),
                .page_up => self.approvals.moveBy(-@as(isize, @intCast(self.pageSize()))),
                .page_down => self.approvals.moveBy(@intCast(self.pageSize())),
                .left => self.approvals.cycleGrantPrev(),
                .right => self.approvals.cycleGrantNext(),
                else => {},
            },
            .feed => switch (key) {
                .char => |ch| switch (ch) {
                    'j' => self.feed.moveDown(),
                    'k' => self.feed.moveUp(),
                    'd' => _ = self.feed.acknowledgeSelected(),
                    'D' => self.feed.clearAll(),
                    'a' => {
                        _ = security.authz.authorize(origin, .network_allow) catch return error.ExplicitHostUserActionRequired;
                        if (self.feed.selectedAllowHost()) |host| {
                            allow_host_callback.invoke(host);
                        }
                    },
                    else => {},
                },
                .down => self.feed.moveDown(),
                .up => self.feed.moveUp(),
                .page_up => self.feed.moveBy(-@as(isize, @intCast(self.pageSize()))),
                .page_down => self.feed.moveBy(@intCast(self.pageSize())),
                else => {},
            },
        }
    }
};

fn scrollStart(selected: usize, total: usize, rows: usize) usize {
    if (rows == 0 or total <= rows) return 0;
    if (selected >= rows) {
        return @min(selected - rows + 1, total - rows);
    }
    return 0;
}

fn drawSanitizedText(
    win: vaxis.Window,
    arena: std.mem.Allocator,
    col: u16,
    row: u16,
    text: []const u8,
    max_cols: u16,
    fg: tui.tokens.Rgb,
    bg: tui.tokens.Rgb,
    bold: bool,
) Error!usize {
    if (max_cols == 0 or row >= win.height or col >= win.width) return 0;
    const clean = security.display.sanitizeUiText(arena, text) catch return error.OutOfMemory;
    const limit: usize = @min(@as(usize, max_cols), @as(usize, win.width - col));
    if (limit == 0) return 0;
    const start: usize = col;
    var x: usize = col;
    const style = vaxis.Cell.Style{
        .fg = fg.toVaxis(),
        .bg = bg.toVaxis(),
        .bold = bold,
    };
    var iterator = vaxis.unicode.graphemeIterator(clean);
    while (iterator.next()) |grapheme| {
        const bytes = clean[grapheme.start .. grapheme.start + grapheme.len];
        const width = vaxis.gwidth.gwidth(bytes, .unicode);
        if (width == 0 or width > 2) continue;
        if (x + width > start + limit) break;
        win.writeCell(@intCast(x), row, .{
            .char = .{ .grapheme = bytes, .width = @intCast(width) },
            .style = style,
        });
        if (width == 2 and x + 1 < win.width) {
            win.writeCell(@intCast(x + 1), row, .{
                .char = .{ .grapheme = " ", .width = 1 },
                .style = style,
            });
        }
        x += width;
    }
    return x - start;
}

/// `vaxis` modal renderer for the Notifications and Approvals dialog.
/// Uses a per-frame arena for sanitized grapheme slices and computes display
/// column widths strictly via `vaxis.unicode.graphemeIterator` + `vaxis.gwidth`.
/// @implements(NET-NTF-001.I4#0856a3be)
/// @implements(NET-APR-001.I3#c1d58a35)
pub const NotifsDialogRenderer = struct {
    arena: std.heap.ArenaAllocator,

    /// Create a renderer backed by `allocator`.
    pub fn init(allocator: std.mem.Allocator) NotifsDialogRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    /// Release the frame arena.
    pub fn deinit(self: *NotifsDialogRenderer) void {
        self.arena.deinit();
        self.* = undefined;
    }

    fn drawBorder(win: vaxis.Window, border_fg: tui.tokens.Rgb, bg: tui.tokens.Rgb) void {
        const border_style = vaxis.Cell.Style{
            .fg = border_fg.toVaxis(),
            .bg = bg.toVaxis(),
            .bold = true,
        };
        if (win.width == 0 or win.height == 0) return;
        var col: u16 = 0;
        while (col < win.width) : (col += 1) {
            if (win.height == 1) {
                const glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
                win.writeCell(col, 0, .{ .char = .{ .grapheme = glyph, .width = 1 }, .style = border_style });
                continue;
            }
            const top_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{256D}" else if (col == win.width - 1) "\u{256E}" else "\u{2500}";
            const bottom_glyph: []const u8 = if (win.width == 1) "\u{2500}" else if (col == 0) "\u{2570}" else if (col == win.width - 1) "\u{256F}" else "\u{2500}";
            win.writeCell(col, 0, .{ .char = .{ .grapheme = top_glyph, .width = 1 }, .style = border_style });
            win.writeCell(col, win.height - 1, .{ .char = .{ .grapheme = bottom_glyph, .width = 1 }, .style = border_style });
        }
        if (win.height > 2) {
            var border_row: u16 = 1;
            while (border_row + 1 < win.height) : (border_row += 1) {
                win.writeCell(0, border_row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                if (win.width > 1) {
                    win.writeCell(win.width - 1, border_row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                }
            }
        }
    }

    fn textWidth(text: []const u8) u16 {
        var total: usize = 0;
        var it = vaxis.unicode.graphemeIterator(text);
        while (it.next()) |g| {
            total += vaxis.gwidth.gwidth(text[g.start .. g.start + g.len], .unicode);
        }
        return @intCast(@min(total, std.math.maxInt(u16)));
    }

    /// Draw the full modal dialog into `win` with zero column overflow.
    pub fn drawIntoWindow(self: *NotifsDialogRenderer, win: vaxis.Window, dialog: *NotifsDialog) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tui.tokens.activeTheme();
        const bg = theme.surface_panel;
        const fg = theme.text_primary;
        const border_fg = theme.border_dialog;

        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
        });
        drawBorder(win, border_fg, bg);
        if (win.width < 6 or win.height < 4) return;

        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;
        _ = try drawSanitizedText(win, arena, inner_x, 1, "Approvals & Notifications", inner_w, fg, bg, true);

        const has_footer = win.height >= 6;
        const has_status = win.height >= 7;
        const content_top: u16 = 2;
        const content_bottom: u16 = if (has_status) win.height - 3 else if (has_footer) win.height - 2 else win.height - 1;
        if (content_top >= content_bottom) return;
        const content_rows: usize = content_bottom - content_top;
        const approvals_rows: usize = if (content_rows <= 1) content_rows else (content_rows + 1) / 2;
        const feed_rows: usize = content_rows - approvals_rows;
        const approvals_list_rows: usize = if (approvals_rows > 0) approvals_rows - 1 else 0;
        const feed_list_rows: usize = if (feed_rows > 0) feed_rows - 1 else 0;
        dialog.approvals_visible_rows = if (approvals_list_rows > 0) approvals_list_rows else 1;
        dialog.feed_visible_rows = if (feed_list_rows > 0) feed_list_rows else 1;
        dialog.visible_rows = switch (dialog.section) {
            .approvals => dialog.approvals_visible_rows,
            .feed => dialog.feed_visible_rows,
        };

        if (approvals_rows > 0) {
            const header_fg = if (dialog.section == .approvals) theme.warning else theme.text_secondary;
            const total = dialog.approvals.count();
            const list_rows = approvals_rows - 1;
            const header = if (list_rows > 0 and total > list_rows) blk: {
                const start = scrollStart(dialog.approvals.selectedIndex(), total, list_rows);
                const end = @min(start + list_rows, total);
                break :blk std.fmt.allocPrint(arena, "Pinned approvals ({d}) {d}-{d} / {d}", .{ total, start + 1, end, total }) catch return error.OutOfMemory;
            } else std.fmt.allocPrint(arena, "Pinned approvals ({d})", .{total}) catch return error.OutOfMemory;
            _ = try drawSanitizedText(win, arena, inner_x, content_top, header, inner_w, header_fg, bg, dialog.section == .approvals);
            if (list_rows > 0) {
                if (total == 0) {
                    if (dialog.loading.message()) |msg| {
                        const loading_line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), msg }) catch return error.OutOfMemory;
                        _ = try drawSanitizedText(win, arena, inner_x, content_top + 1, loading_line, inner_w, theme.border_dialog, bg, true);
                    } else {
                        _ = try drawSanitizedText(win, arena, inner_x, content_top + 1, "(no open approvals)", inner_w, theme.text_secondary, bg, false);
                    }
                } else {
                    const start = scrollStart(dialog.approvals.selectedIndex(), total, list_rows);
                    const visible = @min(list_rows, total - start);
                    for (0..visible) |offset| {
                        const index = start + offset;
                        const item = dialog.approvals.itemAt(index).?;
                        const row: u16 = content_top + 1 + @as(u16, @intCast(offset));
                        const selected = index == dialog.approvals.selectedIndex();
                        const focused_selected = selected and dialog.section == .approvals;
                        const marker = if (selected) "> " else "  ";
                        const row_bg = if (focused_selected) theme.surface_selection else bg;
                        if (focused_selected) {
                            var paint_x: u16 = 1;
                            while (paint_x + 1 < win.width) : (paint_x += 1) {
                                win.writeCell(paint_x, row, .{
                                    .char = .{ .grapheme = " ", .width = 1 },
                                    .style = .{ .bg = row_bg.toVaxis() },
                                });
                            }
                        }
                        const marker_cols = try drawSanitizedText(
                            win,
                            arena,
                            inner_x,
                            row,
                            marker,
                            inner_w,
                            if (selected) theme.warning else theme.text_secondary,
                            row_bg,
                            selected,
                        );
                        var detail_col: u16 = inner_x + @as(u16, @intCast(marker_cols));
                        var remaining_w: u16 = inner_w -| @as(u16, @intCast(marker_cols));
                        const checked = dialog.approvals.isChecked(item.id());
                        const checkbox = if (checked) "[x] " else "[ ] ";
                        const checkbox_cols = try drawSanitizedText(
                            win,
                            arena,
                            detail_col,
                            row,
                            checkbox,
                            remaining_w,
                            if (checked) theme.success else theme.text_secondary,
                            row_bg,
                            checked,
                        );
                        detail_col += @as(u16, @intCast(checkbox_cols));
                        remaining_w -|= @as(u16, @intCast(checkbox_cols));
                        const grant_count = approvals.grantOptionCount(&item.request);
                        const clean_title = security.display.sanitizeUiText(arena, item.title()) catch return error.OutOfMemory;
                        const detail = if (grant_count > 0) blk: {
                            const option = approvals.nthGrantOption(&item.request, item.selected_grant % grant_count).?;
                            const clean_label = security.display.sanitizeUiText(arena, option.label) catch return error.OutOfMemory;
                            break :blk std.fmt.allocPrint(
                                arena,
                                "{s} [{s}]{s}",
                                .{
                                    clean_title,
                                    clean_label,
                                    if (grant_count > 1) blk2: {
                                        break :blk2 std.fmt.allocPrint(
                                            arena,
                                            " ({d}/{d})",
                                            .{ (item.selected_grant % grant_count) + 1, grant_count },
                                        ) catch return error.OutOfMemory;
                                    } else "",
                                },
                            ) catch return error.OutOfMemory;
                        } else std.fmt.allocPrint(arena, "{s} [no grant option]", .{clean_title}) catch return error.OutOfMemory;
                        if (remaining_w > 0) {
                            _ = try drawSanitizedText(
                                win,
                                arena,
                                detail_col,
                                row,
                                detail,
                                remaining_w,
                                if (selected) fg else theme.text_secondary,
                                row_bg,
                                selected,
                            );
                        }
                    }
                }
            }
        }

        if (feed_rows > 0) {
            const feed_top: u16 = content_top + @as(u16, @intCast(approvals_rows));
            const header_fg = if (dialog.section == .feed) theme.danger else theme.text_secondary;
            const header = if (feed_list_rows > 0 and dialog.feed.len > feed_list_rows) blk: {
                const start = scrollStart(dialog.feed.selected, dialog.feed.len, feed_list_rows);
                const end = @min(start + feed_list_rows, dialog.feed.len);
                break :blk std.fmt.allocPrint(
                    arena,
                    "Notifications ({d}/{d}) {d}-{d}",
                    .{ dialog.feed.len, notifications.capacity, start + 1, end },
                ) catch return error.OutOfMemory;
            } else std.fmt.allocPrint(
                arena,
                "Notifications ({d}/{d})",
                .{ dialog.feed.len, notifications.capacity },
            ) catch return error.OutOfMemory;
            _ = try drawSanitizedText(win, arena, inner_x, feed_top, header, inner_w, header_fg, bg, dialog.section == .feed);
            const list_rows = feed_list_rows;
            if (list_rows > 0) {
                if (dialog.feed.len == 0) {
                    _ = try drawSanitizedText(win, arena, inner_x, feed_top + 1, "(no notifications)", inner_w, theme.text_secondary, bg, false);
                } else {
                    const start = scrollStart(dialog.feed.selected, dialog.feed.len, list_rows);
                    const visible = @min(list_rows, dialog.feed.len - start);
                    var line_buf: [512]u8 = undefined;
                    for (0..visible) |offset| {
                        const index = start + offset;
                        const entry = dialog.feed.entryAt(index).?;
                        const row: u16 = feed_top + 1 + @as(u16, @intCast(offset));
                        const selected = index == dialog.feed.selected;
                        const focused_selected = selected and dialog.section == .feed;
                        const marker = if (selected) "> " else "  ";
                        const formatted = entry.formatLine(&line_buf);
                        const composite = std.fmt.allocPrint(arena, "{s}{s}", .{ marker, formatted }) catch return error.OutOfMemory;
                        const row_fg = switch (entry.kind) {
                            .blocked_host => theme.danger,
                            .diagnostic => theme.text_primary,
                        };
                        const row_bg = if (focused_selected) theme.surface_selection else bg;
                        if (focused_selected) {
                            var paint_x: u16 = 1;
                            while (paint_x + 1 < win.width) : (paint_x += 1) {
                                win.writeCell(paint_x, row, .{
                                    .char = .{ .grapheme = " ", .width = 1 },
                                    .style = .{ .bg = row_bg.toVaxis() },
                                });
                            }
                        }
                        _ = try drawSanitizedText(win, arena, inner_x, row, composite, inner_w, row_fg, row_bg, selected);
                    }
                }
            }
        }

        if (has_status) {
            const status_row: u16 = win.height - 3;
            if (dialog.loading.message()) |text| {
                const loader_line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = try drawSanitizedText(win, arena, inner_x, status_row, loader_line, inner_w, theme.border_dialog, bg, true);
            } else if (dialog.approvals.inlineError()) |text| {
                _ = try drawSanitizedText(win, arena, inner_x, status_row, text, inner_w, theme.danger, bg, true);
            } else if (dialog.approvals.notice()) |text| {
                _ = try drawSanitizedText(win, arena, inner_x, status_row, text, inner_w, theme.warning, bg, false);
            } else if (dialog.approvals.success()) |text| {
                _ = try drawSanitizedText(win, arena, inner_x, status_row, text, inner_w, theme.success, bg, true);
            }
        }
        if (has_footer) {
            const footer_row: u16 = win.height - 2;
            if (!has_status and dialog.loading.message() != null) {
                const loader_line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), dialog.loading.message().? }) catch return error.OutOfMemory;
                _ = try drawSanitizedText(win, arena, inner_x, footer_row, loader_line, inner_w, theme.border_dialog, bg, true);
            } else {
                const footer_text = if (dialog.loading.isActive())
                    "Processing...  Esc close"
                else
                    "Tab section  j/k move  Space check  Shift+A all  y/Enter approve  x dismiss  d ack  D clear  a allow";
                _ = try drawSanitizedText(
                    win,
                    arena,
                    inner_x,
                    footer_row,
                    footer_text,
                    inner_w,
                    theme.text_secondary,
                    bg,
                    false,
                );
            }
        }
    }
};

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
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

fn expectCellSafe(grapheme: []const u8) !void {
    try std.testing.expect(std.unicode.utf8ValidateSlice(grapheme));
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, 0x07) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, '\n') == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, '\r') == null);
    try std.testing.expect(std.mem.indexOf(u8, grapheme, "\u{202E}") == null);
    try std.testing.expect(std.mem.indexOf(u8, grapheme, "hijack") == null);
    try std.testing.expect(!std.mem.eql(u8, grapheme, "?"));
}

const CaptureWriter = struct {
    buf: [2048]u8 = undefined,
    len: usize = 0,

    fn write(ctx: ?*anyopaque, chunk: []const u8) tui.osc2.WriteError!void {
        const self: *CaptureWriter = @ptrCast(@alignCast(ctx.?));
        if (self.len + chunk.len > self.buf.len) return error.WriteFailed;
        @memcpy(self.buf[self.len .. self.len + chunk.len], chunk);
        self.len += chunk.len;
    }

    fn bytes(self: *const CaptureWriter) []const u8 {
        return self.buf[0..self.len];
    }
};

const CallbackCapture = struct {
    calls: usize = 0,
    host_buf: [256]u8 = @splat(0),
    host_len: usize = 0,

    fn invoke(ctx: ?*anyopaque, selected_host: []const u8) void {
        const self: *CallbackCapture = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        const n = @min(selected_host.len, self.host_buf.len);
        @memcpy(self.host_buf[0..n], selected_host[0..n]);
        self.host_len = n;
    }

    fn callback(self: *CallbackCapture) AllowHostCallback {
        return .{ .ctx = self, .call = invoke };
    }

    fn capturedHost(self: *const CallbackCapture) []const u8 {
        return self.host_buf[0..self.host_len];
    }
};

test "NET-APR-001.I3 dialog tab switches sections and navigation/cycling/send keys work" {
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"a1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow-1\",\"label\":\"Allow once\"},{\"id\":\"opt-allow-2\",\"label\":\"Allow persist\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"a2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();

    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.count());

    // j / k navigate pinned approvals.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.selectedIndex());
    try dialog.handleKey(.up, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.selectedIndex());

    // Right / Left cycle offered grant options.
    try std.testing.expectEqualStrings("opt-allow-1", dialog.approvals.selectedGrantOption().?.id);
    try dialog.handleKey(.right, .host_user_key, sx, .{});
    try std.testing.expectEqualStrings("opt-allow-2", dialog.approvals.selectedGrantOption().?.id);
    try dialog.handleKey(.left, .host_user_key, sx, .{});
    try std.testing.expectEqualStrings("opt-allow-1", dialog.approvals.selectedGrantOption().?.id);

    // Tab toggles to feed and back.
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.feed, dialog.section);
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.approvals, dialog.section);

    // Cycle to second grant and approve a1.
    try dialog.handleKey(.right, .host_user_key, sx, .{});
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqualStrings("a1", fake.lastApprovalId());
    try std.testing.expectEqualStrings("opt-allow-2", fake.lastOptionId());
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());

    // Dismiss remaining a2.
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 2), fake.approval_responses);
    try std.testing.expectEqualStrings("a2", fake.lastApprovalId());
    try std.testing.expectEqualStrings("opt-dismiss", fake.lastOptionId());
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.count());
}

test "NET-APR-001.I3 dialog missing grant/dismiss option shows sanitized notice with zero backend calls" {
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const grant_only =
        "[{\"id\":\"g1\",\"title\":\"Grant only\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = grant_only });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 0), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expect(dialog.approvals.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.approvals.notice().?, "dismiss") != null);

    const dismiss_only =
        "[{\"id\":\"d1\",\"title\":\"Dismiss only\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake2 = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = dismiss_only });
    const sx2 = fake2.asBackend();
    try dialog.loadFromBackend(sx2);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx2, .{});
    try std.testing.expectEqual(@as(usize, 0), fake2.approval_responses);
    try std.testing.expect(dialog.approvals.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.approvals.notice().?, "grant") != null);
}

test "NET-APR-001.I5 successful respond updates status bar and OSC 2 title" {
    // @test(NET-APR-001.I5#48c99ef5)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();

    var dialog = try NotifsDialog.init(allocator, "claude-capsilo");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.count());

    var status = tui.status_bar.StatusBarState{};
    var capture = CaptureWriter{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-capsilo",
        .writer = .{ .ctx = &capture, .writeFn = CaptureWriter.write },
    });
    defer osc.deinit();
    dialog.attachTui(&status, &osc);

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expectEqual(@as(u32, 1), status.open_approvals);
    try osc.flush();
    try std.testing.expect(std.mem.indexOf(u8, capture.bytes(), "[!1] perithek") != null);
    try std.testing.expect(std.mem.indexOf(u8, capture.bytes(), "claude-capsilo") != null);
}

test "NET-NTF-001.I4 I5 feed navigation, d/D, and allow callback no-op on diagnostics" {
    // @test(NET-NTF-001.I4#0856a3be)
    // @test(NET-NTF-001.I5#fb24092c)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.feed, dialog.section);

    try dialog.pushBlocked("blocked.example.com", 1, null);
    try dialog.pushDiagnostic("diag \x1b[31mnotice\x07\nline", 2);
    // Head is diagnostic (selected 0), blocked host is at index 1.
    try std.testing.expectEqual(@as(usize, 2), dialog.feed.len);

    var capture = CallbackCapture{};
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 0), capture.calls); // diagnostic no-op

    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 1), dialog.feed.selected);
    // Non-host origin cannot trigger allow callback and is refused explicitly.
    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.{ .char = 'a' }, .daemon_event, sx, capture.callback()),
    );
    try std.testing.expectEqual(@as(usize, 0), capture.calls);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 1), capture.calls);
    try std.testing.expectEqualStrings("blocked.example.com", capture.capturedHost());

    // d acknowledges selected entry (blocked row), D clears all.
    try dialog.handleKey(.{ .char = 'd' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 1), dialog.feed.len);
    try dialog.handleKey(.{ .char = 'D' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 0), dialog.feed.len);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 1), capture.calls); // empty feed no-op
    try dialog.handleKey(.up, .host_user_key, sx, capture.callback());
    try dialog.handleKey(.down, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 0), dialog.feed.selected);
}

test "NET-NTF-001.S2 pinned approval stays on top while 300 hosts arrive" {
    // @test(NET-NTF-001.S2#c4772b87)
    // @test(NET-NTF-001.I3#61ceda1e)
    const allocator = std.testing.allocator;
    const json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var dialog = try NotifsDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.loadFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());

    var host_buf: [64]u8 = undefined;
    for (0..300) |i| {
        const host = try std.fmt.bufPrint(&host_buf, "h{d}.example.com", .{i});
        try dialog.pushBlocked(host, @intCast(i), null);
    }
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expectEqualStrings("apr-123", dialog.approvals.itemAt(0).?.id());
    try std.testing.expectEqual(notifications.capacity, dialog.feed.len);
    try std.testing.expectEqualStrings("h299.example.com", dialog.feed.entryAt(0).?.text());
    try std.testing.expectEqualStrings("h44.example.com", dialog.feed.entryAt(notifications.capacity - 1).?.text());
    for (0..dialog.feed.len) |i| {
        try std.testing.expect(!std.mem.eql(u8, dialog.feed.entryAt(i).?.text(), "h43.example.com"));
    }

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    var approval_row: ?u16 = null;
    var feed_row: ?u16 = null;
    var row_buf: [1024]u8 = undefined;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), row).?;
            const bytes = cell.char.grapheme;
            if (used + bytes.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + bytes.len], bytes);
                used += bytes.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "Allow network access") != null or std.mem.indexOf(u8, line, "apr-123") != null) {
            if (approval_row == null) approval_row = row;
        }
        if (std.mem.indexOf(u8, line, "h299.example.com") != null) {
            if (feed_row == null) feed_row = row;
        }
    }
    try std.testing.expect(approval_row != null);
    try std.testing.expect(feed_row != null);
    try std.testing.expect(approval_row.? < feed_row.?);
}

test "NET-NTF-001.I4 modal renderer sanitizes every string, uses tokens, and never overflows" {
    // @test(NET-NTF-001.I4#0856a3be)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-ui\",\"title\":\"wide 日本語 🚀 \\u001b]2;hijack\\u0007\u{202E} ok\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(fake.asBackend());
    try dialog.pushBlocked("evil\x1b[31m.example.com\u{202E}", 1, null);
    try dialog.pushDiagnostic("diag \x1b]2;hijack\x07ok\nline\u{202E}", 2);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    const border_cell = screen.readCell(0, 0).?;
    try std.testing.expectEqual(tui.tokens.dialog_border_color.toVaxis(), border_cell.style.fg);
    const interior = screen.readCell(1, 1).?;
    try std.testing.expectEqual(tui.tokens.dialog_bg_color.toVaxis(), interior.style.bg);
    try std.testing.expectEqualStrings("\u{256D}", screen.readCell(0, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256E}", screen.readCell(119, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{2570}", screen.readCell(0, 29).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256F}", screen.readCell(119, 29).?.char.grapheme);
    try std.testing.expectEqualStrings(" ", screen.readCell(1, 1).?.char.grapheme);

    var found_wide = false;
    var found_warning = false;
    var found_danger = false;
    var found_blocked_text = false;
    var found_approval_text = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), row).?;
            const grapheme = cell.char.grapheme;
            try expectCellSafe(grapheme);
            if (cell.char.width == 2) {
                found_wide = true;
                try std.testing.expect(col + 2 <= screen.width);
            }
            if (cell.style.fg.eql(tui.tokens.warning_color.toVaxis())) found_warning = true;
            if (cell.style.fg.eql(tui.tokens.danger_color.toVaxis())) found_danger = true;
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "evil.example.com blocked x1") != null) found_blocked_text = true;
        if (std.mem.indexOf(u8, line, "wide") != null and
            std.mem.indexOf(u8, line, "日") != null and
            std.mem.indexOf(u8, line, "本") != null and
            std.mem.indexOf(u8, line, "語") != null)
        {
            found_approval_text = true;
        }
        try std.testing.expect(std.mem.indexOf(u8, line, "hijack") == null);
    }
    try std.testing.expect(found_wide);
    try std.testing.expect(found_warning);
    try std.testing.expect(found_danger);
    try std.testing.expect(found_blocked_text);
    try std.testing.expect(found_approval_text);
}

test "NET-NTF-001.I4 renderer stays within bounds across narrow and wide viewports" {
    // @test(NET-NTF-001.I4#0856a3be)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-ui\",\"title\":\"wide 日本語 🚀 title\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(fake.asBackend());
    try dialog.pushBlocked("blocked.example.com", 1, null);
    try dialog.pushDiagnostic("diagnostic line\x1b[31m\x07", 2);

    const widths = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 10, 16, 24, 40, 80, 160 };
    const heights = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 12, 24 };
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    for (widths) |width| {
        for (heights) |height| {
            var screen = try vaxis.Screen.init(allocator, .{ .rows = height, .cols = width, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
            for (0..screen.height) |row_usize| {
                const row: u16 = @intCast(row_usize);
                for (0..screen.width) |col_usize| {
                    const col: u16 = @intCast(col_usize);
                    const cell = screen.readCell(col, row).?;
                    try expectCellSafe(cell.char.grapheme);
                    if (cell.char.width == 2) try std.testing.expect(col + 2 <= screen.width);
                }
            }
        }
    }
}

test "NET-APR-001.I3 NET-NTF-001.I5 non-host origins rejected at handleKey top with zero mutation" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-NTF-001.I5#fb24092c)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"a1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"a1-allow-1\",\"label\":\"Allow once\"}," ++
        "{\"id\":\"a1-allow-2\",\"label\":\"Allow persist\"}," ++
        "{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"a2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"a2-allow-1\",\"label\":\"Allow once\"}," ++
        "{\"id\":\"a2-allow-2\",\"label\":\"Allow persist\"}," ++
        "{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    const sections = [_]Section{ .approvals, .feed };
    const keys = [_]Key{
        .tab,
        .{ .char = 'j' },
        .{ .char = 'k' },
        .up,
        .down,
        .left,
        .right,
        .{ .char = 'y' },
        .{ .char = 'x' },
        .{ .char = 'd' },
        .{ .char = 'D' },
        .{ .char = 'a' },
        .space,
        .{ .char = ' ' },
        .{ .char = 'A' },
        .enter,
    };

    for (origins) |origin| {
        for (sections) |section| {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
            const sx = fake.asBackend();
            var dialog = try NotifsDialog.init(allocator, "s");
            defer dialog.deinit();
            try dialog.loadFromBackend(sx);
            try dialog.pushBlocked("blocked.example.com", 1, null);
            try dialog.pushDiagnostic("diag", 2);

            // Put both sections into non-trivial states: approval index 1 with
            // grant index 1 selected, and feed index 1 selected.
            try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx, .{});
            try dialog.handleKey(.right, .host_user_key, sx, .{});
            if (section == .feed) {
                try dialog.handleKey(.tab, .host_user_key, sx, .{});
                try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx, .{});
            }
            try std.testing.expectEqual(@as(usize, 1), dialog.approvals.selectedIndex());
            try std.testing.expectEqual(@as(usize, 0), dialog.approvals.itemAt(0).?.selected_grant);
            try std.testing.expectEqual(@as(usize, 1), dialog.approvals.itemAt(1).?.selected_grant);
            try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);

            for (keys) |key| {
                var capture = CallbackCapture{};
                try std.testing.expectError(
                    error.ExplicitHostUserActionRequired,
                    dialog.handleKey(key, origin, sx, capture.callback()),
                );
                try std.testing.expectEqual(section, dialog.section);
                try std.testing.expectEqual(@as(usize, 1), dialog.approvals.selectedIndex());
                try std.testing.expectEqual(@as(usize, 2), dialog.approvals.count());
                try std.testing.expectEqual(@as(usize, 0), dialog.approvals.itemAt(0).?.selected_grant);
                try std.testing.expectEqual(@as(usize, 1), dialog.approvals.itemAt(1).?.selected_grant);
                try std.testing.expect(dialog.approvals.notice() == null);
                try std.testing.expect(dialog.approvals.inlineError() == null);
                try std.testing.expectEqual(@as(usize, 2), dialog.feed.len);
                const expected_feed_selected: usize = if (section == .feed) 1 else 0;
                try std.testing.expectEqual(expected_feed_selected, dialog.feed.selected);
                try std.testing.expectEqualStrings("diag", dialog.feed.entryAt(0).?.text());
                try std.testing.expectEqual(@as(u64, 1), dialog.feed.entryAt(0).?.count);
                try std.testing.expectEqualStrings("blocked.example.com", dialog.feed.entryAt(1).?.text());
                try std.testing.expectEqual(@as(u64, 1), dialog.feed.entryAt(1).?.count);
                try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);
                try std.testing.expectEqual(@as(usize, 0), fake.approval_responses);
                try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
                try std.testing.expectEqual(@as(usize, 0), capture.calls);
            }
        }
    }
}

test "NET-APR-001.I2 dialog token classification refuses mismatched y/x with zero backend calls" {
    // @test(NET-APR-001.I2#0a683dc0)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const non_dismiss_json =
        "[{\"id\":\"apr-non\",\"title\":\"Non dismiss\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"allow_non_dismiss\",\"label\":\"Allow (do not dismiss)\"}," ++
        "{\"id\":\"override_deny\",\"label\":\"Override deny rule\"}]}]";
    var fake_non = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = non_dismiss_json });
    const sx_non = fake_non.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx_non);
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx_non, .{});
    try std.testing.expectEqual(@as(usize, 0), fake_non.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expect(dialog.approvals.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.approvals.notice().?, "dismiss") != null);

    const dismiss_only_json =
        "[{\"id\":\"apr-dismiss-only\",\"title\":\"Dismiss only\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"opt-cancel\",\"label\":\"Cancel\"}," ++
        "{\"id\":\"opt-decline\",\"label\":\"Decline\"}," ++
        "{\"id\":\"opt-reject\",\"label\":\"Reject\"}," ++
        "{\"id\":\"opt-deny\",\"label\":\"Deny\"}]}]";
    var fake_dismiss = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = dismiss_only_json });
    const sx_dismiss = fake_dismiss.asBackend();
    try dialog.loadFromBackend(sx_dismiss);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx_dismiss, .{});
    try std.testing.expectEqual(@as(usize, 0), fake_dismiss.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expect(dialog.approvals.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.approvals.notice().?, "grant") != null);
}

test "NET-NTF-001.I4 renderer sanitizes title and label independently preserving grant indicator" {
    // @test(NET-NTF-001.I4#0856a3be)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-spoof\",\"title\":\"api.example.com [Allow once]\\u001b]2;\",\"sandbox_name\":\"s\",\"options\":[" ++
        "{\"id\":\"opt-allow-once\",\"label\":\"Allow once\"}," ++
        "{\"id\":\"opt-allow-sandbox\",\"label\":\"Allow for this sandbox\"}," ++
        "{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try dialog.handleKey(.right, .host_user_key, sx, .{});
    try std.testing.expectEqualStrings("Allow for this sandbox", dialog.approvals.selectedGrantOption().?.label);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    var found_indicator = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), row).?;
            const grapheme = cell.char.grapheme;
            try expectCellSafe(grapheme);
            try std.testing.expect(std.mem.indexOfScalar(u8, grapheme, 0x1b) == null);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        try std.testing.expect(std.mem.indexOfScalar(u8, line, 0x1b) == null);
        if (std.mem.indexOf(u8, line, "api.example.com [Allow once] [Allow for this sandbox] (2/2)") != null) {
            found_indicator = true;
        }
    }
    try std.testing.expect(found_indicator);
}

test "NET-NTF-001.E1 dialog refuses <unknown> and malformed allow hosts while valid hosts invoke callback" {
    // @test(NET-NTF-001.E1#daeff7cb)
    // @test(NET-NTF-001.I5#fb24092c)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.feed, dialog.section);

    var capture = CallbackCapture{};
    const invalid_cases = [_]struct { raw: []const u8, expected_text: []const u8 }{
        .{ .raw = "", .expected_text = "<unknown>" },
        .{ .raw = "\x1b[31m\x07\r\n\x1b]2;x\x07\u{202E}", .expected_text = "<unknown>" },
        .{ .raw = "--all", .expected_text = "--all" },
        .{ .raw = "bad host", .expected_text = "bad host" },
    };
    for (invalid_cases) |case| {
        dialog.feed.clearAll();
        try dialog.pushBlocked(case.raw, 1, null);
        dialog.feed.selected = 0;
        const entry = dialog.feed.entryAt(0).?;
        try std.testing.expectEqualStrings(case.expected_text, entry.text());
        var line_buf: [256]u8 = undefined;
        const line = entry.formatLine(&line_buf);
        try std.testing.expect(std.mem.indexOfScalar(u8, line, 0x1b) == null);
        try std.testing.expect(std.mem.indexOfScalar(u8, line, 0x07) == null);
        var expected_line_buf: [256]u8 = undefined;
        const expected_line = try std.fmt.bufPrint(&expected_line_buf, "{s} blocked x1", .{case.expected_text});
        try std.testing.expectEqualStrings(expected_line, line);
        try std.testing.expect(dialog.feed.selectedAllowHost() == null);
        try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx, capture.callback());
        try std.testing.expectEqual(@as(usize, 0), capture.calls);
    }

    dialog.feed.clearAll();
    try dialog.pushBlocked("api.example.com", 10, null);
    dialog.feed.selected = 0;
    try std.testing.expectEqualStrings("api.example.com", dialog.feed.selectedAllowHost().?);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 1), capture.calls);
    try std.testing.expectEqualStrings("api.example.com", capture.capturedHost());

    dialog.feed.clearAll();
    try dialog.pushBlocked("api.github.com:443", 11, null);
    dialog.feed.selected = 0;
    try std.testing.expectEqualStrings("api.github.com:443", dialog.feed.selectedAllowHost().?);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx, capture.callback());
    try std.testing.expectEqual(@as(usize, 2), capture.calls);
    try std.testing.expectEqualStrings("api.github.com:443", capture.capturedHost());
}

test "NET-APR-001.S3 dialog batch checklist approves checked approvals with Space and y" {
    // @test(NET-APR-001.S3#9520b95c)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-3\",\"title\":\"Third\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a3-allow\",\"label\":\"Allow\"},{\"id\":\"a3-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);

    try dialog.handleKey(.space, .host_user_key, sx, .{});
    try std.testing.expect(dialog.approvals.isChecked("apr-1"));
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx, .{});
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx, .{});
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, sx, .{});
    try std.testing.expect(dialog.approvals.isChecked("apr-3"));
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 2), fake.approval_responses);
    try std.testing.expectEqualStrings("apr-3", fake.lastApprovalId());
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expectEqualStrings("apr-2", dialog.approvals.itemAt(0).?.id());
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.checkedCount());
    try std.testing.expectEqualStrings("\u{2713} Approved 2/2", dialog.approvals.success().?);
}

test "NET-APR-001.I3 dialog Shift+A toggles all, Enter approves, x dismisses and refresh prunes marks" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-APR-001.I5#48c99ef5)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);

    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.checkedCount());

    try dialog.handleKey(.space, .host_user_key, sx, .{});
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());
    try dialog.handleKey(.enter, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.count());
    try std.testing.expectEqualStrings("\u{2713} Approved 2/2", dialog.approvals.success().?);

    // Reload a two-item list, mark both, then refresh to a shrunk list: marks pruned.
    fake.fixtures.approvals_json = json;
    try dialog.loadFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());
    const shrunk = "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}]";
    fake.fixtures.approvals_json = shrunk;
    try dialog.loadFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.checkedCount());
    try std.testing.expect(dialog.approvals.isChecked("apr-1"));
    try std.testing.expect(!dialog.approvals.isChecked("apr-2"));

    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.count());
    try std.testing.expectEqualStrings("\u{2713} Dismissed 1/1", dialog.approvals.success().?);
}

test "NET-APR-001.I3 renderer shows checklist boxes, colors, footer hints and clips on narrow widths" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-NTF-001.I4#0856a3be)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try dialog.handleKey(.space, .host_user_key, sx, .{});

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 90, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    var found_checked = false;
    var found_unchecked = false;
    var found_footer = false;
    var checked_green = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), row).?;
            const g = cell.char.grapheme;
            if (used + g.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + g.len], g);
                used += g.len;
            }
            if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) checked_green = true;
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "[x] First") != null) found_checked = true;
        if (std.mem.indexOf(u8, line, "[ ] Second") != null) found_unchecked = true;
        if (std.mem.indexOf(u8, line, "Space check") != null and
            std.mem.indexOf(u8, line, "Shift+A all") != null and
            std.mem.indexOf(u8, line, "y/Enter approve") != null and
            std.mem.indexOf(u8, line, "x dismiss") != null) found_footer = true;
    }
    try std.testing.expect(found_checked);
    try std.testing.expect(found_unchecked);
    try std.testing.expect(found_footer);
    try std.testing.expect(checked_green);

    const widths = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 10, 16, 24, 40, 80 };
    const heights = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 12, 24 };
    for (widths) |width| {
        for (heights) |height| {
            var small = try vaxis.Screen.init(allocator, .{ .rows = height, .cols = width, .x_pixel = 0, .y_pixel = 0 });
            defer small.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&small), &dialog);
            for (0..small.height) |row_usize| {
                const row: u16 = @intCast(row_usize);
                for (0..small.width) |col_usize| {
                    const col: u16 = @intCast(col_usize);
                    const cell = small.readCell(col, row).?;
                    try expectCellSafe(cell.char.grapheme);
                }
                if (width >= 6 and height >= 6 and row > 0 and row + 1 < height) {
                    try std.testing.expectEqualStrings("\u{2502}", small.readCell(width - 1, row).?.char.grapheme);
                }
            }
        }
    }
}

test "NET-NTF-001.I4 renderer draw passes checkAllAllocationFailures without leaks" {
    // @test(NET-NTF-001.I4#0856a3be)
    // @test(NET-APR-001.I3#c1d58a35)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var dialog = try NotifsDialog.init(allocator, "s");
            defer dialog.deinit();
            try dialog.pushBlocked("blocked.example.com", 1, "reason");
            try dialog.pushDiagnostic("\x1b[31mdiag\x07\nline", 2);
            var renderer = NotifsDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-APR-001.I3 dialog checklist flow passes checkAllAllocationFailures" {
    // @test(NET-APR-001.I3#c1d58a35)
    const Impl = struct {
        const json =
            "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
            "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
            const sx = fake.asBackend();
            var dialog = try NotifsDialog.init(allocator, "s");
            defer dialog.deinit();
            try dialog.loadFromBackend(sx);
            try dialog.handleKey(.space, .host_user_key, sx, .{});
            try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx, .{});
            try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx, .{});
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var renderer = NotifsDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-APR-001.I3 renderer prioritizes notice over success for partial-skip dismiss" {
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-ok\",\"title\":\"Valid\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"ok-allow\",\"label\":\"Allow\"},{\"id\":\"ok-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-skip\",\"title\":\"Grant only\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"skip-allow\",\"label\":\"Allow\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx, .{});
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expect(dialog.approvals.success() != null);
    try std.testing.expect(dialog.approvals.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.approvals.notice().?, "no dismiss option offered") != null);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    const status_row: u16 = screen.height - 3;
    var status_text: [2048]u8 = undefined;
    var used: usize = 0;
    var warning_line = false;
    var success_line = false;
    for (0..screen.width) |col_usize| {
        const cell = screen.readCell(@intCast(col_usize), status_row).?;
        const grapheme = cell.char.grapheme;
        try expectCellSafe(grapheme);
        if (used + grapheme.len <= status_text.len) {
            @memcpy(status_text[used .. used + grapheme.len], grapheme);
            used += grapheme.len;
        }
        if (cell.style.fg.eql(tui.tokens.warning_color.toVaxis())) warning_line = true;
        if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) success_line = true;
    }
    const line = status_text[0..used];
    try std.testing.expect(std.mem.indexOf(u8, line, "skipped") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "no dismiss option offered") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\u{2713}") == null);
    try std.testing.expect(warning_line);
    try std.testing.expect(!success_line);
}

test "NET-APR-001.I3 TUI-NAV-001.I7 NotifsDialog PageUp/PageDown moves approvals and feed by one page with authz" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var json_buf: std.ArrayList(u8) = .empty;
    defer json_buf.deinit(allocator);
    try json_buf.appendSlice(allocator, "[");
    for (0..8) |i| {
        if (i > 0) try json_buf.append(allocator, ',');
        const entry = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"apr-{d}\",\"title\":\"Request {d}\",\"sandbox_name\":\"s\",\"options\":[{{\"id\":\"allow-{d}\",\"label\":\"Allow\"}},{{\"id\":\"dismiss-{d}\",\"label\":\"Dismiss\"}}]}}",
            .{ i, i, i, i },
        );
        defer allocator.free(entry);
        try json_buf.appendSlice(allocator, entry);
    }
    try json_buf.appendSlice(allocator, "]");
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json_buf.items });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    for (0..8) |i| {
        const host = try std.fmt.allocPrint(allocator, "host{d}.example.com", .{i});
        defer allocator.free(host);
        try dialog.pushBlocked(host, @intCast(i + 1), null);
    }
    dialog.approvals_visible_rows = 4;
    dialog.feed_visible_rows = 4; // page size = 3

    // Approvals section.
    try dialog.handleKey(.page_down, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 3), dialog.approvals.selectedIndex());
    try dialog.handleKey(.page_down, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 6), dialog.approvals.selectedIndex());
    try dialog.handleKey(.page_down, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 7), dialog.approvals.selectedIndex());
    try dialog.handleKey(.page_up, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 4), dialog.approvals.selectedIndex());
    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.page_up, .daemon_event, sx, .{}),
    );
    try std.testing.expectEqual(@as(usize, 4), dialog.approvals.selectedIndex());

    // Feed section.
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.feed, dialog.section);
    try dialog.handleKey(.page_down, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 3), dialog.feed.selected);
    try dialog.handleKey(.page_down, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 6), dialog.feed.selected);
    try dialog.handleKey(.page_down, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 7), dialog.feed.selected);
    try dialog.handleKey(.page_up, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 4), dialog.feed.selected);
    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.page_down, .agent_pty_output, sx, .{}),
    );
    try std.testing.expectEqual(@as(usize, 4), dialog.feed.selected);
}

test "NET-NTF-001.I4 TUI-NAV-001.I7 NotifsDialog renders active light theme surfaces, selection, and borders" {
    // @test(NET-NTF-001.I4#0856a3be)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    const light = tui.tokens.light_theme;
    const json =
        "[{\"id\":\"apr-ui\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try dialog.pushBlocked("blocked.example.com", 1, null);
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(1, 1).?.style.bg);
    // First approval row is at row 3; selected row uses selection surface.
    try std.testing.expectEqual(light.surface_selection.toVaxis(), screen.readCell(2, 3).?.style.bg);
    try std.testing.expect(dialog.visible_rows >= 1);

    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    // Feed list starts at row 11 (content_top 2 + approvals_rows 8 + header 1).
    const feed_text = try gatherScreenText(allocator, &screen);
    defer allocator.free(feed_text);
    try std.testing.expect(std.mem.indexOf(u8, feed_text, "blocked.example.com") != null);
}

test "NET-APR-001.I3 TUI-NAV-001.I7 NotifsDialog paints surface_selection only on the focused section" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    const light = tui.tokens.light_theme;
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"Apr One\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Apr Two\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    try dialog.pushBlocked("blocked-a.example.com", 1, null);
    try dialog.pushBlocked("blocked-b.example.com", 2, null);
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const apr_row = (try screenRowIndexContaining(allocator, &screen, "Apr One")) orelse return error.TestUnexpectedResult;
    const feed_row = (try screenRowIndexContaining(allocator, &screen, "blocked-b.example.com")) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(light.surface_selection.toVaxis(), screen.readCell(2, apr_row).?.style.bg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(2, feed_row).?.style.bg);

    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(2, apr_row).?.style.bg);
    try std.testing.expectEqual(light.surface_selection.toVaxis(), screen.readCell(2, feed_row).?.style.bg);
}

test "NET-APR-001.I3 TUI-NAV-001.I7 NotifsDialog Tab then PageDown uses feed page size immediately and advances rendered window" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"Apr One\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.loadFromBackend(sx);
    var i: usize = 8;
    while (i > 0) {
        i -= 1;
        const host = try std.fmt.allocPrint(allocator, "host{d}.example.com", .{i});
        defer allocator.free(host);
        try dialog.pushBlocked(host, @intCast(i + 1), null);
    }
    // Odd-height layout: approvals list has 5 rows, feed list has 4 rows.
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 1), dialog.feed.selected);
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    var renderer = NotifsDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 5), dialog.approvals_visible_rows);
    try std.testing.expectEqual(@as(usize, 4), dialog.feed_visible_rows);
    {
        const before = try gatherScreenText(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "host0.example.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "host4.example.com") == null);
    }

    // Tab immediately followed by PageDown, with no redraw between them.
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try dialog.handleKey(.page_down, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 4), dialog.feed.selected);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 4), dialog.visible_rows);
    {
        const after = try gatherScreenText(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "host0.example.com") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "host4.example.com") != null);
    }

    try dialog.handleKey(.page_up, .host_user_key, sx, .{});
    try std.testing.expectEqual(@as(usize, 1), dialog.feed.selected);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try gatherScreenText(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "host0.example.com") != null);
    }
}

test "NET-APR-001.I3 TUI-NAV-001.I7 NotifsDialog page navigation and renderer pass checkAllAllocationFailures" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const Impl = struct {
        const json =
            "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
            "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = json });
            const sx = fake.asBackend();
            var dialog = try NotifsDialog.init(allocator, "s");
            defer dialog.deinit();
            try dialog.loadFromBackend(sx);
            try dialog.pushBlocked("blocked.example.com", 1, null);
            try dialog.pushDiagnostic("diag", 2);
            dialog.visible_rows = 2;
            try dialog.handleKey(.page_down, .host_user_key, sx, .{});
            try dialog.handleKey(.tab, .host_user_key, sx, .{});
            try dialog.handleKey(.page_down, .host_user_key, sx, .{});
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var renderer = NotifsDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

fn screenRowIndexContaining(allocator: std.mem.Allocator, screen: *vaxis.Screen, needle: []const u8) !?u16 {
    var row_buf: std.ArrayList(u8) = .empty;
    defer row_buf.deinit(allocator);
    for (0..screen.height) |row| {
        row_buf.clearRetainingCapacity();
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            if (cell.char.grapheme.len > 0) try row_buf.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        if (std.mem.indexOf(u8, row_buf.items, needle) != null) return @intCast(row);
    }
    return null;
}

fn gatherScreenText(allocator: std.mem.Allocator, screen: *vaxis.Screen) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (0..screen.height) |row| {
        var col: u16 = 0;
        while (col < screen.width) : (col += 1) {
            const cell = screen.readCell(col, @intCast(row)).?;
            if (cell.char.grapheme.len > 0) try out.appendSlice(allocator, cell.char.grapheme);
            if (cell.char.width == 2) col += 1;
        }
        try out.append(allocator, '\n');
    }
    return out.toOwnedSlice(allocator);
}

test "NET-APR-001.I3 TUI-NAV-001.I8 NotifsDialog Shift+Tab toggles focus between approvals and feed with authz" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var dialog = try NotifsDialog.init(allocator, "claude-demo");
    defer dialog.deinit();

    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.feed, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.tab, .host_user_key, sx, .{});
    try std.testing.expectEqual(Section.feed, dialog.section);

    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.shift_tab, .daemon_event, sx, .{}),
    );
    try std.testing.expectEqual(Section.feed, dialog.section);
}
