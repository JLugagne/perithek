const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");
const vaxis = @import("vaxis");
const policy = @import("policy.zig");
const approvals = @import("approvals.zig");
const notifications = @import("notifications.zig");
const notifs_dialog = @import("notifs_dialog.zig");
const state = @import("network_dialog_state.zig");
const Section = state.Section;
const ConnectionFilter = state.ConnectionFilter;
const Layer = state.Layer;
const ConfirmKind = state.ConfirmKind;
const Key = state.Key;
const Error = state.Error;
const RequestOutcome = state.RequestOutcome;
const scrollStart = state.scrollStart;
const decisionWord = state.decisionWord;
const filterWord = state.filterWord;
const scopeWord = state.scopeWord;
const validationMessage = state.validationMessage;
const NetworkDialog = state.NetworkDialog;

/// `vaxis` modal renderer for `NetworkDialog` using frame arena sanitized
/// grapheme slices and display widths computed via `vaxis.gwidth`.
/// @implements(NET-POL-001.I4#a3e5e0fb)
pub const NetworkDialogRenderer = struct {
    arena: std.heap.ArenaAllocator,

    /// Create a renderer backed by `allocator`.
    pub fn init(allocator: std.mem.Allocator) NetworkDialogRenderer {
        return .{ .arena = std.heap.ArenaAllocator.init(allocator) };
    }

    /// Release the frame arena.
    pub fn deinit(self: *NetworkDialogRenderer) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn cleanField(arena: std.mem.Allocator, text: []const u8) Error![]const u8 {
        return security.display.sanitizeUiText(arena, text) catch return error.OutOfMemory;
    }

    pub fn resourceSummary(arena: std.mem.Allocator, resources: []const []const u8) Error![]const u8 {
        if (resources.len == 0) return "-";
        const first = try cleanField(arena, resources[0]);
        if (resources.len == 1) return first;
        return std.fmt.allocPrint(arena, "{s} (+{d} more)", .{ first, resources.len - 1 }) catch return error.OutOfMemory;
    }

    pub fn drawCleanText(
        win: vaxis.Window,
        col: u16,
        row: u16,
        text: []const u8,
        max_cols: u16,
        fg: tui.tokens.Rgb,
        bg: tui.tokens.Rgb,
        bold: bool,
    ) usize {
        if (max_cols == 0 or row >= win.height or col >= win.width) return 0;
        const limit: usize = @min(@as(usize, max_cols), @as(usize, win.width - col));
        if (limit == 0) return 0;
        const start: usize = col;
        var x: usize = col;
        const style = vaxis.Cell.Style{ .fg = fg.toVaxis(), .bg = bg.toVaxis(), .bold = bold };
        var iterator = vaxis.unicode.graphemeIterator(text);
        while (iterator.next()) |grapheme| {
            const bytes = text[grapheme.start .. grapheme.start + grapheme.len];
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

    pub fn drawBorder(win: vaxis.Window, boundary: tui.tokens.Rgb, bg: tui.tokens.Rgb) void {
        const border_style = vaxis.Cell.Style{ .fg = boundary.toVaxis(), .bg = bg.toVaxis(), .bold = true };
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
            var row: u16 = 1;
            while (row + 1 < win.height) : (row += 1) {
                win.writeCell(0, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                if (win.width > 1) {
                    win.writeCell(win.width - 1, row, .{ .char = .{ .grapheme = "\u{2502}", .width = 1 }, .style = border_style });
                }
            }
        }
    }

    pub fn textWidth(text: []const u8) u16 {
        var total: usize = 0;
        var it = vaxis.unicode.graphemeIterator(text);
        while (it.next()) |g| {
            total += vaxis.gwidth.gwidth(text[g.start .. g.start + g.len], .unicode);
        }
        return @intCast(@min(total, std.math.maxInt(u16)));
    }

    const BadgeMatch = struct { is_allow: bool, id: ?[]const u8 };

    pub fn looksLikeUuid(id: []const u8) bool {
        if (id.len != 36) return false;
        return id[8] == '-' and id[13] == '-' and id[18] == '-' and id[23] == '-';
    }

    pub fn policyBadgeForHost(dialog: *const NetworkDialog, host: []const u8) ?BadgeMatch {
        var allow = false;
        var allow_id: ?[]const u8 = null;
        var deny = false;
        var deny_id: ?[]const u8 = null;
        for (dialog.rules) |*rule| {
            if (!std.mem.eql(u8, rule.resource_type, "network")) continue;
            if (rule.status) |status| {
                if (!std.ascii.eqlIgnoreCase(status, "active")) continue;
            }
            if (policy.isImplicitFallbackDeny(rule)) continue;
            if (policy.classifyScope(rule) == .sandbox and !policy.ruleBelongsToSandbox(rule, dialog.sandbox_name)) continue;
            if (!policy.ruleMatchesHost(rule, host)) continue;
            if (std.ascii.eqlIgnoreCase(rule.decision, "deny")) {
                deny = true;
                if (deny_id == null) deny_id = rule.id;
            } else if (std.ascii.eqlIgnoreCase(rule.decision, "allow")) {
                allow = true;
                if (allow_id == null) allow_id = rule.id;
            }
        }
        if (deny) return .{ .is_allow = false, .id = deny_id };
        if (allow) return .{ .is_allow = true, .id = allow_id };
        return null;
    }

    pub fn tabFooter(section: Section) []const u8 {
        return switch (section) {
            .connections => "Tab \u{00B7} f filter \u{00B7} j/k \u{00B7} Space check \u{00B7} Shift+A all \u{00B7} a allow \u{00B7} b deny \u{00B7} m \u{00B7} Esc close",
            .rules => "Tab tab \u{00B7} j/k move \u{00B7} m manual \u{00B7} r remove \u{00B7} Esc close",
            .approvals => "Tab \u{00B7} j/k \u{00B7} Space check \u{00B7} Shift+A all \u{00B7} \u{2190}/\u{2192} \u{00B7} y/Enter approve \u{00B7} x dismiss \u{00B7} Esc close",
        };
    }

    pub fn activeRows(dialog: *const NetworkDialog) struct { total: usize, selected: usize } {
        return switch (dialog.section) {
            .connections => .{ .total = dialog.connectionCount(), .selected = dialog.selected_connection },
            .rules => .{ .total = dialog.rules.len, .selected = dialog.selected_rule },
            .approvals => .{ .total = dialog.approvals.count(), .selected = dialog.approvals.selectedIndex() },
        };
    }

    /// Draw the Network dialog into `win` with zero column overflow.
    /// @implements(NET-POL-001.I4#a3e5e0fb)
    /// @implements(NET-POL-001.I8#e9c74b12)
    /// @implements(NET-POL-001.I9#24810f6b)
    /// @implements(TUI-NAV-001.I7#ac3ac8ac)
    pub fn drawIntoWindow(self: *NetworkDialogRenderer, win: vaxis.Window, dialog: *NetworkDialog) Error!void {
        if (win.width == 0 or win.height == 0) return;
        _ = self.arena.reset(.retain_capacity);
        const arena = self.arena.allocator();
        const theme = tui.tokens.activeTheme();
        const bg = theme.surface_panel;
        const fg = theme.text_primary;

        win.fill(.{
            .char = .{ .grapheme = " ", .width = 1 },
            .style = .{ .fg = fg.toVaxis(), .bg = bg.toVaxis() },
        });
        const boundary = if (dialog.layer == .confirm) theme.border_danger else theme.border_dialog;
        drawBorder(win, boundary, bg);
        if (win.width < 6 or win.height < 4) return;

        const inner_x: u16 = 2;
        const inner_w: u16 = win.width - 4;
        if (inner_w == 0) return;
        if (dialog.layer == .confirm) {
            try self.drawConfirm(win, arena, dialog, inner_x, inner_w, bg);
            return;
        }
        if (dialog.layer == .sub_form) {
            try self.drawManualForm(win, arena, dialog, inner_x, inner_w, bg);
            return;
        }

        _ = drawCleanText(win, inner_x, 1, "Network Policy", inner_w, fg, bg, true);
        const has_footer = win.height >= 6;
        const has_status = win.height >= 7;
        const content_top: u16 = 3;
        const content_bottom: u16 = if (has_status) win.height - 3 else if (has_footer) win.height - 2 else win.height - 1;
        const content_rows: usize = if (content_bottom > content_top) content_bottom - content_top else 0;
        dialog.visible_rows = if (content_rows > 0) content_rows else 1;

        // Scroll indicator (and connection filter) right-aligned on header row.
        const active = activeRows(dialog);
        if (active.total > content_rows and content_rows > 0) {
            const start = scrollStart(active.selected, active.total, content_rows);
            const end = @min(start + content_rows, active.total);
            const scroll_text = if (dialog.section == .connections)
                std.fmt.allocPrint(arena, "{s} \u{00B7} {d}-{d} / {d}", .{ filterWord(dialog.filter), start + 1, end, active.total }) catch return error.OutOfMemory
            else
                std.fmt.allocPrint(arena, "{d}-{d} / {d}", .{ start + 1, end, active.total }) catch return error.OutOfMemory;
            const rw = textWidth(scroll_text);
            if (rw + 2 < inner_w) {
                _ = drawCleanText(win, inner_x + inner_w - rw, 1, scroll_text, rw, theme.text_secondary, bg, false);
            }
        }

        // Tabs row: `[ Connections (N) ]  Active Rules (N)  Approvals (N)`.
        var tab_col: u16 = inner_x;
        const conn_txt = if (dialog.section == .connections)
            std.fmt.allocPrint(arena, "[ Connections ({d}) ]", .{dialog.connectionCount()}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(arena, "Connections ({d})", .{dialog.connectionCount()}) catch return error.OutOfMemory;
        const rules_txt = if (dialog.section == .rules)
            std.fmt.allocPrint(arena, "[ Active Rules ({d}) ]", .{dialog.rules.len}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(arena, "Active Rules ({d})", .{dialog.rules.len}) catch return error.OutOfMemory;
        const apr_txt = if (dialog.section == .approvals)
            std.fmt.allocPrint(arena, "[ Approvals ({d}) ]", .{dialog.approvals.count()}) catch return error.OutOfMemory
        else
            std.fmt.allocPrint(arena, "Approvals ({d})", .{dialog.approvals.count()}) catch return error.OutOfMemory;
        const tabs = [_]struct { text: []const u8, active: bool }{
            .{ .text = conn_txt, .active = dialog.section == .connections },
            .{ .text = rules_txt, .active = dialog.section == .rules },
            .{ .text = apr_txt, .active = dialog.section == .approvals },
        };
        for (tabs, 0..) |tab, idx| {
            if (idx > 0) {
                if (tab_col < win.width) {
                    const written_gap = drawCleanText(win, tab_col, 2, "  ", inner_x + inner_w -| tab_col, theme.text_secondary, bg, false);
                    tab_col += @intCast(written_gap);
                }
            }
            if (tab_col >= win.width) break;
            const written_tab = drawCleanText(
                win,
                tab_col,
                2,
                tab.text,
                inner_x + inner_w -| tab_col,
                if (tab.active) theme.border_dialog else theme.text_secondary,
                bg,
                tab.active,
            );
            tab_col += @intCast(written_tab);
        }

        if (content_rows > 0 and content_top < content_bottom) {
            switch (dialog.section) {
                .connections => {
                    const total = dialog.connectionCount();
                    if (total == 0) {
                        if (dialog.loading.message()) |msg| {
                            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), msg }) catch return error.OutOfMemory;
                            _ = drawCleanText(win, inner_x, content_top, line, inner_w, theme.border_dialog, bg, true);
                        } else {
                            _ = drawCleanText(win, inner_x, content_top, "(no connections)", inner_w, theme.text_secondary, bg, false);
                        }
                    } else {
                        const start = scrollStart(dialog.selected_connection, total, content_rows);
                        const visible = @min(content_rows, total - start);
                        for (0..visible) |offset| {
                            const index = start + offset;
                            const entry = dialog.connectionAt(index).?;
                            const row: u16 = content_top + @as(u16, @intCast(offset));
                            const selected = index == dialog.selected_connection;
                            const checked = dialog.isHostChecked(entry.host);
                            // I9: resolve the active policy badge before choosing row colors.
                            const badge_match = policyBadgeForHost(dialog, entry.host);
                            const allowed = if (badge_match) |match| match.is_allow else entry.decision == .allow;
                            const row_fg = if (allowed) theme.success else theme.danger;
                            const row_bg = if (selected) theme.surface_selection else bg;
                            if (selected) {
                                var paint_x: u16 = 1;
                                while (paint_x + 1 < win.width) : (paint_x += 1) {
                                    win.writeCell(paint_x, row, .{
                                        .char = .{ .grapheme = " ", .width = 1 },
                                        .style = .{ .bg = row_bg.toVaxis() },
                                    });
                                }
                            }
                            var used: usize = drawCleanText(
                                win,
                                inner_x,
                                row,
                                if (selected) "> " else "  ",
                                inner_w,
                                row_fg,
                                row_bg,
                                selected,
                            );
                            if (used < inner_w) {
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    if (checked) "[x] " else "[ ] ",
                                    inner_w - @as(u16, @intCast(used)),
                                    if (checked) theme.success else theme.text_secondary,
                                    row_bg,
                                    checked,
                                );
                            }
                            if (used < inner_w) {
                                const clean_host = try cleanField(arena, entry.host);
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    clean_host,
                                    inner_w - @as(u16, @intCast(used)),
                                    row_fg,
                                    row_bg,
                                    selected,
                                );
                            }
                            if (used < inner_w) {
                                const historical_blocked = entry.decision == .deny;
                                const count_fg = if (allowed and !historical_blocked) theme.success else theme.danger;
                                const count_text = if (historical_blocked)
                                    std.fmt.allocPrint(arena, " (blocked x{d})", .{entry.count}) catch return error.OutOfMemory
                                else
                                    std.fmt.allocPrint(arena, " allowed x{d}", .{entry.count}) catch return error.OutOfMemory;
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    count_text,
                                    inner_w - @as(u16, @intCast(used)),
                                    count_fg,
                                    row_bg,
                                    selected,
                                );
                            }
                            if (badge_match) |match| {
                                const badge = if (match.is_allow) "[ALLOWED]" else "[DENIED]";
                                const badge_fg = if (match.is_allow) theme.success else theme.danger;
                                if (used < inner_w) {
                                    used += drawCleanText(
                                        win,
                                        inner_x + @as(u16, @intCast(used)),
                                        row,
                                        " ",
                                        inner_w - @as(u16, @intCast(used)),
                                        row_fg,
                                        row_bg,
                                        false,
                                    );
                                }
                                if (used < inner_w) {
                                    const badge_used = drawCleanText(win, inner_x + @as(u16, @intCast(used)), row, badge, inner_w - @as(u16, @intCast(used)), badge_fg, row_bg, selected);
                                    if (match.id) |rule_id| {
                                        if (rule_id.len > 0 and !looksLikeUuid(rule_id)) {
                                            const clean_rule_id = try cleanField(arena, rule_id);
                                            const id_suffix = std.fmt.allocPrint(arena, " ({s})", .{clean_rule_id}) catch return error.OutOfMemory;
                                            const suffix_col = inner_x + @as(u16, @intCast(used + badge_used));
                                            if (suffix_col < win.width) {
                                                _ = drawCleanText(win, suffix_col, row, id_suffix, inner_x + inner_w -| suffix_col, theme.text_secondary, row_bg, false);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                .rules => {
                    if (dialog.rules.len == 0) {
                        if (dialog.loading.message()) |msg| {
                            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), msg }) catch return error.OutOfMemory;
                            _ = drawCleanText(win, inner_x, content_top, line, inner_w, theme.border_dialog, bg, true);
                        } else {
                            _ = drawCleanText(win, inner_x, content_top, "(no rules)", inner_w, theme.text_secondary, bg, false);
                        }
                    } else {
                        const start = scrollStart(dialog.selected_rule, dialog.rules.len, content_rows);
                        const visible = @min(content_rows, dialog.rules.len - start);
                        for (0..visible) |offset| {
                            const index = start + offset;
                            const rule = &dialog.rules[index];
                            const row: u16 = content_top + @as(u16, @intCast(offset));
                            const selected = index == dialog.selected_rule;
                            const scope = policy.classifyScope(rule);
                            const clean_type = try cleanField(arena, rule.resource_type);
                            const clean_resource = try resourceSummary(arena, rule.resources);
                            var shadowed = false;
                            if (scope == .sandbox and
                                std.ascii.eqlIgnoreCase(rule.decision, "allow") and
                                std.mem.eql(u8, rule.resource_type, "network"))
                            {
                                for (rule.resources) |resource| {
                                    if (policy.isShadowedByOuterDeny(dialog.rules, resource)) {
                                        shadowed = true;
                                        break;
                                    }
                                }
                            }
                            const decision_txt = if (std.ascii.eqlIgnoreCase(rule.decision, "deny")) "DENY" else "ALLOW";
                            const line = std.fmt.allocPrint(
                                arena,
                                "{s}[{s}] {s}  {s}  {s}{s}",
                                .{
                                    if (selected) "> " else "  ",
                                    scopeWord(scope),
                                    decision_txt,
                                    clean_type,
                                    clean_resource,
                                    if (shadowed) " [!] shadowed" else "",
                                },
                            ) catch return error.OutOfMemory;
                            const row_fg = if (shadowed)
                                theme.warning
                            else if (scope == .sandbox)
                                fg
                            else
                                theme.text_secondary;
                            const row_bg = if (selected) theme.surface_selection else bg;
                            if (selected) {
                                var paint_x: u16 = 1;
                                while (paint_x + 1 < win.width) : (paint_x += 1) {
                                    win.writeCell(paint_x, row, .{
                                        .char = .{ .grapheme = " ", .width = 1 },
                                        .style = .{ .bg = row_bg.toVaxis() },
                                    });
                                }
                            }
                            _ = drawCleanText(win, inner_x, row, line, inner_w, row_fg, row_bg, selected);
                        }
                    }
                },
                .approvals => {
                    if (dialog.approvals.count() == 0) {
                        if (dialog.loading.message()) |msg| {
                            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), msg }) catch return error.OutOfMemory;
                            _ = drawCleanText(win, inner_x, content_top, line, inner_w, theme.border_dialog, bg, true);
                        } else {
                            _ = drawCleanText(win, inner_x, content_top, "(no open approvals)", inner_w, theme.text_secondary, bg, false);
                        }
                    } else {
                        const total = dialog.approvals.count();
                        const start = scrollStart(dialog.approvals.selectedIndex(), total, content_rows);
                        const visible = @min(content_rows, total - start);
                        for (0..visible) |offset| {
                            const index = start + offset;
                            const item = dialog.approvals.itemAt(index).?;
                            const row: u16 = content_top + @as(u16, @intCast(offset));
                            const selected = index == dialog.approvals.selectedIndex();
                            const checked = dialog.approvals.isChecked(item.id());
                            const row_bg = if (selected) theme.surface_selection else bg;
                            if (selected) {
                                var paint_x: u16 = 1;
                                while (paint_x + 1 < win.width) : (paint_x += 1) {
                                    win.writeCell(paint_x, row, .{
                                        .char = .{ .grapheme = " ", .width = 1 },
                                        .style = .{ .bg = row_bg.toVaxis() },
                                    });
                                }
                            }
                            var used: usize = drawCleanText(
                                win,
                                inner_x,
                                row,
                                if (selected) "> " else "  ",
                                inner_w,
                                if (selected) fg else theme.warning,
                                row_bg,
                                selected,
                            );
                            if (used < inner_w) {
                                used += drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    if (checked) "[x] " else "[ ] ",
                                    inner_w - @as(u16, @intCast(used)),
                                    if (checked) theme.success else theme.text_secondary,
                                    row_bg,
                                    checked,
                                );
                            }
                            if (used < inner_w) {
                                const clean_title = try cleanField(arena, item.title());
                                const grant_count = approvals.grantOptionCount(&item.request);
                                const suffix = if (grant_count > 0) blk: {
                                    const option = approvals.nthGrantOption(&item.request, item.selected_grant % grant_count).?;
                                    const clean_label = try cleanField(arena, option.label);
                                    break :blk std.fmt.allocPrint(arena, " [{s}]{s}", .{
                                        clean_label,
                                        if (grant_count > 1) blk2: {
                                            break :blk2 std.fmt.allocPrint(arena, " ({d}/{d})", .{ (item.selected_grant % grant_count) + 1, grant_count }) catch return error.OutOfMemory;
                                        } else "",
                                    }) catch return error.OutOfMemory;
                                } else " [no grant option]";
                                const line = std.fmt.allocPrint(arena, "{s}{s}", .{ clean_title, suffix }) catch return error.OutOfMemory;
                                _ = drawCleanText(
                                    win,
                                    inner_x + @as(u16, @intCast(used)),
                                    row,
                                    line,
                                    inner_w - @as(u16, @intCast(used)),
                                    if (selected) fg else theme.warning,
                                    row_bg,
                                    selected,
                                );
                            }
                        }
                    }
                },
            }
        }

        if (has_status) {
            const status_row: u16 = win.height - 3;
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, status_row, line, inner_w, theme.border_dialog, bg, true);
            } else if (dialog.inlineError()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.danger, bg, true);
            } else if (dialog.notice()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.warning, bg, false);
            } else if (dialog.success()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, status_row, clean, inner_w, theme.success, bg, true);
            }
        }
        if (has_footer) {
            const footer_row: u16 = win.height - 2;
            if (!has_status and dialog.loading.message() != null) {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), dialog.loading.message().? }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, footer_row, line, inner_w, theme.border_dialog, bg, true);
            } else {
                const footer_text = if (dialog.loading.isActive()) "Processing... \u{00B7} Esc close" else tabFooter(dialog.section);
                _ = drawCleanText(win, inner_x, footer_row, footer_text, inner_w, theme.text_secondary, bg, false);
            }
        }
    }

    pub fn drawManualForm(
        self: *NetworkDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const NetworkDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        const fg = theme.text_primary;
        _ = drawCleanText(win, inner_x, 1, "Manual Host Policy", inner_w, fg, bg, true);
        if (win.height <= 4) return;
        const allow_box = if (dialog.manual_mode == .allow) "[x]" else "[ ]";
        const deny_box = if (dialog.manual_mode == .deny) "[x]" else "[ ]";
        const mode_line = std.fmt.allocPrint(arena, "{s} Allow   {s} Deny", .{ allow_box, deny_box }) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 2, mode_line, inner_w, theme.border_dialog, bg, true);
        const clean_input = try cleanField(arena, dialog.manual_buf[0..dialog.manual_len]);
        const host_line = std.fmt.allocPrint(arena, "Host: {s}", .{clean_input}) catch return error.OutOfMemory;
        _ = drawCleanText(win, inner_x, 3, host_line, inner_w, fg, bg, false);
        if (win.height >= 7) {
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, win.height - 3, line, inner_w, theme.border_dialog, bg, true);
            } else if (dialog.inlineError()) |text| {
                const clean = try cleanField(arena, text);
                _ = drawCleanText(win, inner_x, 4, clean, inner_w, theme.danger, bg, true);
            }
            const footer_text = if (dialog.loading.isActive()) "Processing...  Esc cancel" else "Tab allow/deny  Enter submit  Esc cancel";
            _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, theme.text_secondary, bg, false);
        } else if (win.height >= 6 and dialog.loading.message() != null) {
            const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), dialog.loading.message().? }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, win.height - 2, line, inner_w, theme.border_dialog, bg, true);
        }
    }

    pub fn drawConfirm(
        self: *NetworkDialogRenderer,
        win: vaxis.Window,
        arena: std.mem.Allocator,
        dialog: *const NetworkDialog,
        inner_x: u16,
        inner_w: u16,
        bg: tui.tokens.Rgb,
    ) Error!void {
        _ = self;
        const theme = tui.tokens.activeTheme();
        _ = drawCleanText(win, inner_x, 1, "Confirm Network Policy Change", inner_w, theme.danger, bg, true);
        if (win.height <= 4) return;
        var row: u16 = 2;
        const kind = dialog.pending_kind orelse .conflict;
        if (kind == .remove_rule) {
            const rule = dialog.pending_rule;
            const clean_id = if (rule) |r| try cleanField(arena, r.id orelse "-") else "-";
            const clean_resource = if (rule) |r| try resourceSummary(arena, r.resources) else "-";
            const line = std.fmt.allocPrint(arena, "Remove sandbox network rule {s} ({s})?", .{ clean_id, clean_resource }) catch return error.OutOfMemory;
            _ = drawCleanText(win, inner_x, row, line, inner_w, theme.text_primary, bg, false);
            row += 1;
        } else {
            const clean_host = try cleanField(arena, dialog.pending_host orelse "");
            const verb = if (dialog.pending_decision == .allow) "allow" else "deny";
            if (dialog.pending_conflict_message) |message| {
                const clean_message = try cleanField(arena, message);
                const prefix = std.fmt.allocPrint(arena, "Conflict: {s}", .{clean_message}) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, row, prefix, inner_w, theme.danger, bg, true);
                row += 1;
            }
            if (dialog.pending_fallback_resource) {
                const line = std.fmt.allocPrint(arena, "Remove opposite sandbox rule by resource {s} and {s} it?", .{ clean_host, verb }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, row, line, inner_w, theme.text_primary, bg, false);
                row += 1;
            } else {
                const line = std.fmt.allocPrint(arena, "Remove {d} opposite sandbox rule(s) and {s} {s}?", .{ dialog.pending_opposite.items.len, verb, clean_host }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, row, line, inner_w, theme.text_primary, bg, false);
                row += 1;
                for (dialog.pending_opposite.items) |rule| {
                    if (row + 1 >= win.height - 1) break;
                    const clean_id = try cleanField(arena, rule.id orelse "-");
                    const clean_resource = try resourceSummary(arena, rule.resources);
                    const rline = std.fmt.allocPrint(arena, "  - {s} [{s}] {s}", .{
                        clean_id,
                        if (std.mem.eql(u8, rule.decision, "deny")) "deny" else "allow",
                        clean_resource,
                    }) catch return error.OutOfMemory;
                    _ = drawCleanText(win, inner_x, row, rline, inner_w, theme.danger, bg, false);
                    row += 1;
                }
            }
        }
        if (win.height >= 7) {
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, win.height - 3, line, inner_w, theme.border_dialog, bg, true);
            }
            const footer_text = if (dialog.loading.isActive()) "Processing...  Esc cancel" else "Enter/y confirm   Esc/n cancel";
            const footer_fg = if (dialog.loading.isActive()) theme.text_secondary else theme.danger;
            _ = drawCleanText(win, inner_x, win.height - 2, footer_text, inner_w, footer_fg, bg, !dialog.loading.isActive());
        } else if (win.height >= 6) {
            if (dialog.loading.message()) |text| {
                const line = std.fmt.allocPrint(arena, "{s} {s}", .{ dialog.loading.glyph(), text }) catch return error.OutOfMemory;
                _ = drawCleanText(win, inner_x, win.height - 2, line, inner_w, theme.border_dialog, bg, true);
            } else {
                _ = drawCleanText(win, inner_x, win.height - 2, "Enter/y confirm   Esc/n cancel", inner_w, theme.danger, bg, true);
            }
        }
    }
};

// ---------------------------------------------------------------------------
// Live session DialogProvider wiring (NET-IN-001, NET-POL-001)
// ---------------------------------------------------------------------------

pub fn ensureNotEmpty(text: []const u8, fallback: []const u8) []const u8 {
    return if (text.len > 0) text else fallback;
}
