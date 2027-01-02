const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");
const tui = @import("tui");
const vaxis = @import("vaxis");
const policy = @import("policy.zig");
const approvals = @import("approvals.zig");
const notifications = @import("notifications.zig");
const notifs_dialog = @import("notifs_dialog.zig");
const state_mod = @import("network_dialog_state.zig");
const render_mod = @import("network_dialog_renderer.zig");
const session_mod = @import("network_dialog_session.zig");
const support = @import("network_dialog_test_support.zig");
const Section = state_mod.Section;
const Layer = state_mod.Layer;
const Key = state_mod.Key;
const NetworkDialog = state_mod.NetworkDialog;
const NetworkDialogRenderer = render_mod.NetworkDialogRenderer;
const SessionDialogs = session_mod.SessionDialogs;
const rootWindow = support.rootWindow;
const gatherScreen = support.gatherScreen;
const screenRowContaining = support.screenRowContaining;
const screenRowText = support.screenRowText;
const screenRowHasStyledAscii = support.screenRowHasStyledAscii;
const TestPort = support.TestPort;
const DummyOscWriter = support.DummyOscWriter;

test "NET-POL-001.I9 S5 Connections renders allowed host green with red historical blocked count and green ALLOWED badge" {
    // @test(NET-POL-001.I9#24810f6b)
    // @test(NET-POL-001.S5#b9c360ba)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}," ++
        "{\"host\":\"blocked.evil:443\",\"count\":3,\"reason\":\"denied\"}]}";
    const ls_json =
        "{\"rules\":[" ++
        "{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"deny-evil\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"blocked.evil:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expect(dialog.visible_rows > 1);

    var api_row: ?u16 = null;
    var evil_row: ?u16 = null;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        const line = try screenRowText(allocator, &screen, row);
        defer allocator.free(line);
        if (std.mem.indexOf(u8, line, "api.github.com:443") != null) api_row = row;
        if (std.mem.indexOf(u8, line, "blocked.evil:443") != null) evil_row = row;
    }
    const api = api_row orelse return error.TestUnexpectedResult;
    const evil = evil_row orelse return error.TestUnexpectedResult;
    const api_line = try screenRowText(allocator, &screen, api);
    defer allocator.free(api_line);
    try std.testing.expect(std.mem.indexOf(u8, api_line, "api.github.com:443 (blocked x2) [ALLOWED]") != null);
    try std.testing.expect(screenRowHasStyledAscii(&screen, api, "api.github.com:443", tui.tokens.dark_theme.success));
    try std.testing.expect(screenRowHasStyledAscii(&screen, api, "(blocked x2)", tui.tokens.dark_theme.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, api, "[ALLOWED]", tui.tokens.dark_theme.success));

    const evil_line = try screenRowText(allocator, &screen, evil);
    defer allocator.free(evil_line);
    try std.testing.expect(std.mem.indexOf(u8, evil_line, "blocked.evil:443 (blocked x3) [DENIED]") != null);
    try std.testing.expect(screenRowHasStyledAscii(&screen, evil, "blocked.evil:443", tui.tokens.dark_theme.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, evil, "(blocked x3)", tui.tokens.dark_theme.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, evil, "[DENIED]", tui.tokens.dark_theme.danger));

    // Exact per-cell colors: the host URL cells are green, count red, badge green.
    var host_col: u16 = 0;
    while (host_col < screen.width) : (host_col += 1) {
        const cell = screen.readCell(host_col, api).?;
        if (cell.char.grapheme.len == 1 and cell.char.grapheme[0] == 'a') break;
    }
    try std.testing.expect(host_col < screen.width);
    try std.testing.expectEqual(tui.tokens.dark_theme.success.toVaxis(), screen.readCell(host_col, api).?.style.fg);
    var count_col: u16 = 0;
    while (count_col < screen.width) : (count_col += 1) {
        const cell = screen.readCell(count_col, api).?;
        if (cell.char.grapheme.len == 1 and cell.char.grapheme[0] == '(') break;
    }
    try std.testing.expect(count_col < screen.width);
    try std.testing.expectEqual(tui.tokens.dark_theme.danger.toVaxis(), screen.readCell(count_col, api).?.style.fg);
}

test "NET-POL-001.I9 outer deny shadows sandbox allow and renders host, blocked count, and DENIED in danger red" {
    // @test(NET-POL-001.I9#24810f6b)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}]}";
    const scope_values = [_][]const u8{ "global", "org:platform", "kit:base" };
    for (scope_values) |scope| {
        const ls_json = try std.fmt.allocPrint(
            allocator,
            "{{\"rules\":[" ++
                "{{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{{\"created_via\":\"added\"}}}}," ++
                "{{\"id\":\"deny-outer\",\"scope\":\"{s}\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"api.github.com\"],\"editable\":false,\"status\":\"active\"}}]}}",
            .{scope},
        );
        defer allocator.free(ls_json);
        var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
            .policy_log_json = log_json,
            .policy_ls_json = ls_json,
            .approvals_json = "[]",
        });
        var dialog = try NetworkDialog.init(allocator, "claude-demo");
        defer dialog.deinit();
        try dialog.refreshFromBackend(fake.asBackend());
        var renderer = NetworkDialogRenderer.init(allocator);
        defer renderer.deinit();
        var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
        defer screen.deinit(allocator);
        try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        const row = (try screenRowContaining(allocator, &screen, "api.github.com:443")) orelse return error.TestUnexpectedResult;
        const line = try screenRowText(allocator, &screen, row);
        defer allocator.free(line);
        try std.testing.expect(std.mem.indexOf(u8, line, "api.github.com:443") != null);
        try std.testing.expect(std.mem.indexOf(u8, line, "(blocked x2)") != null);
        try std.testing.expect(std.mem.indexOf(u8, line, "[DENIED]") != null);
        try std.testing.expect(std.mem.indexOf(u8, line, "[ALLOWED]") == null);
        try std.testing.expect(screenRowHasStyledAscii(&screen, row, "api.github.com:443", tui.tokens.dark_theme.danger));
        try std.testing.expect(screenRowHasStyledAscii(&screen, row, "(blocked x2)", tui.tokens.dark_theme.danger));
        try std.testing.expect(screenRowHasStyledAscii(&screen, row, "[DENIED]", tui.tokens.dark_theme.danger));
        try std.testing.expect(!screenRowHasStyledAscii(&screen, row, "api.github.com:443", tui.tokens.dark_theme.success));
        try std.testing.expect(!screenRowHasStyledAscii(&screen, row, "[DENIED]", tui.tokens.dark_theme.success));
    }
}

test "NET-POL-001.I8 TUI-NAV-001.I7 NetworkDialog rendered scroll window advances on PageDown/PageUp using computed visible_rows" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var log_buf: std.ArrayList(u8) = .empty;
    defer log_buf.deinit(allocator);
    try log_buf.appendSlice(allocator, "{\"updated_at\":null,\"allowed\":[],\"blocked\":[");
    for (0..12) |i| {
        if (i > 0) try log_buf.append(allocator, ',');
        const entry = try std.fmt.allocPrint(allocator, "{{\"host\":\"host{d}.example.com\",\"count\":1,\"reason\":\"denied\"}}", .{i});
        defer allocator.free(entry);
        try log_buf.appendSlice(allocator, entry);
    }
    try log_buf.appendSlice(allocator, "]}");
    var ls_buf: std.ArrayList(u8) = .empty;
    defer ls_buf.deinit(allocator);
    try ls_buf.appendSlice(allocator, "{\"rules\":[");
    for (0..12) |i| {
        if (i > 0) try ls_buf.append(allocator, ',');
        const rule = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"rule-{d}\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"rule{d}.example.com\"],\"editable\":true,\"status\":\"active\"}}",
            .{ i, i },
        );
        defer allocator.free(rule);
        try ls_buf.appendSlice(allocator, rule);
    }
    try ls_buf.appendSlice(allocator, "]}");
    var apr_buf: std.ArrayList(u8) = .empty;
    defer apr_buf.deinit(allocator);
    try apr_buf.appendSlice(allocator, "[");
    for (0..12) |i| {
        if (i > 0) try apr_buf.append(allocator, ',');
        const apr = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"apr-{d}\",\"title\":\"Request {d}\",\"sandbox_name\":\"claude-demo\",\"options\":[{{\"id\":\"allow-{d}\",\"label\":\"Allow\"}},{{\"id\":\"dismiss-{d}\",\"label\":\"Dismiss\"}}]}}",
            .{ i, i, i, i },
        );
        defer allocator.free(apr);
        try apr_buf.appendSlice(allocator, apr);
    }
    try apr_buf.appendSlice(allocator, "]");
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_buf.items,
        .policy_ls_json = ls_buf.items,
        .approvals_json = apr_buf.items,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try std.testing.expectEqual(notifs_dialog.Key.page_up, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try std.testing.expectEqual(notifs_dialog.Key.page_down, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_down }).?);

    // Connections: select row 1, then a page jump uses renderer-computed visible_rows.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_connection);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 6), dialog.visible_rows);
    {
        const before = try gatherScreen(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "host0.example.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "host6.example.com") == null);
    }
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_connection);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const after = try gatherScreen(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "host0.example.com") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "host6.example.com") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_connection);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try gatherScreen(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "host0.example.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, back, "host6.example.com") == null);
    }

    // Active Rules.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_rule);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 6), dialog.visible_rows);
    {
        const before = try gatherScreen(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "rule0.example.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "rule6.example.com") == null);
    }
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_rule);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const after = try gatherScreen(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "rule0.example.com") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "rule6.example.com") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_rule);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try gatherScreen(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "rule0.example.com") != null);
    }

    // Approvals.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.selectedIndex());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(@as(usize, 6), dialog.visible_rows);
    {
        const before = try gatherScreen(allocator, &screen);
        defer allocator.free(before);
        try std.testing.expect(std.mem.indexOf(u8, before, "Request 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, before, "Request 6") == null);
    }
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.approvals.selectedIndex());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const after = try gatherScreen(allocator, &screen);
        defer allocator.free(after);
        try std.testing.expect(std.mem.indexOf(u8, after, "Request 0") == null);
        try std.testing.expect(std.mem.indexOf(u8, after, "Request 6") != null);
    }
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.selectedIndex());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    {
        const back = try gatherScreen(allocator, &screen);
        defer allocator.free(back);
        try std.testing.expect(std.mem.indexOf(u8, back, "Request 0") != null);
    }
}

test "NET-POL-001.I8 TUI-NAV-001.I7 NetworkDialog PageUp/PageDown across Connections, Active Rules, and Approvals with authz" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    var log_buf: std.ArrayList(u8) = .empty;
    defer log_buf.deinit(allocator);
    try log_buf.appendSlice(allocator, "{\"updated_at\":null,\"allowed\":[],\"blocked\":[");
    for (0..9) |i| {
        if (i > 0) try log_buf.append(allocator, ',');
        const entry = try std.fmt.allocPrint(allocator, "{{\"host\":\"host{d}.example.com\",\"count\":1,\"reason\":\"denied\"}}", .{i});
        defer allocator.free(entry);
        try log_buf.appendSlice(allocator, entry);
    }
    try log_buf.appendSlice(allocator, "]}");
    var ls_buf: std.ArrayList(u8) = .empty;
    defer ls_buf.deinit(allocator);
    try ls_buf.appendSlice(allocator, "{\"rules\":[");
    for (0..9) |i| {
        if (i > 0) try ls_buf.append(allocator, ',');
        const rule = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"rule-{d}\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"rule{d}.example.com\"],\"editable\":true,\"status\":\"active\"}}",
            .{ i, i },
        );
        defer allocator.free(rule);
        try ls_buf.appendSlice(allocator, rule);
    }
    try ls_buf.appendSlice(allocator, "]}");
    var apr_buf: std.ArrayList(u8) = .empty;
    defer apr_buf.deinit(allocator);
    try apr_buf.appendSlice(allocator, "[");
    for (0..9) |i| {
        if (i > 0) try apr_buf.append(allocator, ',');
        const apr = try std.fmt.allocPrint(
            allocator,
            "{{\"id\":\"apr-{d}\",\"title\":\"Request {d}\",\"sandbox_name\":\"claude-demo\",\"options\":[{{\"id\":\"allow-{d}\",\"label\":\"Allow\"}},{{\"id\":\"dismiss-{d}\",\"label\":\"Dismiss\"}}]}}",
            .{ i, i, i, i },
        );
        defer allocator.free(apr);
        try apr_buf.appendSlice(allocator, apr);
    }
    try apr_buf.appendSlice(allocator, "]");
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_buf.items,
        .policy_ls_json = ls_buf.items,
        .approvals_json = apr_buf.items,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    dialog.visible_rows = 4; // page size = 3

    try std.testing.expectEqual(Key.page_down, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.page_down }).?);
    try std.testing.expectEqual(Key.page_up, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try std.testing.expectEqual(notifs_dialog.Key.page_up, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_up }).?);
    try std.testing.expectEqual(notifs_dialog.Key.page_down, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.page_down }).?);

    // Connections page movement clamps at bounds and rejects non-host origins.
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected_connection);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_connection);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 8), dialog.selected_connection);
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 5), dialog.selected_connection);
    try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(.page_down, .daemon_event, sx));
    try std.testing.expectEqual(@as(usize, 5), dialog.selected_connection);

    // Active Rules tab.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected_rule);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.selected_rule);
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.selected_rule);

    // Approvals tab.
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.approvals.selectedIndex());
    try dialog.handleKey(.page_down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 6), dialog.approvals.selectedIndex());
    try dialog.handleKey(.page_up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.approvals.selectedIndex());
}

test "NET-POL-001.I9 TUI-NAV-001.I7 NetworkDialog renders active light theme surfaces, borders, selection, and row colors" {
    // @test(NET-POL-001.I9#24810f6b)
    // @test(TUI-NAV-001.I7#ac3ac8ac)
    const allocator = std.testing.allocator;
    const previous = tui.tokens.activeTheme();
    defer tui.tokens.setActiveTheme(previous);
    tui.tokens.setActiveTheme(tui.tokens.light_theme);
    const light = tui.tokens.light_theme;
    const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}]}";
    const ls_json = "{\"rules\":[{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\"}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.border_dialog.toVaxis(), screen.readCell(0, 0).?.style.fg);
    try std.testing.expectEqual(light.surface_panel.toVaxis(), screen.readCell(1, 1).?.style.bg);
    // Selected connection row uses the active selection surface.
    const selected_cell = screen.readCell(2, 3).?;
    try std.testing.expectEqual(light.surface_selection.toVaxis(), selected_cell.style.bg);
    try std.testing.expect(screenRowHasStyledAscii(&screen, 3, "api.github.com:443", light.success));
    try std.testing.expect(screenRowHasStyledAscii(&screen, 3, "(blocked x2)", light.danger));
    try std.testing.expect(screenRowHasStyledAscii(&screen, 3, "[ALLOWED]", light.success));

    // Confirm modal uses the active danger border token.
    dialog.layer = .confirm;
    dialog.pending_kind = .conflict;
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(light.border_danger.toVaxis(), screen.readCell(0, 0).?.style.fg);
}

test "NET-POL-001.I9 renderer I9 path passes checkAllAllocationFailures without leaks" {
    // @test(NET-POL-001.I9#24810f6b)
    const Impl = struct {
        const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.github.com:443\",\"count\":2,\"reason\":\"denied\"}]}";
        const ls_json = "{\"rules\":[{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.github.com:443\"],\"editable\":true,\"status\":\"active\"}]}";
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
                .policy_log_json = log_json,
                .policy_ls_json = ls_json,
                .approvals_json = "[]",
            });
            var dialog = try NetworkDialog.init(allocator, "claude-demo");
            defer dialog.deinit();
            try dialog.refreshFromBackend(fake.asBackend());
            try dialog.handleKey(.page_down, .host_user_key, fake.asBackend());
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var renderer = NetworkDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-POL-001.I8 TUI-NAV-001.I8 NetworkDialog Shift+Tab reverse-cycles tabs and manual mode with authz" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();

    try std.testing.expectEqual(Key.shift_tab, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try std.testing.expectEqual(notifs_dialog.Key.shift_tab, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }).?);
    try std.testing.expectEqual(Key.tab, SessionDialogs.mapKey(.{ .codepoint = vaxis.Key.tab }).?);
    try std.testing.expectEqual(notifs_dialog.Key.tab, SessionDialogs.mapNotifsKey(.{ .codepoint = vaxis.Key.tab }).?);

    try std.testing.expectEqual(Section.connections, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.connections, dialog.section);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.connections, dialog.section);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    try std.testing.expectEqual(sandbox.backend.Decision.allow, dialog.manual_mode);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);
    try dialog.handleKey(.shift_tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.allow, dialog.manual_mode);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);

    try std.testing.expectError(
        error.ExplicitHostUserActionRequired,
        dialog.handleKey(.shift_tab, .daemon_event, sx),
    );
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);
}

test "SessionDialogs live-syncs open approvals and network dialogs from worker updates" {
    // @test(NET-APR-002.I1#4f017c96)
    // @test(NET-APR-002.I3#099f05f2)
    const allocator = std.testing.allocator;
    const one_approval =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow-1\",\"label\":\"Allow\"},{\"id\":\"dismiss-1\",\"label\":\"Dismiss\"}]}]";
    const two_approvals =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow-1\",\"label\":\"Allow\"},{\"id\":\"dismiss-1\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow-2\",\"label\":\"Allow\"},{\"id\":\"dismiss-2\",\"label\":\"Dismiss\"}]}]";
    const initial_log =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"old.example.com\",\"count\":1,\"reason\":\"denied\"}]}";
    const refreshed_log =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"old.example.com\",\"count\":1,\"reason\":\"denied\"},{\"host\":\"live.example.com:443\",\"count\":2,\"reason\":\"denied\"}]}";

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = initial_log,
        .approvals_json = one_approval,
        .events_json = "",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        const summary = worker.summary();
        if (summary.initialized and summary.resync_generation > 0) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }

    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    const open_fn = provider.vtable.open.?;
    const close_fn = provider.vtable.close.?;
    const tick_fn = provider.vtable.tick.?;

    // Open Approvals & Notifs, then change worker snapshot externally and tick.
    open_fn(provider.ctx, &host, .approvals);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.count());
    fake.fixtures.approvals_json = two_approvals;
    try worker.runFullResyncNow(.reconnect);
    tick_fn(provider.ctx, &host);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.count());
    try std.testing.expectEqualStrings("apr-2", controller.notifs.?.approvals.itemAt(1).?.id());
    close_fn(provider.ctx, .approvals);

    // Open Network and verify live approval + connection log updates.
    open_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.approvals.count());
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.connectionCount());
    fake.fixtures.policy_log_json = refreshed_log;
    fake.fixtures.approvals_json = one_approval;
    try worker.runFullResyncNow(.reconnect);
    tick_fn(provider.ctx, &host);
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.approvals.count());
    try std.testing.expectEqualStrings("apr-1", controller.network.?.approvals.itemAt(0).?.id());
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
}

test "SessionDialogs live blocked events update an open Network dialog connection list" {
    // @test(NET-APR-002.I2#ba7a5fd9)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"old.example.com\",\"count\":1,\"reason\":\"denied\"}]}",
        .approvals_json = "[]",
    });
    const sx = fake.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-demo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    provider.vtable.open.?(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.connectionCount());

    var ev = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("fresh.example.com:443"),
        .message = @constCast("No matching allow rule"),
        .seq = 1,
        .count = 2,
    };
    provider.vtable.event.?(provider.ctx, &host, &ev);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
    var fresh: ?*const sandbox.backend.NetworkLogEntry = null;
    for (controller.network.?.connections) |*entry| {
        if (std.mem.eql(u8, entry.host, "fresh.example.com:443")) fresh = entry;
    }
    try std.testing.expect(fresh != null);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, fresh.?.decision);
    try std.testing.expectEqual(@as(u64, 2), fresh.?.count);

    ev.count = 2;
    provider.vtable.event.?(provider.ctx, &host, &ev);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
    for (controller.network.?.connections) |*entry| {
        if (std.mem.eql(u8, entry.host, "fresh.example.com:443")) fresh = entry;
    }
    try std.testing.expectEqual(@as(u64, 3), fresh.?.count);
}

test "REVIEW-BUG network live blocked event duplicates host:port connection entry" {
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"registry.npmjs.org\",\"count\":3}]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.loadFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), dialog.connectionCount());
    try dialog.applyLiveBlockedEvent("registry.npmjs.org:443", 4, null);
    try std.testing.expectEqual(@as(usize, 1), dialog.connectionCount());
}
