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
const ConnectionFilter = state_mod.ConnectionFilter;
const Layer = state_mod.Layer;
const Key = state_mod.Key;
const NetworkDialog = state_mod.NetworkDialog;
const NetworkDialogRenderer = render_mod.NetworkDialogRenderer;
const readFixture = support.readFixture;
const rootWindow = support.rootWindow;
const gatherScreen = support.gatherScreen;
const screenRowText = support.screenRowText;
const screenRowHasStyledAscii = support.screenRowHasStyledAscii;
const expectCellSafe = support.expectCellSafe;

test "NET-POL-001.I7 NetworkDialog entry refresh loads policy ls, log and approvals" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I6#0650faca)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(ls_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_log.json");
    defer allocator.free(log_json);
    const apr_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(apr_json);

    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = log_json,
        .approvals_json = apr_json,
    });
    var dialog = try NetworkDialog.init(allocator, "opencode-capsilo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);
    try std.testing.expectEqual(@as(usize, 6), dialog.connections.len);
    try std.testing.expectEqual(@as(usize, 6), dialog.rules.len);
    try std.testing.expectEqual(@as(usize, 6), dialog.connectionCount());
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls + fake.rule_removals);
    try std.testing.expectEqual(Layer.root, dialog.layer);
}

test "NET-POL-001.I8 NetworkDialog Tab/filter/navigation and scope rules" {
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(Section.connections, dialog.section);
    try std.testing.expectEqual(@as(usize, 3), dialog.connectionCount());
    try std.testing.expectEqualStrings("api.example.com", dialog.selectedConnection().?.host);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.blocked, dialog.filter);
    try std.testing.expectEqual(@as(usize, 2), dialog.connectionCount());
    try std.testing.expectEqualStrings("registry.npmjs.org", dialog.selectedConnection().?.host);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_connection);
    try std.testing.expectEqualStrings("ads.example.com", dialog.selectedConnection().?.host);
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.allowed, dialog.filter);
    try std.testing.expectEqual(@as(usize, 1), dialog.connectionCount());
    try std.testing.expectEqual(@as(usize, 0), dialog.selected_connection);
    try std.testing.expectEqualStrings("api.example.com", dialog.selectedConnection().?.host);
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.all, dialog.filter);
    try std.testing.expectEqual(@as(usize, 3), dialog.connectionCount());

    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);
    try dialog.handleKey(.down, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.selected_rule);
    try dialog.handleKey(.up, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.selected_rule);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.connections, dialog.section);
}

test "NET-POL-001.S1 S2 allow and deny selected connection host refresh all views" {
    // @test(NET-POL-001.S1#b9ae69c5)
    // @test(NET-POL-001.S2#92b4d3dc)
    // @test(NET-POL-001.I1#3f7471d6)
    // @test(NET-POL-001.I2#25cfe3cc)
    // @test(NET-POL-001.I3#6b8b9d92)
    const allocator = std.testing.allocator;
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_log_json = log_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.deny_calls);
    try std.testing.expectEqualStrings("registry.npmjs.org", fake.lastHost());
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 2), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_list_calls);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("api.example.com", fake.lastHost());
    try std.testing.expectEqual(@as(usize, 3), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 3), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 3), fake.approval_list_calls);
}

test "NET-POL-001.S3 E2 conflict confirm removes opposite rule and retries allow" {
    // @test(NET-POL-001.S3#daa9da5f)
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = ls_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    for ("api.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqualStrings("api.example.com", fake.lastHost());
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
}

test "NET-POL-001.E1 manual entry rejects invalid hosts inline without backend calls" {
    // @test(NET-POL-001.E1#49fd0345)
    // @test(NET-POL-001.I3#6b8b9d92)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    for ("-bad") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.sub_form, dialog.layer);
    try std.testing.expect(dialog.inlineError() != null);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls);
    try dialog.handleKey(.escape, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.inlineError() == null);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(sandbox.backend.Decision.deny, dialog.manual_mode);
    for ("ads.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("ads.example.com", fake.lastHost());
}

test "NET-POL-001.I8 NetworkDialog refuses non-removable rules and confirms removable rule removal" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/real_v054_policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .policy_ls_json = ls_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "opencode-perithek");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.rules, dialog.section);

    var kit_index: ?usize = null;
    var added_index: ?usize = null;
    var fs_index: ?usize = null;
    var global_deny_index: ?usize = null;
    for (dialog.rules, 0..) |*rule, idx| {
        if (rule.provenance) |prov| {
            if (prov.created_via) |via| {
                if (std.mem.eql(u8, via, "provisioned")) kit_index = idx;
            }
        }
        if (rule.editable and std.mem.eql(u8, rule.resource_type, "network")) added_index = idx;
        if (std.mem.eql(u8, rule.resource_type, "filesystem:read")) fs_index = idx;
        if (std.mem.eql(u8, rule.decision, "deny") and std.mem.eql(u8, rule.resource_type, "network")) global_deny_index = idx;
    }
    try std.testing.expect(kit_index != null and added_index != null and fs_index != null and global_deny_index != null);

    dialog.selected_rule = kit_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "kit") != null);

    dialog.selected_rule = fs_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "not removable") != null);

    dialog.selected_rule = global_deny_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expect(std.mem.indexOf(u8, dialog.inlineError().?, "global") != null);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);

    dialog.selected_rule = added_index.?;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.{ .char = 'n' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
}

test "NET-POL-001.I8 NetworkDialog approvals section delegates Left/Right/y/x" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    const apr_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(apr_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = apr_json });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-capsilo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.count());
    try dialog.handleKey(.right, .host_user_key, sx);
    try dialog.handleKey(.left, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.count());
}

test "NET-POL-001.I6 I8 NetworkDialog rejects non-host origins at handleKey top in every layer" {
    // @test(NET-POL-001.I6#0650faca)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const sx = fake.asBackend();
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    const keys = [_]Key{
        .tab,
        .{ .char = 'f' },
        .{ .char = 'a' },
        .{ .char = 'b' },
        .{ .char = 'm' },
        .{ .char = 'r' },
        .space,
        .{ .char = ' ' },
        .{ .char = 'A' },
        .enter,
        .escape,
    };
    for (origins) |origin| {
        var dialog = try NetworkDialog.init(allocator, "claude-demo");
        defer dialog.deinit();
        for ([_]Layer{ .root, .sub_form, .confirm }) |layer| {
            dialog.layer = layer;
            for (keys) |key| {
                try std.testing.expectError(error.ExplicitHostUserActionRequired, dialog.handleKey(key, origin, sx));
                try std.testing.expectEqual(layer, dialog.layer);
                try std.testing.expectEqual(@as(usize, 0), fake.allow_calls + fake.deny_calls + fake.rule_removals);
            }
        }
    }
}

test "NET-POL-001.I4 renderer sanitizes every field with tokens, shadows, wide graphemes and bounds" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    // @test(NET-POL-001.E1#49fd0345)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"allowed\":[{\"host\":\"wide \\u65e5\\u672c\\u8a9e \\ud83d\\ude80 \\u001b]2;hijack\\u0007.example.com\\u202e\",\"count\":7,\"proxy_type\":\"forward\"}]," ++
        "\"blocked\":[{\"host\":\"evil\\u001b[31m.example.com\\u202e\",\"reason\":\"bad\\u001b]2;hijack\\u0007\",\"count\":2}]}";
    const ls_json =
        "{\"rules\":[{\"id\":\"rule-42\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"wide \\u65e5\\u672c\\u8a9e\\ud83d\\ude80.example.com\"],\"editable\":true,\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"global-deny\",\"scope\":\"global\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"wide \\u65e5\\u672c\\u8a9e\\ud83d\\ude80.example.com\"],\"editable\":false}]}";
    const apr_json =
        "[{\"id\":\"apr-ui\",\"title\":\"wide \\u65e5\\u672c\\u8a9e \\ud83d\\ude80 \\u001b]2;hijack\\u0007\\u202e title\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow \\u65e5\\u672c\\u8a9e\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = apr_json,
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 30, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    const border_cell = screen.readCell(0, 0).?;
    try std.testing.expectEqual(tui.tokens.dialog_border_color.toVaxis(), border_cell.style.fg);
    const interior = screen.readCell(1, 1).?;
    try std.testing.expectEqual(tui.tokens.dialog_bg_color.toVaxis(), interior.style.bg);

    var found_wide = false;
    var found_warning = false;
    var found_danger = false;
    var found_success = false;
    var found_shadow = false;
    var found_sandbox = false;
    var found_global = false;
    var found_allowed_text = false;
    var row_buf: [4096]u8 = undefined;
    for (0..2) |phase| {
        if (phase == 1) {
            dialog.section = .rules;
            dialog.selected_rule = 0;
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
        for (0..screen.height) |row_usize| {
            const row: u16 = @intCast(row_usize);
            var used: usize = 0;
            for (0..screen.width) |col_usize| {
                const col: u16 = @intCast(col_usize);
                const cell = screen.readCell(col, row).?;
                const grapheme = cell.char.grapheme;
                try expectCellSafe(grapheme);
                if (cell.char.width == 2) {
                    found_wide = true;
                    try std.testing.expect(col + 2 <= screen.width);
                }
                if (cell.style.fg.eql(tui.tokens.warning_color.toVaxis())) found_warning = true;
                if (cell.style.fg.eql(tui.tokens.danger_color.toVaxis())) found_danger = true;
                if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) found_success = true;
                if (used + grapheme.len <= row_buf.len) {
                    @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                    used += grapheme.len;
                }
            }
            const line = row_buf[0..used];
            if (std.mem.indexOf(u8, line, "shadowed") != null) found_shadow = true;
            if (std.mem.indexOf(u8, line, "[sandbox]") != null) found_sandbox = true;
            if (std.mem.indexOf(u8, line, "[global]") != null) found_global = true;
            if (std.mem.indexOf(u8, line, "allowed x7") != null) found_allowed_text = true;
            try std.testing.expect(std.mem.indexOf(u8, line, "hijack") == null);
        }
    }
    try std.testing.expect(found_wide);
    try std.testing.expect(found_warning);
    try std.testing.expect(found_danger);
    try std.testing.expect(found_success);
    try std.testing.expect(found_shadow);
    try std.testing.expect(found_sandbox);
    try std.testing.expect(found_global);
    try std.testing.expect(found_allowed_text);

    // Confirm modal uses destructive red border and stays safe.
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    var screen2 = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen2.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen2), &dialog);
    try std.testing.expectEqual(tui.tokens.danger_color.toVaxis(), screen2.readCell(0, 0).?.style.fg);
    for (0..screen2.height) |row_usize| {
        for (0..screen2.width) |col_usize| {
            const cell = screen2.readCell(@intCast(col_usize), @intCast(row_usize)).?;
            try expectCellSafe(cell.char.grapheme);
        }
    }

    // Narrow and wide viewports never overflow.
    const widths = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 10, 16, 24, 40, 80, 160 };
    const heights = [_]u16{ 1, 2, 3, 4, 5, 6, 8, 12, 24 };
    for (widths) |width| {
        for (heights) |height| {
            var small = try vaxis.Screen.init(allocator, .{ .rows = height, .cols = width, .x_pixel = 0, .y_pixel = 0 });
            defer small.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&small), &dialog);
            for (0..small.height) |row_usize| {
                for (0..small.width) |col_usize| {
                    const cell = small.readCell(@intCast(col_usize), @intCast(row_usize)).?;
                    try expectCellSafe(cell.char.grapheme);
                    if (cell.char.width == 2) try std.testing.expect(col_usize + 2 <= small.width);
                }
            }
        }
    }
}

test "NET-POL-001.I8 renderer uses rounded tabbed modal with padding, scroll indicator and context footers" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    var log_buf: std.ArrayList(u8) = .empty;
    defer log_buf.deinit(allocator);
    try log_buf.appendSlice(allocator, "{\"updated_at\":null,\"allowed\":[],\"blocked\":[");
    for (0..19) |i| {
        if (i > 0) try log_buf.append(allocator, ',');
        const host = try std.fmt.allocPrint(allocator, "host{d}.example.com", .{i});
        defer allocator.free(host);
        const entry = try std.fmt.allocPrint(allocator, "{{\"host\":\"{s}\",\"count\":1,\"reason\":\"denied\"}}", .{host});
        defer allocator.free(entry);
        try log_buf.appendSlice(allocator, entry);
    }
    try log_buf.appendSlice(allocator, "]}");
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_buf.items,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 90, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();

    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqualStrings("\u{256D}", screen.readCell(0, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256E}", screen.readCell(89, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{2570}", screen.readCell(0, 19).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256F}", screen.readCell(89, 19).?.char.grapheme);
    // 2-column inner padding: column 1 is blank, header starts at column 2.
    try std.testing.expectEqualStrings(" ", screen.readCell(1, 1).?.char.grapheme);
    try std.testing.expect(!std.mem.eql(u8, " ", screen.readCell(2, 1).?.char.grapheme));
    const conn_text = try gatherScreen(allocator, &screen);
    defer allocator.free(conn_text);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "[ Connections (19) ]") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Active Rules (0)") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Approvals (0)") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "1-14 / 19") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Space check \u{00B7} Shift+A all \u{00B7} a allow \u{00B7} b deny") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Esc close") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "> [ ] host0.example.com") != null);

    // Active Rules tab footer and single cursor.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const rules_text = try gatherScreen(allocator, &screen);
    defer allocator.free(rules_text);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "Tab tab \u{00B7} j/k move \u{00B7} m manual \u{00B7} r remove \u{00B7} Esc close") != null);

    // Approvals tab footer.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const apr_text = try gatherScreen(allocator, &screen);
    defer allocator.free(apr_text);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "Space check \u{00B7} Shift+A all \u{00B7} \u{2190}/\u{2192} \u{00B7} y/Enter approve \u{00B7} x dismiss") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "Esc close") != null);
}

test "NET-POL-001.S1 S2 renderer shows success feedback line and live [ALLOWED]/[DENIED] badges" {
    // @test(NET-POL-001.S1#b9ae69c5)
    // @test(NET-POL-001.S2#92b4d3dc)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"api.example.com\",\"count\":2,\"reason\":\"denied\"},{\"host\":\"evil.example.com\",\"count\":1,\"reason\":\"denied\"},{\"host\":\"neutral.example.com\",\"count\":1,\"reason\":\"denied\"}]}";
    const ls_json = "{\"rules\":[" ++
        "{\"id\":\"11111111-2222-3333-4444-555555555555\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"deny-2222\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"evil.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 22, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    var row_buf: [4096]u8 = undefined;
    var allowed_badge = false;
    var denied_badge = false;
    var allowed_green = false;
    var denied_red = false;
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
            if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) allowed_green = true;
            if (cell.style.fg.eql(tui.tokens.danger_color.toVaxis())) denied_red = true;
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "[ALLOWED]") != null) allowed_badge = true;
        if (std.mem.indexOf(u8, line, "[DENIED]") != null) denied_badge = true;
    }
    try std.testing.expect(allowed_badge);
    try std.testing.expect(denied_badge);
    try std.testing.expect(allowed_green);
    try std.testing.expect(denied_red);

    // Pressing `a` sets green success feedback visible in dedicated status line.
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    const success = dialog.success() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("\u{2713} Allowed api.example.com", success);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    var found_success = false;
    var found_footer = false;
    var success_green = false;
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
            if (cell.style.fg.eql(tui.tokens.success_color.toVaxis())) success_green = true;
        }
        if (std.mem.indexOf(u8, row_buf[0..used], "\u{2713} Allowed api.example.com") != null) found_success = true;
        if (std.mem.indexOf(u8, row_buf[0..used], "Esc close") != null) found_footer = true;
    }
    try std.testing.expect(found_success);
    try std.testing.expect(found_footer);
    try std.testing.expect(success_green);

    // Pressing `b` on a neutral host sets Denied success line.
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, fake.asBackend());
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, fake.asBackend());
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, fake.asBackend());
    try std.testing.expect(std.mem.indexOf(u8, dialog.success().?, "\u{2713} Denied neutral.example.com") != null);

    // Active Rules drops UUID from primary row and uses compact uppercase scope+decision format.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const rules_text = try gatherScreen(allocator, &screen);
    defer allocator.free(rules_text);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "[sandbox] ALLOW  network  api.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "11111111-2222-3333-4444-555555555555") == null);
}

test "NET-POL-001.S1 S2 I4 badges skip default-deny-all and other-sandbox rules and match host:443" {
    // @test(NET-POL-001.S1#b9ae69c5)
    // @test(NET-POL-001.S2#92b4d3dc)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"allowed\":[" ++
        "{\"host\":\"api.example.com\",\"count\":2}," ++
        "{\"host\":\"img.cdn.example.com\",\"count\":1}," ++
        "{\"host\":\"foreign.example.com\",\"count\":1}]," ++
        "\"blocked\":[" ++
        "{\"host\":\"neutral.example.com\",\"count\":1}," ++
        "{\"host\":\"evil.example.com\",\"count\":3}]}";
    const ls_json = "{\"rules\":[" ++
        "{\"id\":\"allow-api\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com:443\",\"*.cdn.example.com:443\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"deny-evil\",\"scope\":\"global\",\"applies_to\":\"all\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"evil.example.com\"],\"editable\":false,\"status\":\"active\"}," ++
        "{\"id\":\"foreign-allow\",\"scope\":\"sandbox:other-sandbox\",\"applies_to\":\"sandbox:other-sandbox\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"foreign.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
        "{\"id\":\"default-deny-all\",\"name\":\"default-deny-all\",\"policy_name\":\"default-deny-all\",\"scope\":\"global\",\"applies_to\":\"all\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"**\"],\"editable\":false,\"status\":\"active\",\"provenance\":{\"created_via\":\"default\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 140, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    var api_ok = false;
    var cdn_ok = false;
    var foreign_ok = false;
    var neutral_ok = false;
    var evil_ok = false;
    for (0..screen.height) |row_usize| {
        const row: u16 = @intCast(row_usize);
        const line = try screenRowText(allocator, &screen, row);
        defer allocator.free(line);
        if (std.mem.indexOf(u8, line, "api.example.com") != null) {
            api_ok = std.mem.indexOf(u8, line, "[ALLOWED]") != null and
                std.mem.indexOf(u8, line, "[DENIED]") == null and
                std.mem.indexOf(u8, line, "default-deny-all") == null and
                screenRowHasStyledAscii(&screen, row, "[ALLOWED]", tui.tokens.success_color);
        } else if (std.mem.indexOf(u8, line, "img.cdn.example.com") != null) {
            cdn_ok = std.mem.indexOf(u8, line, "[ALLOWED]") != null and
                std.mem.indexOf(u8, line, "[DENIED]") == null and
                screenRowHasStyledAscii(&screen, row, "[ALLOWED]", tui.tokens.success_color);
        } else if (std.mem.indexOf(u8, line, "foreign.example.com") != null) {
            foreign_ok = std.mem.indexOf(u8, line, "[ALLOWED]") == null and
                std.mem.indexOf(u8, line, "[DENIED]") == null;
        } else if (std.mem.indexOf(u8, line, "neutral.example.com") != null) {
            neutral_ok = std.mem.indexOf(u8, line, "[ALLOWED]") == null and
                std.mem.indexOf(u8, line, "[DENIED]") == null and
                std.mem.indexOf(u8, line, "default-deny-all") == null;
        } else if (std.mem.indexOf(u8, line, "evil.example.com") != null) {
            evil_ok = std.mem.indexOf(u8, line, "[DENIED]") != null and
                std.mem.indexOf(u8, line, "[ALLOWED]") == null and
                screenRowHasStyledAscii(&screen, row, "[DENIED]", tui.tokens.danger_color);
        }
    }
    try std.testing.expect(api_ok);
    try std.testing.expect(cdn_ok);
    try std.testing.expect(foreign_ok);
    try std.testing.expect(neutral_ok);
    try std.testing.expect(evil_ok);

    // Active Rules formats deny decisions case-insensitively.
    for (dialog.rules) |*rule| {
        if (rule.id) |id| {
            if (std.mem.eql(u8, id, "deny-evil")) {
                @memcpy(rule.decision[0..4], "DENY");
            }
        }
    }
    dialog.section = .rules;
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const rules_text = try gatherScreen(allocator, &screen);
    defer allocator.free(rules_text);
    try std.testing.expect(std.mem.indexOf(u8, rules_text, "[global] DENY  network  evil.example.com") != null);
}

test "NET-POL-001.I8 I4 narrow modal keeps right border intact on tab row" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = "{\"allowed\":[],\"blocked\":[{\"host\":\"api.example.com\",\"count\":1}]}",
        .policy_ls_json = "{\"rules\":[{\"id\":\"r1\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\"],\"editable\":true,\"status\":\"active\"}]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = 40, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqualStrings("\u{2502}", screen.readCell(39, 2).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{2502}", screen.readCell(0, 2).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256E}", screen.readCell(39, 0).?.char.grapheme);
    try std.testing.expectEqualStrings("\u{256F}", screen.readCell(39, 11).?.char.grapheme);
}

test "NET-POL-001.I8 Active Rules remove success feedback and Enter approves in Approvals tab" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.S3#daa9da5f)
    const allocator = std.testing.allocator;
    const ls_json = "{\"rules\":[{\"id\":\"rule-rm\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[{\"id\":\"apr-enter\",\"title\":\"Allow net\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"allow\",\"label\":\"Allow\"},{\"id\":\"dismiss\",\"label\":\"Dismiss\"}]}]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());

    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqualStrings("\u{2713} Removed rule", dialog.success().?);

    // Approvals tab accepts Enter (and y) to approve selected request.
    try dialog.handleKey(.tab, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.enter, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
}

test "NET-POL-001.I4 renderer draw passes checkAllAllocationFailures without leaks" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var dialog = try NetworkDialog.init(allocator, "s");
            defer dialog.deinit();
            var renderer = NetworkDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-POL-001.E2 backend conflict displays sanitized conflict modal then removes resource and retries" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I7#f2e474de)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    var conflict_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 1 };
    const sx = conflict_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("registry.npmjs.org") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(conflict_backend.conflicts_left == 0);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expect(dialog.pending_conflict_message != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "conflict") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, dialog.pending_conflict_message.?, 0x1b) == null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "hijack") == null);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    try std.testing.expectEqual(tui.tokens.danger_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
    var found_conflict = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        var used: usize = 0;
        for (0..screen.width) |col| {
            const grapheme = screen.readCell(@intCast(col), @intCast(row_usize)).?.char.grapheme;
            try expectCellSafe(grapheme);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "Conflict:") != null and std.mem.indexOf(u8, line, "conflict") != null) found_conflict = true;
        try std.testing.expect(std.mem.indexOf(u8, line, "hijack") == null);
    }
    try std.testing.expect(found_conflict);

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(conflict_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "registry.npmjs.org",
        conflict_backend.removed_resource[0..conflict_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), conflict_backend.allow_attempts);
    try std.testing.expect(dialog.inlineError() == null);
}

const ConflictBackend = support.ConflictBackend;
