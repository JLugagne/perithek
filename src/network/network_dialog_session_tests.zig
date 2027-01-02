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
const SessionDialogs = session_mod.SessionDialogs;
const readFixture = support.readFixture;
const rootWindow = support.rootWindow;
const gatherScreen = support.gatherScreen;
const screenRowText = support.screenRowText;
const expectCellSafe = support.expectCellSafe;
const TestPort = support.TestPort;
const DummyOscWriter = support.DummyOscWriter;

test "NET-IN-001 SessionDialogs provider opens network dialog, refreshes, confirms conflict and drains live events" {
    // @test(NET-IN-001#94a69b9d)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.S3#daa9da5f)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = log_json,
        .approvals_json = "[]",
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
    for (0..300) |_| {
        const summary = worker.summary();
        if (summary.initialized and summary.resync_generation > 0) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    fake.policy_list_calls = 0;
    fake.network_log_loads = 0;
    fake.approval_list_calls = 0;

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
    const key_fn = provider.vtable.key.?;
    const event_fn = provider.vtable.event.?;
    const draw_fn = provider.vtable.draw.?;
    const layer_fn = provider.vtable.layer.?;
    const escape_fn = provider.vtable.escapeSublayer.?;

    open_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 1), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 1), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_list_calls);
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .network));

    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'm' });
    try std.testing.expectEqual(tui.focus.DialogLayer.sub_form, layer_fn(provider.ctx, .network));
    for ("api.example.com") |ch| key_fn(provider.ctx, &host, .network, .{ .codepoint = ch });
    key_fn(provider.ctx, &host, .network, .{ .codepoint = vaxis.Key.enter });
    try std.testing.expectEqual(tui.focus.DialogLayer.confirm, layer_fn(provider.ctx, .network));
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'y' });
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .network));
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);

    // Live drained event feeds the persistent NotificationFeed.
    var ev = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("blocked-live.example.com:443"),
        .message = @constCast("No matching allow rule"),
        .seq = 9,
    };
    event_fn(provider.ctx, &host, &ev);
    try std.testing.expect(controller.notifs != null);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.feed.len);
    try std.testing.expectEqualStrings(
        "blocked-live.example.com:443",
        controller.notifs.?.feed.entryAt(0).?.text(),
    );
    try std.testing.expectEqual(@as(u64, 1), controller.notifs.?.feed.entryAt(0).?.count);

    // Draw returns true and renders the active dialog.
    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));

    // Escape sublayer cancels any nested state cleanly.
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'm' });
    try std.testing.expectEqual(tui.focus.DialogLayer.sub_form, layer_fn(provider.ctx, .network));
    escape_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .network));
}

test "NET-IN-001 SessionDialogs approvals quick-allow routes through policy conflict confirm" {
    // @test(NET-IN-001#94a69b9d)
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .approvals_json = "[]",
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
    const key_fn = provider.vtable.key.?;
    const event_fn = provider.vtable.event.?;
    const layer_fn = provider.vtable.layer.?;
    const escape_fn = provider.vtable.escapeSublayer.?;

    var ev = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("api.example.com:443"),
        .message = @constCast("No matching allow rule"),
        .seq = 1,
    };
    event_fn(provider.ctx, &host, &ev);
    open_fn(provider.ctx, &host, .approvals);
    try std.testing.expect(controller.notifs != null);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.feed.len);
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = vaxis.Key.tab });
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'a' });
    try std.testing.expectEqual(tui.focus.DialogLayer.confirm, layer_fn(provider.ctx, .approvals));
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'n' });
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .approvals));
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'a' });
    try std.testing.expectEqual(tui.focus.DialogLayer.confirm, layer_fn(provider.ctx, .approvals));
    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'y' });
    try std.testing.expectEqual(tui.focus.DialogLayer.root, layer_fn(provider.ctx, .approvals));
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    escape_fn(provider.ctx, &host, .approvals);
}

test "NET-POL-001.E2 quick confirm draw preserves cells after draw_fn returns and is OOM safe" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = undefined,
        .worker = undefined,
        .sandbox_name = "claude-demo",
        .status_bar = undefined,
        .osc2 = undefined,
        .menu_model = undefined,
        .router = undefined,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    controller.allocator = allocator;
    controller.pending_quick_host = try allocator.dupe(u8, "api.example.com");
    var res = [3][]u8{ @constCast("api.example.com"), @constCast("cdn.example.com"), @constCast("static.example.com") };
    var rule = sandbox.backend.PolicyRule{
        .id = @constCast("rule-42 \x1b]2;hijack\x07"),
        .scope = @constCast("sandbox:claude-demo"),
        .applies_to = @constCast("sandbox:claude-demo"),
        .resource_type = @constCast("network"),
        .decision = @constCast("deny"),
        .status = @constCast("active"),
        .editable = true,
        .resources = res[0..],
    };
    try controller.quick_opposite.append(allocator, &rule);
    controller.quick_fallback_resource = false;

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    const provider = controller.provider();
    const draw_fn = provider.vtable.draw.?;
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .approvals));
    try std.testing.expect(controller.quick_arena != null);

    // Cells remain valid AFTER draw_fn returns (arena is persistent, not stack-local).
    try std.testing.expectEqual(tui.tokens.danger_color.toVaxis(), screen.readCell(0, 0).?.style.fg);
    var found_summary = false;
    var found_resource = false;
    var row_buf: [2048]u8 = undefined;
    for (0..screen.height) |row_usize| {
        var used: usize = 0;
        for (0..screen.width) |col| {
            const cell = screen.readCell(@intCast(col), @intCast(row_usize)).?;
            const grapheme = cell.char.grapheme;
            try expectCellSafe(grapheme);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "Remove 1 opposite sandbox rule(s) and allow api.example.com?") != null) found_summary = true;
        if (std.mem.indexOf(u8, line, "api.example.com (+2 more)") != null) found_resource = true;
        try std.testing.expect(std.mem.indexOf(u8, line, "hijack") == null);
    }
    try std.testing.expect(found_summary);
    try std.testing.expect(found_resource);

    const Impl = struct {
        fn run(a: std.mem.Allocator) !void {
            var impl_screen = try vaxis.Screen.init(a, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
            defer impl_screen.deinit(a);
            var impl_host = tui.session.DialogHost{
                .allocator = a,
                .backend = undefined,
                .worker = undefined,
                .sandbox_name = "claude-demo",
                .status_bar = undefined,
                .osc2 = undefined,
                .menu_model = undefined,
                .router = undefined,
            };
            var impl_controller = SessionDialogs.init();
            impl_controller.allocator = a;
            defer impl_controller.deinit();
            impl_controller.pending_quick_host = try a.dupe(u8, "api.example.com");
            var impl_res = [2][]u8{ @constCast("api.example.com"), @constCast("cdn.example.com") };
            var impl_rule = sandbox.backend.PolicyRule{
                .id = @constCast("rule-42"),
                .scope = @constCast("sandbox:claude-demo"),
                .applies_to = @constCast("sandbox:claude-demo"),
                .resource_type = @constCast("network"),
                .decision = @constCast("deny"),
                .status = @constCast("active"),
                .editable = true,
                .resources = impl_res[0..],
            };
            try impl_controller.quick_opposite.append(a, &impl_rule);
            try impl_controller.drawQuickConfirm(&impl_host, rootWindow(&impl_screen));
            for (0..impl_screen.height) |row_usize| {
                for (0..impl_screen.width) |col| {
                    try expectCellSafe(impl_screen.readCell(@intCast(col), @intCast(row_usize)).?.char.grapheme);
                }
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "NET-IN-001 shifted host keys route through Router feedHostBytes to OverlayState and SessionDialogs" {
    // @test(NET-IN-001#94a69b9d)
    // @test(NET-APR-002.I4#359899c1)
    // @test(NET-NTF-001.I5#fb24092c)
    // @test(NET-POL-001.I3#6b8b9d92)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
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
    while (waited < 3000 and !(worker.summary().initialized and worker.summary().resync_generation > 0)) : (waited += 5) {
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }

    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-demo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var controller = SessionDialogs.init();
    defer controller.deinit();
    var provider = controller.provider();
    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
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
    var overlay_state = tui.session.OverlayState{
        .worker = worker,
        .osc2_ctl = &osc,
        .provider = &provider,
        .dialog_host = &host,
    };
    router.overlay = overlay_state.sink();

    try router.openDialogForHost(.approvals);
    try std.testing.expect(controller.notifs != null);
    const event_fn = provider.vtable.event.?;
    var ev1 = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("one.example.com:443"),
        .seq = 1,
    };
    var ev2 = ev1;
    ev2.host = @constCast("two.example.com:443");
    ev2.seq = 2;
    event_fn(provider.ctx, &host, &ev1);
    event_fn(provider.ctx, &host, &ev2);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.feed.len);

    _ = try router.feedHostBytes("\x09"); // Tab switches to feed
    try std.testing.expectEqual(notifs_dialog.Section.feed, controller.notifs.?.section);
    _ = try router.feedHostBytes("d");
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.feed.len);

    var ev3 = ev1;
    ev3.host = @constCast("three.example.com:443");
    ev3.seq = 3;
    event_fn(provider.ctx, &host, &ev3);
    var ev4 = ev1;
    ev4.host = @constCast("four.example.com:443");
    ev4.seq = 4;
    event_fn(provider.ctx, &host, &ev4);
    try std.testing.expectEqual(@as(usize, 3), controller.notifs.?.feed.len);
    // Kitty Shift+D: codepoint 'd', shifted 'D', text "D" -> clear ALL.
    _ = try router.feedHostBytes("\x1b[100:68;2;68u");
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.feed.len);

    // Close approvals and open Network; shifted '*' and ':' enter manual mode intact.
    _ = try router.feedHostBytes("\x1b");
    try router.openDialogForHost(.network);
    try std.testing.expect(controller.network != null);
    _ = try router.feedHostBytes("m");
    try std.testing.expectEqual(Layer.sub_form, controller.network.?.layer);
    _ = try router.feedHostBytes("\x1b[56:42;2;42u"); // Shift+8 -> '*'
    _ = try router.feedHostBytes(".");
    _ = try router.feedHostBytes("example");
    _ = try router.feedHostBytes(".");
    _ = try router.feedHostBytes("com");
    _ = try router.feedHostBytes("\x1b[59:58;2;58u"); // Shift+; -> ':'
    _ = try router.feedHostBytes("443");
    const manual = controller.network.?;
    try std.testing.expectEqualStrings("*.example.com:443", manual.manual_buf[0..manual.manual_len]);
}

test "NET-POL-001.E2 backend conflict refreshes policy ls and removes a newly-present rule by id" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I7#f2e474de)
    const allocator = std.testing.allocator;
    const late_ls =
        "{\"rules\":[{\"id\":\"rule-late\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"registry.npmjs.org\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var early_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    var late_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = late_ls,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    var conflict_backend = ConflictBackend{ .fake = &early_fake, .conflicts_left = 1, .late_fake = &late_fake };
    const sx = conflict_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("registry.npmjs.org") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(!dialog.pending_fallback_resource);
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("rule-late", dialog.pending_opposite.items[0].id.?);
    try std.testing.expectEqual(@as(usize, 0), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), late_fake.rule_removals);

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(!conflict_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "rule-late",
        conflict_backend.removed_resource[0..conflict_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), early_fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), conflict_backend.allow_attempts);
    try std.testing.expect(dialog.inlineError() == null);
}

test "NET-POL-001.E2 confirm backend failure shows sanitized backend error not invalid input" {
    // @test(NET-POL-001.E2#7acc63a5)
    // @test(NET-POL-001.I5#5f8c6eb9)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
    });
    var conflict_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .remove_failure_stderr = "remove denied by daemon\x1b[31m!\x1b[0m \x1b]2;hijack\x07",
    };
    const sx = conflict_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("api.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(!std.mem.eql(u8, err_text, "invalid input"));
    try std.testing.expect(std.mem.indexOf(u8, err_text, "remove denied by daemon") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
}

test "NET-POL-001.I5 I7 refreshFromBackend while confirm pending clears dangling rule pointers" {
    // @test(NET-POL-001.I5#5f8c6eb9)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const ls_json = try readFixture(allocator, "testdata/sbx/json/policy_ls.json");
    defer allocator.free(ls_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    // Conflict confirm with pending_opposite pointing into self.rules.
    try dialog.handleKey(.{ .char = 'm' }, .host_user_key, sx);
    for ("api.example.com") |ch| try dialog.handleKey(.{ .char = ch }, .host_user_key, sx);
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(dialog.pending_rule == null);
    try std.testing.expect(dialog.pending_opposite.items.len > 0);

    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.pending_kind == null);
    try std.testing.expect(dialog.pending_host == null);
    try std.testing.expect(dialog.pending_rule == null);
    try std.testing.expectEqual(@as(usize, 0), dialog.pending_opposite.items.len);

    // Remove-rule confirm with pending_rule pointing into self.rules.
    dialog.section = .rules;
    dialog.selected_rule = 0;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(dialog.pending_rule != null);
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(dialog.pending_kind == null);
    try std.testing.expect(dialog.pending_rule == null);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
}

test "NET-POL-001.I4 renderer skips non-network shadow and displays multi-resource summaries" {
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const ls_json =
        "{\"rules\":[" ++
        "{\"id\":\"global-deny\",\"scope\":\"global\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"**\"],\"editable\":false,\"status\":\"active\"}," ++
        "{\"id\":\"fs-allow\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"filesystem:read\",\"decision\":\"allow\",\"resources\":[\"**\"],\"editable\":false,\"status\":\"active\"}," ++
        "{\"id\":\"net-allow\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"api.example.com\",\"cdn.example.com\",\"static.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = ls_json,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
    });
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(fake.asBackend());
    dialog.section = .rules;

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    var found_multi = false;
    var found_fs = false;
    var saw_fs_shadow = false;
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
        if (std.mem.indexOf(u8, line, "api.example.com (+2 more)") != null) found_multi = true;
        if (std.mem.indexOf(u8, line, "filesystem:read") != null) {
            found_fs = true;
            if (std.mem.indexOf(u8, line, "shadowed") != null) saw_fs_shadow = true;
        }
    }
    try std.testing.expect(found_multi);
    try std.testing.expect(found_fs);
    try std.testing.expect(!saw_fs_shadow);

    dialog.selected_rule = 2;
    try dialog.handleKey(.{ .char = 'r' }, .host_user_key, fake.asBackend());
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    var screen2 = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen2.deinit(allocator);
    try renderer.drawIntoWindow(rootWindow(&screen2), &dialog);
    var found_confirm_multi = false;
    for (0..screen2.height) |row_usize| {
        var used: usize = 0;
        for (0..screen2.width) |col| {
            const grapheme = screen2.readCell(@intCast(col), @intCast(row_usize)).?.char.grapheme;
            try expectCellSafe(grapheme);
            if (used + grapheme.len <= row_buf.len) {
                @memcpy(row_buf[used .. used + grapheme.len], grapheme);
                used += grapheme.len;
            }
        }
        const line = row_buf[0..used];
        if (std.mem.indexOf(u8, line, "api.example.com (+2 more)") != null) found_confirm_multi = true;
    }
    try std.testing.expect(found_confirm_multi);
}

const ApprovalRespondBackend = struct {
    fake: *sandbox.fake_backend.FakeSbxBackend,
    responded: bool = false,

    fn asBackend(self: *ApprovalRespondBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }
    fn listSandboxes(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().loadNetworkLog(allocator, sandbox_name);
    }
    fn listPolicies(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listPolicies(allocator, sandbox_name);
    }
    fn listApprovals(ctx: *anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        if (self.responded) return .{ .ok = &.{} };
        return self.fake.asBackend().listApprovals(allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: std.mem.Allocator, id: []const u8, option_id: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        const out = self.fake.asBackend().respondApproval(allocator, id, option_id);
        switch (out) {
            .ok => self.responded = true,
            .err => {},
        }
        return out;
    }
    fn listSecrets(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().listSecrets(allocator, sandbox_name);
    }
    fn setSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, options: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().setSecret(allocator, service, options, secret);
    }
    fn removeSecret(ctx: *anyopaque, allocator: std.mem.Allocator, service: []const u8, sandbox_name: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeSecret(allocator, service, sandbox_name);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().allowNetwork(allocator, sandbox_name, host);
    }
    fn denyNetwork(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, host: []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().denyNetwork(allocator, sandbox_name, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: std.mem.Allocator, sandbox_name: []const u8, selector: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeNetworkRule(allocator, sandbox_name, selector);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, args: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: std.mem.Allocator, paths: []const []const u8, command: []const []const u8) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().execEnvironment(allocator, paths, command);
    }
    fn streamEvents(ctx: *anyopaque, allocator: std.mem.Allocator, callback: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        const self: *ApprovalRespondBackend = @ptrCast(@alignCast(ctx));
        return self.fake.asBackend().streamEvents(allocator, callback);
    }
    const vtable = sandbox.backend.SbxBackend.VTable{
        .listSandboxes = listSandboxes,
        .loadNetworkLog = loadNetworkLog,
        .listPolicies = listPolicies,
        .listApprovals = listApprovals,
        .respondApproval = respondApproval,
        .listSecrets = listSecrets,
        .setSecret = setSecret,
        .removeSecret = removeSecret,
        .allowNetwork = allowNetwork,
        .denyNetwork = denyNetwork,
        .removeNetworkRule = removeNetworkRule,
        .removeEnvironment = removeEnvironment,
        .runEnvironment = runEnvironment,
        .execEnvironment = execEnvironment,
        .streamEvents = streamEvents,
    };
};

test "NET-APR-001.I5 NET-POL-001.I7 live approval responses request resync and keep counters decremented" {
    // @test(NET-APR-001.I5#48c99ef5)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-IN-001#94a69b9d)
    const allocator = std.testing.allocator;
    const apr_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(apr_json);
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = log_json,
        .approvals_json = apr_json,
        .events_json = "",
    });
    var approval_backend = ApprovalRespondBackend{ .fake = &fake };
    const sx = approval_backend.asBackend();
    const worker = try sandbox.events.EventWorker.start(allocator, sx, .{
        .sandbox_name = "claude-capsilo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 10,
        .max_backoff_ms = 20,
        .terminate_timeout_ms = 100,
    });
    defer worker.deinit();
    var waited: usize = 0;
    while (waited < 3000) : (waited += 5) {
        const s = worker.summary();
        if (s.initialized and s.resync_generation > 0 and s.open_approvals == 2) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 2), worker.summary().open_approvals);

    var router = try tui.router.Router.init(allocator, .{
        .terminal = .{ .ctx = null, .vtable = &TestPort.vtable },
        .overlay = tui.router.OverlaySink.noop(),
    });
    defer router.deinit();
    var bar = tui.status_bar.StatusBarState{};
    var osc = try tui.osc2.Osc2Controller.init(allocator, .{
        .agent = "agent",
        .sandbox = "claude-capsilo",
        .writer = .{ .ctx = null, .writeFn = DummyOscWriter.write },
    });
    defer osc.deinit();
    var host = tui.session.DialogHost{
        .allocator = allocator,
        .backend = sx,
        .worker = worker,
        .sandbox_name = "claude-capsilo",
        .status_bar = &bar,
        .osc2 = &osc,
        .menu_model = &router.menu_model,
        .router = &router,
    };
    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    provider.vtable.open.?(provider.ctx, &host, .approvals);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.count());
    try std.testing.expectEqual(@as(u32, 2), bar.open_approvals);

    provider.vtable.key.?(provider.ctx, &host, .approvals, .{ .codepoint = 'y' });
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.count());
    var stale = sandbox.resync.Summary{
        .open_approvals = 2,
        .unread_count = 0,
        .resync_generation = host.approval_override_generation,
        .approval_epoch = host.approval_override_epoch,
    };
    for (0..3) |_| {
        host.applyLiveCounters(stale);
        try std.testing.expectEqual(@as(u32, 1), bar.open_approvals);
        try std.testing.expectEqual(@as(u64, 1), osc.open_approvals);
        try std.testing.expectEqual(@as(u32, 1), router.menu_model.counts.open_approvals);
    }

    provider.vtable.key.?(provider.ctx, &host, .approvals, .{ .codepoint = 'x' });
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.approvals.count());
    stale.open_approvals = 1;
    stale.resync_generation = host.approval_override_generation;
    stale.approval_epoch = host.approval_override_epoch;
    for (0..3) |_| {
        host.applyLiveCounters(stale);
        try std.testing.expectEqual(@as(u32, 0), bar.open_approvals);
        try std.testing.expectEqual(@as(u64, 0), osc.open_approvals);
        try std.testing.expectEqual(@as(u32, 0), router.menu_model.counts.open_approvals);
    }
    waited = 0;
    while (waited < 3000) : (waited += 5) {
        host.applyLiveCounters(worker.summary());
        if (worker.summary().open_approvals == 0 and bar.open_approvals == 0) break;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 0), worker.summary().open_approvals);
    try std.testing.expectEqual(@as(u32, 0), bar.open_approvals);
    try std.testing.expectEqual(@as(u64, 0), osc.open_approvals);
}

test "NET-APR-001.I5 NetworkDialog refresh and live blocked events keep blocked_hosts badge updated" {
    // @test(NET-APR-001.I5#48c99ef5)
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-IN-001#94a69b9d)
    const allocator = std.testing.allocator;
    const log_json = try readFixture(allocator, "testdata/sbx/json/policy_log.json");
    defer allocator.free(log_json);
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = log_json,
        .approvals_json = "[]",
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
    try std.testing.expectEqual(@as(u32, 2), router.menu_model.counts.blocked_hosts);

    var live = sandbox.backend.Event{
        .event_type = @constCast("policy.network"),
        .sandbox_name = @constCast("claude-demo"),
        .action = @constCast("blocked"),
        .host = @constCast("fresh-blocked.example.com:443"),
        .seq = 7,
    };
    provider.vtable.event.?(provider.ctx, &host, &live);
    try std.testing.expectEqual(@as(u32, 3), router.menu_model.counts.blocked_hosts);
    // Repeating the same blocked host increments dedup count but not distinct blocked_hosts.
    provider.vtable.event.?(provider.ctx, &host, &live);
    try std.testing.expectEqual(@as(u32, 3), router.menu_model.counts.blocked_hosts);
}

const three_blocked_log_json =
    "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
    "{\"host\":\"alpha.example.com\",\"count\":1,\"reason\":\"denied\"}," ++
    "{\"host\":\"beta.example.com\",\"count\":1,\"reason\":\"denied\"}," ++
    "{\"host\":\"gamma.example.com\",\"count\":1,\"reason\":\"denied\"}]}";

test "NET-POL-001.S4 batch allows checked connections individually and refreshes policy once" {
    // @test(NET-POL-001.S4#da66f60f)
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I1#3f7471d6)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.connectionCount());

    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expect(dialog.isHostChecked("alpha.example.com"));
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.deny_calls);
    try std.testing.expectEqual(@as(usize, 2), policy_backend.allow_attempts);
    try std.testing.expectEqualStrings("alpha.example.com", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 0));
    try std.testing.expectEqualStrings("gamma.example.com", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 1));
    try std.testing.expectEqualStrings("claude-demo", fake.lastSandbox());
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 2), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_list_calls);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try std.testing.expectEqualStrings("\u{2713} Allowed 2/2", dialog.success().?);
}

test "NET-POL-001.I8 Shift+A and batch actions scope to visible filtered connections and prune stale marks" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I1#3f7471d6)
    // @test(NET-POL-001.I2#25cfe3cc)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[{\"host\":\"api.example.com\",\"count\":2}]," ++
        "\"blocked\":[{\"host\":\"registry.npmjs.org\",\"count\":1},{\"host\":\"ads.example.com\",\"count\":1}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.blocked, dialog.filter);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());
    try std.testing.expect(dialog.isHostChecked("registry.npmjs.org"));
    try std.testing.expect(dialog.isHostChecked("ads.example.com"));
    try std.testing.expect(!dialog.isHostChecked("api.example.com"));
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    // Marks remain keyed by host across filters; actions only touch visible checked rows.
    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.allowed, dialog.filter);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'f' }, .host_user_key, sx);
    try std.testing.expectEqual(ConnectionFilter.all, dialog.filter);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqualStrings("registry.npmjs.org", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 0));
    try std.testing.expectEqualStrings("ads.example.com", ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 1));
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try std.testing.expectEqualStrings("\u{2713} Allowed 2/2", dialog.success().?);

    // Focused fallback deny still works, then refresh prunes vanished checked hosts.
    dialog.selected_connection = 1;
    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.deny_calls);
    try std.testing.expectEqualStrings("\u{2713} Denied 1/1", dialog.success().?);

    try dialog.handleKey(.space, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    fake.fixtures.policy_log_json = "{\"updated_at\":null,\"allowed\":[{\"host\":\"fresh.example.com\",\"count\":1}],\"blocked\":[]}";
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
}

test "NET-POL-001.I8 batch deny partial failure preserves failed mark and reports sanitized counts" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I2#25cfe3cc)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .fail_deny_host = "beta.example.com",
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.checkedHostCount());
    try dialog.handleKey(.{ .char = 'b' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), policy_backend.deny_attempts);
    try std.testing.expectEqual(@as(usize, 2), fake.deny_calls);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Denied 2/3", dialog.success().?);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Denied 2/3 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "deny denied by daemon") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    try std.testing.expectEqual(@as(usize, 2), fake.policy_list_calls);
    try std.testing.expectEqual(@as(usize, 2), fake.network_log_loads);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_list_calls);
}

test "NET-POL-001.I8 batch allow partial failure keeps succeeded unmarked and failed checked" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I1#3f7471d6)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .fail_allow_host = "gamma.example.com",
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);

    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Allowed 2/3", dialog.success().?);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Allowed 2/3 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "allow denied by daemon") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
}

test "NET-POL-001.I8 approvals tab checklist batch y/x and refresh pruning" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-APR-001.S3#9520b95c)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-3\",\"title\":\"Third\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a3-allow\",\"label\":\"Allow\"},{\"id\":\"a3-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .approvals_json = json,
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try std.testing.expectEqual(@as(usize, 3), dialog.approvals.count());

    try dialog.handleKey(.space, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'j' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = ' ' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());
    try dialog.handleKey(.enter, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), fake.approval_responses);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.count());
    try std.testing.expectEqualStrings("apr-2", dialog.approvals.itemAt(0).?.id());
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.checkedCount());
    try std.testing.expectEqualStrings("\u{2713} Approved 2/2", dialog.success().?);

    fake.fixtures.approvals_json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.approvals.checkedCount());
    fake.fixtures.approvals_json =
        "[{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    try dialog.refreshFromBackend(sx);
    try std.testing.expectEqual(@as(usize, 1), dialog.approvals.checkedCount());
    try std.testing.expect(dialog.approvals.isChecked("apr-2"));
    try dialog.handleKey(.{ .char = 'x' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 0), dialog.approvals.count());
    try std.testing.expectEqualStrings("\u{2713} Dismissed 1/1", dialog.success().?);
}

test "NET-POL-001.I8 renderer shows connection/approval checkboxes and clips footers within borders" {
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.I4#a3e5e0fb)
    const allocator = std.testing.allocator;
    const log_json = "{\"updated_at\":null,\"allowed\":[{\"host\":\"api.example.com\",\"count\":2}],\"blocked\":[{\"host\":\"evil.example.com\",\"count\":1}]}";
    const apr_json =
        "[{\"id\":\"apr-1\",\"title\":\"First request\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second request\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = apr_json,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.space, .host_user_key, sx);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 100, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const conn_text = try gatherScreen(allocator, &screen);
    defer allocator.free(conn_text);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "[x] api.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "[ ] evil.example.com") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Space check") != null);
    try std.testing.expect(std.mem.indexOf(u8, conn_text, "Shift+A all") != null);

    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.space, .host_user_key, sx);
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
    const apr_text = try gatherScreen(allocator, &screen);
    defer allocator.free(apr_text);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "[x] First request") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "[ ] Second request") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "y/Enter approve") != null);
    try std.testing.expect(std.mem.indexOf(u8, apr_text, "x dismiss") != null);

    const widths = [_]u16{ 6, 8, 10, 16, 24, 40, 60, 80 };
    for ([_]Section{ .connections, .rules, .approvals }) |section| {
        dialog.section = section;
        for (widths) |width| {
            var small = try vaxis.Screen.init(allocator, .{ .rows = 12, .cols = width, .x_pixel = 0, .y_pixel = 0 });
            defer small.deinit(allocator);
            try renderer.drawIntoWindow(rootWindow(&small), &dialog);
            try std.testing.expectEqualStrings("\u{256D}", small.readCell(0, 0).?.char.grapheme);
            try std.testing.expectEqualStrings("\u{256E}", small.readCell(width - 1, 0).?.char.grapheme);
            try std.testing.expectEqualStrings("\u{2570}", small.readCell(0, 11).?.char.grapheme);
            try std.testing.expectEqualStrings("\u{256F}", small.readCell(width - 1, 11).?.char.grapheme);
            for (1..11) |row_usize| {
                const row: u16 = @intCast(row_usize);
                try std.testing.expectEqualStrings("\u{2502}", small.readCell(0, row).?.char.grapheme);
                try std.testing.expectEqualStrings("\u{2502}", small.readCell(width - 1, row).?.char.grapheme);
            }
            for (0..small.height) |row_usize| {
                for (0..small.width) |col_usize| {
                    const cell = small.readCell(@intCast(col_usize), @intCast(row_usize)).?;
                    try expectCellSafe(cell.char.grapheme);
                }
            }
        }
    }
}

test "NET-POL-001.S4 I8 batch connection and approval flows pass checkAllAllocationFailures" {
    // @test(NET-POL-001.S4#da66f60f)
    // @test(NET-POL-001.I8#e9c74b12)
    const Impl = struct {
        const log_json =
            "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
            "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"beta.example.com\",\"count\":1}]}";
        const apr_json =
            "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
            "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
        fn run(allocator: std.mem.Allocator) !void {
            var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
                .policy_log_json = log_json,
                .policy_ls_json = "{\"rules\":[]}",
                .approvals_json = apr_json,
            });
            var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
            const sx = policy_backend.asBackend();
            var dialog = try NetworkDialog.init(allocator, "s");
            defer dialog.deinit();
            try dialog.refreshFromBackend(sx);
            try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
            try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
            try dialog.handleKey(.tab, .host_user_key, sx);
            try dialog.handleKey(.tab, .host_user_key, sx);
            try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
            try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
            var screen = try vaxis.Screen.init(allocator, .{ .rows = 20, .cols = 80, .x_pixel = 0, .y_pixel = 0 });
            defer screen.deinit(allocator);
            var renderer = NetworkDialogRenderer.init(allocator);
            defer renderer.deinit();
            try renderer.drawIntoWindow(rootWindow(&screen), &dialog);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

const batch_opposite_initial_ls =
    "{\"rules\":[{\"id\":\"beta-deny-old\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"beta.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
const batch_opposite_refreshed_ls =
    "{\"rules\":[" ++
    "{\"id\":\"alpha-allow\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"allow\",\"resources\":[\"alpha.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}," ++
    "{\"id\":\"beta-deny-fresh\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"beta.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
const batch_opposite_refreshed_log =
    "{\"updated_at\":null,\"allowed\":[{\"host\":\"alpha.example.com\",\"count\":1}],\"blocked\":[" ++
    "{\"host\":\"beta.example.com\",\"count\":2,\"reason\":\"denied\"}," ++
    "{\"host\":\"gamma.example.com\",\"count\":1,\"reason\":\"denied\"}," ++
    "{\"host\":\"fresh.example.com\",\"count\":1,\"reason\":\"denied\"}]}";

fn expectConnectionHost(connections: []const sandbox.backend.NetworkLogEntry, host: []const u8, count: u64) !void {
    for (connections) |entry| {
        if (std.mem.eql(u8, entry.host, host)) {
            try std.testing.expectEqual(count, entry.count);
            return;
        }
    }
    return error.TestUnexpectedResult;
}

fn expectRuleId(rules: []const sandbox.backend.PolicyRule, id: []const u8) !void {
    for (rules) |rule| {
        if (rule.id) |rule_id| {
            if (std.mem.eql(u8, rule_id, id)) return;
        }
    }
    return error.TestUnexpectedResult;
}

test "NET-POL-001.I7 I8 E2 batch allow refreshes policy and logs before conflict prompt and cancel keeps refreshed state" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = batch_opposite_initial_ls,
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .allow_updates_policy_ls = batch_opposite_refreshed_ls,
        .allow_updates_policy_log = batch_opposite_refreshed_log,
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 3), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("beta-deny-fresh", dialog.pending_opposite.items[0].id.?);
    try expectRuleId(dialog.rules, "alpha-allow");
    try expectRuleId(dialog.rules, "beta-deny-fresh");
    try expectConnectionHost(dialog.connections, "fresh.example.com", 1);
    try expectConnectionHost(dialog.connections, "beta.example.com", 2);

    try dialog.handleKey(.escape, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_host_count);
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expectEqual(@as(usize, 0), dialog.pending_opposite.items.len);
    try expectRuleId(dialog.rules, "alpha-allow");
    try expectRuleId(dialog.rules, "beta-deny-fresh");
    try expectConnectionHost(dialog.connections, "fresh.example.com", 1);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
}

test "NET-POL-001.I7 I8 E2 batch allow conflict confirm removes refreshed opposite rule by id, allows and unchecks host" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.I8#e9c74b12)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = three_blocked_log_json,
        .policy_ls_json = batch_opposite_initial_ls,
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{
        .fake = &fake,
        .conflicts_left = 0,
        .allow_updates_policy_ls = batch_opposite_refreshed_ls,
        .allow_updates_policy_log = batch_opposite_refreshed_log,
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expectEqual(@as(usize, 0), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("beta-deny-fresh", dialog.pending_opposite.items[0].id.?);
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    const list_calls_before = fake.policy_list_calls;
    const log_loads_before = fake.network_log_loads;
    const approval_lists_before = fake.approval_list_calls;

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(!policy_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "beta-deny-fresh",
        policy_backend.removed_resource[0..policy_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 2), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 2), policy_backend.allow_attempts);
    try std.testing.expect(!dialog.isHostChecked("beta.example.com"));
    try std.testing.expect(dialog.isHostChecked("gamma.example.com"));
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Allowed beta.example.com", dialog.success().?);
    try std.testing.expect(fake.policy_list_calls > list_calls_before);
    try std.testing.expect(fake.network_log_loads > log_loads_before);
    try std.testing.expect(fake.approval_list_calls > approval_lists_before);
}

test "NET-POL-001.I7 E2 batch allow refreshes on late conflict and confirm removes opposite rule, allows, unchecks" {
    // @test(NET-POL-001.I7#f2e474de)
    // @test(NET-POL-001.E2#7acc63a5)
    const allocator = std.testing.allocator;
    const initial_log =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"beta.example.com\",\"count\":1}]}";
    const refreshed_log =
        "{\"updated_at\":null,\"allowed\":[{\"host\":\"alpha.example.com\",\"count\":1}],\"blocked\":[" ++
        "{\"host\":\"beta.example.com\",\"count\":2},{\"host\":\"fresh.example.com\",\"count\":1}]}";
    const late_ls =
        "{\"rules\":[{\"id\":\"rule-late\",\"scope\":\"sandbox:claude-demo\",\"applies_to\":\"sandbox:claude-demo\",\"resource_type\":\"network\",\"decision\":\"deny\",\"resources\":[\"beta.example.com\"],\"editable\":true,\"status\":\"active\",\"provenance\":{\"created_via\":\"added\"}}]}";
    var early_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = "{\"rules\":[]}",
        .policy_log_json = initial_log,
        .approvals_json = "[]",
        .events_json = "",
    });
    var late_fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_ls_json = late_ls,
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .approvals_json = "[]",
        .events_json = "",
    });
    var policy_backend = ConflictBackend{
        .fake = &early_fake,
        .conflicts_left = 1,
        .late_fake = &late_fake,
        .conflict_host = "beta.example.com",
        .allow_updates_policy_log = refreshed_log,
    };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.confirm, dialog.layer);
    try std.testing.expect(dialog.pending_conflict_message != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "conflict") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, dialog.pending_conflict_message.?, 0x1b) == null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.pending_conflict_message.?, "hijack") == null);
    try std.testing.expectEqual(@as(usize, 0), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 0), late_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 1), dialog.pending_opposite.items.len);
    try std.testing.expectEqualStrings("rule-late", dialog.pending_opposite.items[0].id.?);
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("beta.example.com"));
    try expectRuleId(dialog.rules, "rule-late");
    try expectConnectionHost(dialog.connections, "fresh.example.com", 1);
    try expectConnectionHost(dialog.connections, "beta.example.com", 2);

    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(Layer.root, dialog.layer);
    try std.testing.expect(!policy_backend.removed_was_resource);
    try std.testing.expectEqualStrings(
        "rule-late",
        policy_backend.removed_resource[0..policy_backend.removed_resource_len],
    );
    try std.testing.expectEqual(@as(usize, 1), early_fake.rule_removals);
    try std.testing.expectEqual(@as(usize, 2), early_fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 3), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 0), dialog.checkedHostCount());
    try std.testing.expect(!dialog.isHostChecked("beta.example.com"));
    try std.testing.expectEqualStrings("\u{2713} Allowed beta.example.com", dialog.success().?);
    try std.testing.expect(dialog.inlineError() == null);
}

test "NET-POL-001.I3 I8 batch allow rejects invalid flag-injection host alongside valid host" {
    // @test(NET-POL-001.I3#6b8b9d92)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"-evil.example.com\",\"count\":1}]}";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = "[]",
    });
    var policy_backend = ConflictBackend{ .fake = &fake, .conflicts_left = 0 };
    const sx = policy_backend.asBackend();
    var dialog = try NetworkDialog.init(allocator, "claude-demo");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 2), dialog.checkedHostCount());

    try dialog.handleKey(.{ .char = 'a' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_attempts);
    try std.testing.expectEqual(@as(usize, 1), policy_backend.allow_host_count);
    try std.testing.expectEqual(@as(usize, 1), fake.allow_calls);
    try std.testing.expectEqualStrings(
        "alpha.example.com",
        ConflictBackend.recordedHost(&policy_backend.allow_hosts, &policy_backend.allow_host_lens, policy_backend.allow_host_count, 0),
    );
    try std.testing.expect(!dialog.isHostChecked("alpha.example.com"));
    try std.testing.expect(dialog.isHostChecked("-evil.example.com"));
    try std.testing.expectEqual(@as(usize, 1), dialog.checkedHostCount());
    try std.testing.expectEqualStrings("\u{2713} Allowed 1/2", dialog.success().?);
    const err_text = dialog.inlineError() orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.indexOf(u8, err_text, "Allowed 1/2 (1 failed)") != null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "invalid hostname: initial hyphen") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, err_text, 0x1b) == null);
    try std.testing.expect(std.mem.indexOf(u8, err_text, "hijack") == null);
}

test "NET-APR-001.I3 NetworkDialog renderer prioritizes notice over success for partial-skip approve" {
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;
    const json =
        "[{\"id\":\"apr-ok\",\"title\":\"Valid\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"ok-allow\",\"label\":\"Allow\"},{\"id\":\"ok-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-skip\",\"title\":\"Dismiss only\",\"sandbox_name\":\"s\",\"options\":[{\"id\":\"skip-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = "{\"updated_at\":null,\"allowed\":[],\"blocked\":[]}",
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = json,
    });
    const sx = fake.asBackend();
    var dialog = try NetworkDialog.init(allocator, "s");
    defer dialog.deinit();
    try dialog.refreshFromBackend(sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try dialog.handleKey(.tab, .host_user_key, sx);
    try std.testing.expectEqual(Section.approvals, dialog.section);
    try dialog.handleKey(.{ .char = 'A' }, .host_user_key, sx);
    try dialog.handleKey(.{ .char = 'y' }, .host_user_key, sx);
    try std.testing.expectEqual(@as(usize, 1), fake.approval_responses);
    try std.testing.expect(dialog.approvals.success() != null);
    try std.testing.expect(dialog.approvals.notice() != null);
    try std.testing.expect(std.mem.indexOf(u8, dialog.notice().?, "no grant option offered") != null);

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 24, .cols = 120, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);
    var renderer = NetworkDialogRenderer.init(allocator);
    defer renderer.deinit();
    try renderer.drawIntoWindow(rootWindow(&screen), &dialog);

    const status_row: u16 = screen.height - 3;
    const line = try screenRowText(allocator, &screen, status_row);
    defer allocator.free(line);
    try std.testing.expect(std.mem.indexOf(u8, line, "skipped") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "no grant option offered") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\u{2713}") == null);
    try std.testing.expectEqual(tui.tokens.warning_color.toVaxis(), screen.readCell(2, status_row).?.style.fg);
}

test "NET-APR-001.I3 NET-POL-001.I8 SessionDialogs vaxis Key space and Shift+A toggle both checklists" {
    // @test(NET-APR-001.I3#c1d58a35)
    // @test(NET-POL-001.I8#e9c74b12)
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[" ++
        "{\"host\":\"alpha.example.com\",\"count\":1},{\"host\":\"beta.example.com\",\"count\":1}]}";
    const apr_json =
        "[{\"id\":\"apr-1\",\"title\":\"First\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"a1-allow\",\"label\":\"Allow\"},{\"id\":\"a1-dismiss\",\"label\":\"Dismiss\"}]}," ++
        "{\"id\":\"apr-2\",\"title\":\"Second\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"a2-allow\",\"label\":\"Allow\"},{\"id\":\"a2-dismiss\",\"label\":\"Dismiss\"}]}]";
    var fake = sandbox.fake_backend.FakeSbxBackend.init(.{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = apr_json,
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
    while (waited < 3000 and !(worker.summary().initialized and worker.summary().resync_generation > 0)) : (waited += 5) {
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
    const key_fn = provider.vtable.key.?;
    const space = vaxis.Key{ .codepoint = vaxis.Key.space };
    const shift_a = vaxis.Key{ .codepoint = 'a', .shifted_codepoint = 'A', .mods = .{ .shift = true } };

    open_fn(provider.ctx, &host, .approvals);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.count());
    key_fn(provider.ctx, &host, .approvals, space);
    try std.testing.expect(controller.notifs.?.approvals.isChecked("apr-1"));
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .approvals, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.notifs.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .approvals, shift_a);
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.approvals.checkedCount());

    open_fn(provider.ctx, &host, .network);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());
    key_fn(provider.ctx, &host, .network, space);
    try std.testing.expect(controller.network.?.isHostChecked("alpha.example.com"));
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.checkedHostCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.checkedHostCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 0), controller.network.?.checkedHostCount());

    key_fn(provider.ctx, &host, .network, .{ .codepoint = vaxis.Key.tab });
    key_fn(provider.ctx, &host, .network, .{ .codepoint = vaxis.Key.tab });
    try std.testing.expectEqual(Section.approvals, controller.network.?.section);
    key_fn(provider.ctx, &host, .network, space);
    try std.testing.expect(controller.network.?.approvals.isChecked("apr-1"));
    try std.testing.expectEqual(@as(usize, 1), controller.network.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.approvals.checkedCount());
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 0), controller.network.?.approvals.checkedCount());
}

const GatedNetworkBackend = struct {
    policy_log_json: []const u8,
    policy_ls_json: []const u8,
    approvals_json: []const u8,
    gate_log: std.atomic.Value(bool) = .init(false),
    gate_policies: std.atomic.Value(bool) = .init(false),
    gate_allow: std.atomic.Value(bool) = .init(false),
    gate_approve: std.atomic.Value(bool) = .init(false),
    log_entered: std.atomic.Value(usize) = .init(0),
    policies_entered: std.atomic.Value(usize) = .init(0),
    allow_entered: std.atomic.Value(usize) = .init(0),
    approve_entered: std.atomic.Value(usize) = .init(0),
    allow_calls: std.atomic.Value(usize) = .init(0),
    approve_calls: std.atomic.Value(usize) = .init(0),
    allow_budget: std.atomic.Value(usize) = .init(0),

    fn from(ctx: ?*anyopaque) *GatedNetworkBackend {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn asBackend(self: *GatedNetworkBackend) sandbox.backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn waitFlag(flag: *std.atomic.Value(bool)) void {
        while (!flag.load(.acquire)) {
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn waitBudget(budget: *std.atomic.Value(usize)) void {
        while (true) {
            const cur = budget.load(.acquire);
            if (cur > 0) {
                if (budget.cmpxchgWeak(cur, cur - 1, .acq_rel, .monotonic) == null) return;
                continue;
            }
            std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn listSandboxes(_: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.SandboxInfo) {
        const items = allocator.alloc(sandbox.backend.SandboxInfo, 0) catch return .{ .err = .{ .kind = .io_failed } };
        return .{ .ok = items };
    }
    fn loadNetworkLog(ctx: ?*anyopaque, allocator: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.NetworkLogEntry) {
        const self = from(ctx);
        _ = self.log_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_log);
        const items = sandbox.json_parsers.parsePolicyLog(allocator, self.policy_log_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }
    fn listPolicies(ctx: ?*anyopaque, allocator: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.PolicyRule) {
        const self = from(ctx);
        _ = self.policies_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_policies);
        const items = sandbox.json_parsers.parsePolicyLs(allocator, self.policy_ls_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }
    fn listApprovals(ctx: ?*anyopaque, allocator: std.mem.Allocator) sandbox.backend.Outcome([]sandbox.backend.ApprovalRequest) {
        const self = from(ctx);
        const items = sandbox.json_parsers.parseApprovalLs(allocator, self.approvals_json) catch return .{ .err = .{ .kind = .malformed_json } };
        return .{ .ok = items };
    }
    fn respondApproval(ctx: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = self.approve_entered.fetchAdd(1, .acq_rel);
        waitFlag(&self.gate_approve);
        _ = self.approve_calls.fetchAdd(1, .acq_rel);
        return .{ .ok = {} };
    }
    fn listSecrets(_: ?*anyopaque, allocator: std.mem.Allocator, _: []const u8) sandbox.backend.Outcome([]sandbox.backend.SecretEntry) {
        const items = allocator.alloc(sandbox.backend.SecretEntry, 0) catch return .{ .err = .{ .kind = .io_failed } };
        return .{ .ok = items };
    }
    fn setSecret(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) sandbox.backend.Outcome(void) {
        if (secret) |buf| buf.wipe();
        return .{ .ok = {} };
    }
    fn removeSecret(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn allowNetwork(ctx: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        const self = from(ctx);
        _ = self.allow_entered.fetchAdd(1, .acq_rel);
        if (!self.gate_allow.load(.acquire)) waitBudget(&self.allow_budget);
        _ = self.allow_calls.fetchAdd(1, .acq_rel);
        return .{ .ok = {} };
    }
    fn denyNetwork(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn removeNetworkRule(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: sandbox.backend.RemoveRuleSelector) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn removeEnvironment(_: ?*anyopaque, _: std.mem.Allocator, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn runEnvironment(_: ?*anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn execEnvironment(_: ?*anyopaque, _: std.mem.Allocator, _: []const []const u8, _: []const []const u8) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }
    fn streamEvents(_: ?*anyopaque, _: std.mem.Allocator, _: sandbox.backend.EventCallback) sandbox.backend.Outcome(void) {
        return .{ .ok = {} };
    }

    const vtable = sandbox.backend.SbxBackend.VTable{
        .listSandboxes = listSandboxes,
        .loadNetworkLog = loadNetworkLog,
        .listPolicies = listPolicies,
        .listApprovals = listApprovals,
        .respondApproval = respondApproval,
        .listSecrets = listSecrets,
        .setSecret = setSecret,
        .removeSecret = removeSecret,
        .allowNetwork = allowNetwork,
        .denyNetwork = denyNetwork,
        .removeNetworkRule = removeNetworkRule,
        .removeEnvironment = removeEnvironment,
        .runEnvironment = runEnvironment,
        .execEnvironment = execEnvironment,
        .streamEvents = streamEvents,
    };
};

fn waitForAtomicAtLeast(counter: *std.atomic.Value(usize), expected: usize) !void {
    for (0..500) |_| {
        if (counter.load(.acquire) >= expected) return;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    return error.TestTimeout;
}

fn tickUntilIdle(provider: tui.session.DialogProvider, host: *tui.session.DialogHost, busy_ptr: anytype) !void {
    const tick_fn = provider.vtable.tick.?;
    for (0..500) |_| {
        tick_fn(provider.ctx, host);
        if (busy_ptr.* == null) return;
        std.Io.sleep(std.testing.io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    return error.TestTimeout;
}

test "SessionDialogs async loader displays animated live progress for open, batch allow, and approvals" {
    const allocator = std.testing.allocator;
    const log_json =
        "{\"updated_at\":null,\"allowed\":[],\"blocked\":[{\"host\":\"alpha.example.com\",\"count\":2},{\"host\":\"beta.example.com\",\"count\":1}]}";
    const approvals_json =
        "[{\"id\":\"apr-1\",\"title\":\"Allow gamma.example.com\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"opt-allow\",\"label\":\"Allow\"},{\"id\":\"opt-dismiss\",\"label\":\"Dismiss\"}]}]";

    var gated = GatedNetworkBackend{
        .policy_log_json = log_json,
        .policy_ls_json = "{\"rules\":[]}",
        .approvals_json = approvals_json,
    };
    const sx = gated.asBackend();
    var worker_fake = sandbox.fake_backend.FakeSbxBackend.init(.{});
    const worker = try sandbox.events.EventWorker.start(allocator, worker_fake.asBackend(), .{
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
        .async_jobs = true,
        .now_ms = 0,
    };

    var controller = SessionDialogs.init();
    defer controller.deinit();
    const provider = controller.provider();
    const open_fn = provider.vtable.open.?;
    const key_fn = provider.vtable.key.?;
    const draw_fn = provider.vtable.draw.?;

    var screen = try vaxis.Screen.init(allocator, .{ .rows = 16, .cols = 88, .x_pixel = 0, .y_pixel = 0 });
    defer screen.deinit(allocator);

    // 1. Opening Network dialog shows live loader immediately before backend finishes.
    open_fn(provider.ctx, &host, .network);
    try std.testing.expect(controller.network_job != null);
    try std.testing.expect(host.dialog_busy);
    try waitForAtomicAtLeast(&gated.log_entered, 1);

    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, tui.loader.spinner_frames[0]) != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "Loading connections...") != null);
        try std.testing.expect(std.mem.indexOf(u8, text, "(no connections)") == null);
        try std.testing.expect(std.mem.indexOf(u8, text, "Processing...") != null);
    }

    // Advancing monotonic time animates the spinner frame.
    host.now_ms = tui.loader.frame_interval_ms * 3;
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, tui.loader.spinner_frames[3]) != null);
    }

    // Release policy log -> worker transitions to loading active rules.
    gated.gate_log.store(true, .release);
    try waitForAtomicAtLeast(&gated.policies_entered, 1);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Loading active rules...") != null);
    }

    // Release policies -> job finishes on tick and populates connections.
    gated.gate_policies.store(true, .release);
    try tickUntilIdle(provider, &host, &controller.network_job);
    try std.testing.expect(host.needs_redraw);
    try std.testing.expect(!controller.network.?.loading.isActive());
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.connectionCount());

    // 2. Check both hosts and press 'a' -> batch allow shows live 1/2 -> 2/2 progress.
    const shift_a = vaxis.Key{ .codepoint = 'a', .shifted_codepoint = 'A', .mods = .{ .shift = true } };
    key_fn(provider.ctx, &host, .network, shift_a);
    try std.testing.expectEqual(@as(usize, 2), controller.network.?.checkedHostCount());
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'a' });
    try std.testing.expect(controller.network_job != null);
    try waitForAtomicAtLeast(&gated.allow_entered, 1);

    // Extra keys while busy are ignored.
    key_fn(provider.ctx, &host, .network, .{ .codepoint = 'm' });
    try std.testing.expectEqual(Layer.root, controller.network.?.layer);

    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Allowing 1/2: alpha.example.com...") != null);
    }

    // Release first host -> worker moves to host 2/2.
    _ = gated.allow_budget.fetchAdd(1, .acq_rel);
    try waitForAtomicAtLeast(&gated.allow_entered, 2);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Allowing 2/2: beta.example.com...") != null);
    }

    // Release second host -> completes and renders green summary.
    _ = gated.allow_budget.fetchAdd(1, .acq_rel);
    try tickUntilIdle(provider, &host, &controller.network_job);
    try std.testing.expectEqual(@as(usize, 2), gated.allow_calls.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), controller.network.?.checkedHostCount());
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .network));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "\u{2713} Allowed 2/2") != null);
    }

    // 3. Approvals dialog async open + approve shows loader and updates counters.
    open_fn(provider.ctx, &host, .approvals);
    try tickUntilIdle(provider, &host, &controller.approvals_job);
    try std.testing.expectEqual(@as(usize, 1), controller.notifs.?.approvals.count());

    key_fn(provider.ctx, &host, .approvals, .{ .codepoint = 'y' });
    try std.testing.expect(controller.approvals_job != null);
    try waitForAtomicAtLeast(&gated.approve_entered, 1);
    try std.testing.expect(draw_fn(provider.ctx, &host, rootWindow(&screen), .approvals));
    {
        const text = try gatherScreen(allocator, &screen);
        defer allocator.free(text);
        try std.testing.expect(std.mem.indexOf(u8, text, "Approving Allow gamma.example.com...") != null);
    }
    gated.gate_approve.store(true, .release);
    try tickUntilIdle(provider, &host, &controller.approvals_job);
    try std.testing.expectEqual(@as(usize, 1), gated.approve_calls.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), controller.notifs.?.approvals.count());
    try std.testing.expectEqual(@as(u32, 0), bar.open_approvals);

    provider.vtable.shutdown.?(provider.ctx);
}

const ConflictBackend = support.ConflictBackend;
