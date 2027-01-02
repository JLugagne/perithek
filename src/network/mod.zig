const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");
pub const tui = @import("tui");

/// Network domain module (NET-APR-001, NET-NTF-001, NET-POL-001).
pub const domain_name = "network";

/// Approval inspection and explicit host-user response state (`NET-APR-001`).
pub const approvals = @import("approvals.zig");
/// Bounded deduplicated notification feed (`NET-NTF-001`).
pub const notifications = @import("notifications.zig");
/// Notifications and Approvals modal dialog and vaxis renderer.
pub const notifs_dialog = @import("notifs_dialog.zig");
/// Network policy scope classification, conflict resolution and host actions.
pub const policy = @import("policy.zig");
/// Network modal dialog state machine, vaxis renderer and session provider.
pub const network_dialog = @import("network_dialog.zig");
/// Session-scoped dialog controller wiring network dialogs into `tui.session`.
pub const SessionDialogs = network_dialog.SessionDialogs;

test {
    _ = approvals;
    _ = notifications;
    _ = notifs_dialog;
    _ = policy;
    _ = network_dialog;
    _ = @import("network_dialog_tests.zig");
    _ = @import("network_dialog_session_tests.zig");
    _ = @import("network_dialog_overlay_tests.zig");
}

test "network: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("network", domain_name);
    try std.testing.expectEqualStrings("tui", tui.domain_name);
}

fn readFixture(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

test "network: fixture contract loads both ground-truth approval ls captures" {
    // @test(NET-APR-001.I1#e781e5c2)
    // @test(NET-APR-001.I2#0a683dc0)
    // @test(NET-APR-001.I3#c1d58a35)
    const allocator = std.testing.allocator;

    const real_json = try readFixture(allocator, "testdata/sbx/json/real_v054_approval_ls.json");
    defer allocator.free(real_json);
    var real_fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = real_json });
    var real_store = try approvals.ApprovalStore.init(allocator, "claude-capsilo");
    defer real_store.deinit();
    try real_store.loadFromBackend(real_fake.asBackend());
    try std.testing.expectEqual(@as(usize, 2), real_store.count());
    for (0..real_store.count()) |i| {
        const item = real_store.itemAt(i).?;
        try std.testing.expectEqualStrings("network:", item.id()[0..8]);
        try std.testing.expectEqual(@as(usize, 1), approvals.grantOptionCount(&item.request));
        try std.testing.expectEqualStrings("allow", approvals.nthGrantOption(&item.request, 0).?.id);
        try std.testing.expectEqualStrings("dismiss", approvals.dismissOption(&item.request).?.id);
    }

    const multi_json = try readFixture(allocator, "testdata/sbx/json/approval_ls.json");
    defer allocator.free(multi_json);
    var multi_fake = sandbox.fake_backend.FakeSbxBackend.init(.{ .approvals_json = multi_json });
    var demo_store = try approvals.ApprovalStore.init(allocator, "claude-demo");
    defer demo_store.deinit();
    try demo_store.loadFromBackend(multi_fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), demo_store.count());
    const demo_item = demo_store.itemAt(0).?;
    try std.testing.expectEqualStrings("apr-123", demo_item.id());
    try std.testing.expectEqual(@as(usize, 2), approvals.grantOptionCount(&demo_item.request));
    try std.testing.expectEqualStrings("opt-allow-once", approvals.nthGrantOption(&demo_item.request, 0).?.id);
    try std.testing.expectEqualStrings("opt-allow-persist", approvals.nthGrantOption(&demo_item.request, 1).?.id);
    try std.testing.expectEqualStrings("opt-dismiss", approvals.dismissOption(&demo_item.request).?.id);

    var dev_store = try approvals.ApprovalStore.init(allocator, "opencode-api-dev");
    defer dev_store.deinit();
    try dev_store.loadFromBackend(multi_fake.asBackend());
    try std.testing.expectEqual(@as(usize, 1), dev_store.count());
    const dev_item = dev_store.itemAt(0).?;
    try std.testing.expectEqualStrings("apr-456", dev_item.id());
    try std.testing.expectEqual(@as(usize, 1), approvals.grantOptionCount(&dev_item.request));
    try std.testing.expect(approvals.dismissOption(&dev_item.request) == null);
}

const FeedPropertyStats = struct {
    var max_len_reached: usize = 0;
    var tail_evictions: usize = 0;
    var dedups: usize = 0;
    var diagnostics: usize = 0;
    var acks: usize = 0;
    var clears: usize = 0;
};

test "network property: NotificationFeed bounded dedup under randomized mixed flood" {
    // @test(NET-NTF-001.I1#ce1e7daa)
    // @test(NET-NTF-001.I2#249f358b)
    // @test(NET-NTF-001.I3#61ceda1e)
    // @test(NET-NTF-001.I4#0856a3be)
    // @test(NET-NTF-001.I5#fb24092c)
    const testutil = @import("testutil");
    FeedPropertyStats.max_len_reached = 0;
    FeedPropertyStats.tail_evictions = 0;
    FeedPropertyStats.dedups = 0;
    FeedPropertyStats.diagnostics = 0;
    FeedPropertyStats.acks = 0;
    FeedPropertyStats.clears = 0;

    const Runner = struct {
        const hot_hosts = [_][]const u8{
            "alpha.example.com",
            "beta.example.com",
            "gamma.example.com",
            "delta.example.com",
            "epsilon.example.net",
            "zeta.example.org",
            "api.github.com",
            "raw.githubusercontent.com",
            "cdn.example.org",
            "edge.example.net",
            "one.example.com",
            "two.example.com",
        };
        const distinct_host_count: usize = 400;

        const UniqueChecker = struct {
            const key_space = hot_hosts.len + distinct_host_count + 1;
            stamps: [key_space]u32 = @splat(0),
            generation: u32 = 0,

            fn idFor(key: []const u8) !usize {
                if (std.mem.eql(u8, key, "<unknown>")) return hot_hosts.len + distinct_host_count;
                const suffix = ".example.com";
                if (key.len > 1 + suffix.len and key[0] == 'h' and std.mem.endsWith(u8, key, suffix)) {
                    const digits = key[1 .. key.len - suffix.len];
                    var value: usize = 0;
                    var valid = digits.len > 0;
                    for (digits) |d| {
                        if (!std.ascii.isDigit(d)) {
                            valid = false;
                            break;
                        }
                        value = value * 10 + (d - '0');
                    }
                    if (valid and value < distinct_host_count) return hot_hosts.len + value;
                }
                for (hot_hosts, 0..) |hot, idx| {
                    if (std.mem.eql(u8, key, hot)) return idx;
                }
                return error.UnrecognizedDedupKey;
            }

            fn check(self: *UniqueChecker, feed: *const notifications.NotificationFeed) !void {
                self.generation +%= 1;
                if (self.generation == 0) {
                    self.stamps = @splat(0);
                    self.generation = 1;
                }
                for (0..feed.len) |i| {
                    const entry = &feed.slots[feed.order[i]];
                    if (entry.kind != .blocked_host) continue;
                    const id = try idFor(entry.dedupKey());
                    if (self.stamps[id] == self.generation) return error.DuplicateBlockedHost;
                    self.stamps[id] = self.generation;
                }
            }
        };

        fn checkAllowInvariant(feed: *const notifications.NotificationFeed) !void {
            if (feed.selectedEntry()) |entry| {
                const allow = feed.selectedAllowHost();
                if (entry.kind != .blocked_host or std.mem.eql(u8, entry.text(), "<unknown>")) {
                    try std.testing.expect(allow == null);
                } else {
                    const host = allow orelse return error.MissingAllowHost;
                    try std.testing.expectEqualStrings(entry.text(), host);
                    try std.testing.expect(!std.mem.eql(u8, host, "<unknown>"));
                    security.input.validateHostname(host) catch return error.InvalidAllowHost;
                }
            } else {
                try std.testing.expect(feed.selectedAllowHost() == null);
            }
        }

        const TailInfo = struct { kind: notifications.Kind, key_len: usize, text_len: usize };

        fn captureTail(
            feed: *const notifications.NotificationFeed,
            tail_key_buf: *[notifications.max_text_bytes]u8,
            tail_text_buf: *[notifications.max_text_bytes]u8,
        ) TailInfo {
            const tail = feed.entryAt(feed.len - 1).?;
            const key = tail.dedupKey();
            @memcpy(tail_key_buf[0..key.len], key);
            const text = tail.text();
            @memcpy(tail_text_buf[0..text.len], text);
            return .{ .kind = tail.kind, .key_len = key.len, .text_len = text.len };
        }

        fn checkEvictedTail(
            feed: *const notifications.NotificationFeed,
            tail_slot: u16,
            tail_info: TailInfo,
            tail_key_buf: *const [notifications.max_text_bytes]u8,
            tail_text_buf: *const [notifications.max_text_bytes]u8,
        ) !void {
            try std.testing.expectEqual(notifications.capacity, feed.len);
            try std.testing.expectEqual(tail_slot, feed.order[0]);
            for (1..feed.len) |i| {
                const entry = feed.entryAt(i).?;
                if (tail_info.kind == .blocked_host) {
                    if (entry.kind == .blocked_host) {
                        try std.testing.expect(!std.mem.eql(u8, entry.dedupKey(), tail_key_buf[0..tail_info.key_len]));
                    }
                } else {
                    if (entry.kind == .diagnostic) {
                        try std.testing.expect(!std.mem.eql(u8, entry.text(), tail_text_buf[0..tail_info.text_len]));
                    }
                }
            }
        }

        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var feed = notifications.NotificationFeed{};
            var unique_checker = UniqueChecker{};
            const ops = rng.intRangeAtMost(usize, 450, 550);
            var it: usize = 0;
            while (it < ops) : (it += 1) {
                const len_before = feed.len;
                const selected_before = feed.selected;
                const tail_slot_before: u16 = if (len_before == notifications.capacity) feed.order[notifications.capacity - 1] else 0;
                var tail_key_buf: [notifications.max_text_bytes]u8 = undefined;
                var tail_text_buf: [notifications.max_text_bytes]u8 = undefined;
                var tail_info: TailInfo = .{
                    .kind = .diagnostic,
                    .key_len = 0,
                    .text_len = 0,
                };
                if (len_before == notifications.capacity) {
                    tail_info = captureTail(&feed, &tail_key_buf, &tail_text_buf);
                }

                const choice = rng.uintLessThan(u16, 1000);
                if (choice < 640) {
                    var host_buf: [96]u8 = undefined;
                    var key_buf: [64]u8 = undefined;
                    var host: []const u8 = undefined;
                    var expected_key: []const u8 = undefined;
                    var expect_unknown = false;
                    const host_roll = rng.uintLessThan(u16, 100);
                    if (host_roll < 13) {
                        const base = hot_hosts[rng.uintLessThan(usize, hot_hosts.len)];
                        expected_key = base;
                        host = if (rng.boolean())
                            try std.fmt.bufPrint(&host_buf, "{s}:{d}", .{ base, 400 + rng.uintLessThan(u16, 100) })
                        else
                            base;
                    } else if (host_roll < 15) {
                        expect_unknown = true;
                        expected_key = "<unknown>";
                        host = if (rng.boolean()) "" else "\x1b[31m\x07";
                    } else {
                        const idx = rng.uintLessThan(usize, distinct_host_count);
                        expected_key = try std.fmt.bufPrint(&key_buf, "h{d}.example.com", .{idx});
                        host = if (rng.boolean())
                            try std.fmt.bufPrint(&host_buf, "{s}:{d}", .{ expected_key, 400 + rng.uintLessThan(u16, 100) })
                        else
                            expected_key;
                    }

                    var prev_count: ?u64 = null;
                    var prev_pos: ?usize = null;
                    for (0..feed.len) |pos| {
                        const entry = feed.entryAt(pos).?;
                        if (entry.kind == .blocked_host and std.mem.eql(u8, entry.dedupKey(), expected_key)) {
                            prev_count = entry.count;
                            prev_pos = pos;
                            break;
                        }
                    }

                    const ts: u64 = @intCast(it);
                    try feed.pushBlocked(allocator, host, ts, if (rng.boolean()) "reason" else null);
                    try std.testing.expect(feed.len <= notifications.capacity);
                    try std.testing.expect(feed.len > 0);
                    const head = feed.entryAt(0).?;
                    try std.testing.expectEqual(notifications.Kind.blocked_host, head.kind);
                    try std.testing.expectEqualStrings(expected_key, head.dedupKey());
                    if (expect_unknown) {
                        try std.testing.expectEqualStrings("<unknown>", head.text());
                    } else {
                        try std.testing.expectEqualStrings(host, head.text());
                    }
                    const expected_count: u64 = if (prev_count) |count| count +| 1 else 1;
                    try std.testing.expectEqual(expected_count, head.count);
                    try std.testing.expectEqual(ts, head.timestamp);
                    if (prev_count != null) {
                        FeedPropertyStats.dedups += 1;
                        try std.testing.expectEqual(len_before, feed.len);
                        if (len_before == notifications.capacity) {
                            if (prev_pos.? == notifications.capacity - 1) {
                                try std.testing.expectEqual(tail_slot_before, feed.order[0]);
                            } else {
                                try std.testing.expectEqual(tail_slot_before, feed.order[notifications.capacity - 1]);
                            }
                        }
                    } else if (len_before == notifications.capacity) {
                        FeedPropertyStats.tail_evictions += 1;
                        try checkEvictedTail(&feed, tail_slot_before, tail_info, &tail_key_buf, &tail_text_buf);
                    } else {
                        try std.testing.expectEqual(len_before + 1, feed.len);
                    }
                } else if (choice < 840) {
                    var msg_buf: [128]u8 = undefined;
                    const msg = try std.fmt.bufPrint(&msg_buf, "diag {d} \x1b[31m{d}\x07\n", .{ it, rng.uintLessThan(u16, 1000) });
                    const ts: u64 = @intCast(it);
                    try feed.pushDiagnostic(allocator, msg, ts);
                    FeedPropertyStats.diagnostics += 1;
                    try std.testing.expect(feed.len <= notifications.capacity);
                    try std.testing.expect(feed.len > 0);
                    const head = feed.entryAt(0).?;
                    try std.testing.expectEqual(notifications.Kind.diagnostic, head.kind);
                    try std.testing.expectEqual(ts, head.timestamp);
                    try std.testing.expect(std.mem.indexOfScalar(u8, head.text(), 0x1b) == null);
                    try std.testing.expect(std.mem.indexOfScalar(u8, head.text(), 0x07) == null);
                    try std.testing.expect(std.mem.indexOfScalar(u8, head.text(), '\n') == null);
                    if (len_before == notifications.capacity) {
                        FeedPropertyStats.tail_evictions += 1;
                        try checkEvictedTail(&feed, tail_slot_before, tail_info, &tail_key_buf, &tail_text_buf);
                    } else {
                        try std.testing.expectEqual(len_before + 1, feed.len);
                    }
                } else if (choice < 920) {
                    if (rng.boolean()) {
                        const expected_selected = if (len_before == 0) 0 else @min(selected_before + 1, len_before - 1);
                        feed.moveDown();
                        try std.testing.expectEqual(expected_selected, feed.selected);
                    } else {
                        const expected_selected = if (len_before == 0) 0 else if (selected_before > 0) selected_before - 1 else 0;
                        feed.moveUp();
                        try std.testing.expectEqual(expected_selected, feed.selected);
                    }
                    try std.testing.expectEqual(len_before, feed.len);
                } else if (choice < 999) {
                    const removed = feed.acknowledgeSelected();
                    if (len_before == 0) {
                        try std.testing.expect(!removed);
                        try std.testing.expectEqual(@as(usize, 0), feed.len);
                        try std.testing.expectEqual(@as(usize, 0), feed.selected);
                    } else {
                        try std.testing.expect(removed);
                        FeedPropertyStats.acks += 1;
                        const new_len = len_before - 1;
                        try std.testing.expectEqual(new_len, feed.len);
                        const expected_selected = if (new_len == 0) 0 else @min(selected_before, new_len - 1);
                        try std.testing.expectEqual(expected_selected, feed.selected);
                    }
                } else {
                    feed.clearAll();
                    FeedPropertyStats.clears += 1;
                    try std.testing.expectEqual(@as(usize, 0), feed.len);
                    try std.testing.expectEqual(@as(usize, 0), feed.selected);
                }

                try std.testing.expect(feed.len <= notifications.capacity);
                if (feed.len > FeedPropertyStats.max_len_reached) FeedPropertyStats.max_len_reached = feed.len;
                if (feed.len == 0) {
                    try std.testing.expectEqual(@as(usize, 0), feed.selected);
                } else {
                    try std.testing.expect(feed.selected < feed.len);
                }
                try unique_checker.check(&feed);
                try checkAllowInvariant(&feed);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
    try std.testing.expectEqual(notifications.capacity, FeedPropertyStats.max_len_reached);
    try std.testing.expect(FeedPropertyStats.tail_evictions > 0);
    try std.testing.expect(FeedPropertyStats.dedups > 0);
    try std.testing.expect(FeedPropertyStats.diagnostics > 0);
    try std.testing.expect(FeedPropertyStats.acks > 0);
    try std.testing.expect(FeedPropertyStats.clears > 0);
}
