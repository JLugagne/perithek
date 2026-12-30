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

test {
    _ = approvals;
    _ = notifications;
    _ = notifs_dialog;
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
    // @test(NET-APR-001.I3#15dcfa15)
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

test "network property: NotificationFeed bounded dedup under randomized mixed flood" {
    // @test(NET-NTF-001.I1#ce1e7daa)
    // @test(NET-NTF-001.I2#249f358b)
    // @test(NET-NTF-001.I3#61ceda1e)
    // @test(NET-NTF-001.I4#0856a3be)
    // @test(NET-NTF-001.I5#fb24092c)
    const testutil = @import("testutil");
    const Runner = struct {
        const host_pool = [_][]const u8{
            "alpha.example.com",
            "beta.example.com",
            "gamma.example.com",
            "delta.example.com",
            "api.github.com",
            "raw.githubusercontent.com",
            "edge.example.net",
            "cdn.example.org",
        };

        fn checkUniqueBlocked(feed: *const notifications.NotificationFeed) !void {
            var seen: [host_pool.len]bool = @splat(false);
            for (0..feed.len) |i| {
                const entry = feed.entryAt(i).?;
                if (entry.kind != .blocked_host) continue;
                var matched = false;
                for (host_pool, 0..) |pool_host, hi| {
                    if (std.mem.eql(u8, entry.dedupKey(), pool_host)) {
                        try std.testing.expect(!seen[hi]);
                        seen[hi] = true;
                        matched = true;
                        break;
                    }
                }
                try std.testing.expect(matched);
            }
        }

        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var feed = notifications.NotificationFeed{};
            const ops = rng.intRangeAtMost(usize, 501, 560);
            var it: usize = 0;
            while (it < ops) : (it += 1) {
                const choice = rng.uintLessThan(u8, 100);
                if (choice < 55) {
                    const idx = rng.uintLessThan(usize, host_pool.len);
                    var host_buf: [128]u8 = undefined;
                    const host = if (rng.boolean())
                        try std.fmt.bufPrint(&host_buf, "{s}:{d}", .{ host_pool[idx], 400 + rng.uintLessThan(u16, 100) })
                    else
                        host_pool[idx];

                    var prev_count: ?u64 = null;
                    for (0..feed.len) |fi| {
                        const entry = feed.entryAt(fi).?;
                        if (entry.kind == .blocked_host and std.mem.eql(u8, entry.dedupKey(), host_pool[idx])) {
                            prev_count = entry.count;
                            break;
                        }
                    }
                    const was_full_distinct = feed.len == notifications.capacity and prev_count == null;
                    var old_tail_is_blocked = false;
                    var old_tail_buf: [notifications.max_text_bytes]u8 = undefined;
                    var old_tail_len: usize = 0;
                    if (was_full_distinct) {
                        const tail = feed.entryAt(feed.len - 1).?;
                        if (tail.kind == .blocked_host and !std.mem.eql(u8, tail.dedupKey(), host_pool[idx])) {
                            old_tail_is_blocked = true;
                            const key = tail.dedupKey();
                            @memcpy(old_tail_buf[0..key.len], key);
                            old_tail_len = key.len;
                        }
                    }

                    const ts: u64 = @intCast(it);
                    try feed.pushBlocked(allocator, host, ts, if (rng.boolean()) "reason" else null);
                    try std.testing.expect(feed.len <= notifications.capacity);
                    try std.testing.expect(feed.len > 0);
                    const head = feed.entryAt(0).?;
                    try std.testing.expectEqual(notifications.Kind.blocked_host, head.kind);
                    try std.testing.expectEqualStrings(host_pool[idx], head.dedupKey());
                    const expected_count: u64 = if (prev_count) |c| c +| 1 else 1;
                    try std.testing.expectEqual(expected_count, head.count);
                    try std.testing.expectEqual(ts, head.timestamp);
                    if (was_full_distinct and old_tail_is_blocked) {
                        for (0..feed.len) |fi| {
                            const entry = feed.entryAt(fi).?;
                            if (entry.kind == .blocked_host) {
                                try std.testing.expect(!std.mem.eql(u8, entry.dedupKey(), old_tail_buf[0..old_tail_len]));
                            }
                        }
                    }
                } else if (choice < 80) {
                    var msg_buf: [128]u8 = undefined;
                    const msg = try std.fmt.bufPrint(&msg_buf, "diag {d} \x1b[31m{d}\x07\n", .{ it, rng.uintLessThan(u16, 1000) });
                    try feed.pushDiagnostic(allocator, msg, @intCast(it));
                    try std.testing.expect(feed.len <= notifications.capacity);
                    try std.testing.expect(feed.len > 0);
                    const head = feed.entryAt(0).?;
                    try std.testing.expectEqual(notifications.Kind.diagnostic, head.kind);
                    try std.testing.expect(std.mem.indexOfScalar(u8, head.text(), 0x1b) == null);
                    try std.testing.expect(std.mem.indexOfScalar(u8, head.text(), 0x07) == null);
                    try std.testing.expect(std.mem.indexOfScalar(u8, head.text(), '\n') == null);
                } else if (choice < 88) {
                    if (rng.boolean()) feed.moveDown() else feed.moveUp();
                } else if (choice < 94) {
                    _ = feed.acknowledgeSelected();
                } else {
                    feed.clearAll();
                    try std.testing.expectEqual(@as(usize, 0), feed.len);
                    try std.testing.expectEqual(@as(usize, 0), feed.selected);
                    continue;
                }

                if (feed.len == 0) {
                    try std.testing.expectEqual(@as(usize, 0), feed.selected);
                } else {
                    try std.testing.expect(feed.selected < feed.len);
                }
                if (it % 64 == 63) try checkUniqueBlocked(&feed);
            }
            try checkUniqueBlocked(&feed);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}
