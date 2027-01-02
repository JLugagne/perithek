const std = @import("std");
const security = @import("security");
const sandbox = @import("sandbox");

/// Fixed notification ring capacity (`NET-NTF-001.I1`).
pub const capacity: usize = 256;
/// Maximum stored sanitized text bytes per entry.
pub const max_text_bytes: usize = 512;
/// Maximum stored sanitized reason bytes per blocked entry.
pub const max_reason_bytes: usize = 96;

/// Notification entry kind.
pub const Kind = enum {
    blocked_host,
    diagnostic,
};

/// Explicit error set for notification feed mutations.
pub const Error = error{OutOfMemory};

/// One fixed-capacity notification entry stored inline (no heap strings).
pub const Entry = struct {
    kind: Kind = .diagnostic,
    count: u64 = 1,
    timestamp: u64 = 0,
    text_buf: [max_text_bytes]u8 = @splat(0),
    text_len: u16 = 0,
    dedup_buf: [max_text_bytes]u8 = @splat(0),
    dedup_len: u16 = 0,
    reason_buf: [max_reason_bytes]u8 = @splat(0),
    reason_len: u16 = 0,
    next_free: ?u16 = null,

    /// Sanitized display text (host for blocked entries or single-line diagnostic message).
    pub fn text(self: *const Entry) []const u8 {
        return self.text_buf[0..self.text_len];
    }

    /// Normalized dedup key for blocked entries (empty for diagnostics).
    pub fn dedupKey(self: *const Entry) []const u8 {
        return self.dedup_buf[0..self.dedup_len];
    }

    /// Sanitized optional reason for blocked entries.
    pub fn reason(self: *const Entry) []const u8 {
        return self.reason_buf[0..self.reason_len];
    }

    /// Format the entry into `buffer`: blocked entries as `"<host> blocked x<N>"`,
    /// diagnostics as their sanitized single-line message.
    /// @implements(NET-NTF-001#1d8f1e2f)
    /// @implements(NET-NTF-001.I4#0856a3be)
    pub fn formatLine(self: *const Entry, buffer: []u8) []const u8 {
        if (self.kind == .blocked_host) {
            return std.fmt.bufPrint(buffer, "{s} blocked x{d}", .{ self.text(), self.count }) catch blk: {
                const n = @min(buffer.len, self.text_len);
                @memcpy(buffer[0..n], self.text_buf[0..n]);
                break :blk buffer[0..n];
            };
        }
        const n = @min(buffer.len, self.text_len);
        @memcpy(buffer[0..n], self.text_buf[0..n]);
        return buffer[0..n];
    }
};

const initial_slots: [capacity]Entry = blk: {
    var arr: [capacity]Entry = @splat(Entry{});
    for (0..capacity) |i| {
        arr[i].next_free = if (i + 1 < capacity) @intCast(i + 1) else null;
    }
    break :blk arr;
};

fn truncateUtf8(text: []const u8, max_len: usize) []const u8 {
    if (text.len <= max_len) return text;
    var i: usize = 0;
    while (i < text.len) {
        const seq_len = std.unicode.utf8ByteSequenceLength(text[i]) catch 1;
        if (seq_len == 0 or i + seq_len > text.len) break;
        if (i + seq_len > max_len) break;
        i += seq_len;
    }
    return text[0..i];
}

fn copyBounded(dest: []u8, value: []const u8) usize {
    const clipped = truncateUtf8(value, dest.len);
    @memcpy(dest[0..clipped.len], clipped);
    if (clipped.len < dest.len) @memset(dest[clipped.len..], 0);
    return clipped.len;
}

/// Fixed-capacity 256-entry deduplicated notification feed (`NET-NTF-001`).
/// Entries store all text inline so memory stays constant under floods.
/// @implements(NET-NTF-001#1d8f1e2f)
/// @implements(NET-NTF-001.I1#ce1e7daa)
/// @implements(NET-NTF-001.I2#249f358b)
/// @implements(NET-NTF-001.I3#61ceda1e)
/// @implements(NET-NTF-001.I4#0856a3be)
/// @implements(NET-NTF-001.I5#fb24092c)
/// @implements(NET-NTF-001.E1#daeff7cb)
pub const NotificationFeed = struct {
    slots: [capacity]Entry = initial_slots,
    order: [capacity]u16 = @splat(0),
    len: usize = 0,
    selected: usize = 0,
    free_head: ?u16 = 0,

    /// Construct an empty feed.
    pub fn init() NotificationFeed {
        return .{};
    }

    fn allocSlot(self: *NotificationFeed) ?u16 {
        const idx = self.free_head orelse return null;
        self.free_head = self.slots[idx].next_free;
        self.slots[idx].next_free = null;
        return idx;
    }

    fn freeSlot(self: *NotificationFeed, idx: u16) void {
        self.slots[idx].next_free = self.free_head;
        self.free_head = idx;
    }

    fn clampSelection(self: *NotificationFeed) void {
        if (self.len == 0) {
            self.selected = 0;
        } else if (self.selected >= self.len) {
            self.selected = self.len - 1;
        }
    }

    fn insertHead(self: *NotificationFeed, slot: u16) void {
        var i = self.len;
        while (i > 0) : (i -= 1) {
            self.order[i] = self.order[i - 1];
        }
        self.order[0] = slot;
        self.len += 1;
    }

    fn promoteToHead(self: *NotificationFeed, position: usize) void {
        if (position == 0) return;
        const moved = self.order[position];
        var i = position;
        while (i > 0) : (i -= 1) {
            self.order[i] = self.order[i - 1];
        }
        self.order[0] = moved;
    }

    fn evictTailIfFull(self: *NotificationFeed) void {
        if (self.len < capacity) return;
        const tail_slot = self.order[capacity - 1];
        self.len -= 1;
        self.freeSlot(tail_slot);
        self.clampSelection();
    }

    fn resetEntry(slot: *Entry, kind: Kind, timestamp: u64) void {
        slot.* = .{
            .kind = kind,
            .count = 1,
            .timestamp = timestamp,
            .next_free = null,
        };
    }

    /// Push (or deduplicate and promote) a blocked-host alert.
    /// @implements(NET-NTF-001.I2#249f358b)
    /// @implements(NET-NTF-001.I3#61ceda1e)
    pub fn pushBlocked(
        self: *NotificationFeed,
        allocator: std.mem.Allocator,
        host: []const u8,
        timestamp: u64,
        reason: ?[]const u8,
    ) Error!void {
        const cleaned = security.display.sanitizeUiText(allocator, host) catch return error.OutOfMemory;
        defer allocator.free(cleaned);
        var cleaned_reason: ?[]u8 = null;
        defer if (cleaned_reason) |value| allocator.free(value);
        if (reason) |raw_reason| {
            cleaned_reason = security.display.sanitizeUiText(allocator, raw_reason) catch return error.OutOfMemory;
        }

        const display_src = if (cleaned.len == 0) "<unknown>" else truncateUtf8(cleaned, max_text_bytes);
        const dedup_src = sandbox.resync.normalizeBaselineHost(display_src);

        var found_position: ?usize = null;
        for (0..self.len) |pos| {
            const entry = &self.slots[self.order[pos]];
            if (entry.kind == .blocked_host and std.mem.eql(u8, entry.dedupKey(), dedup_src)) {
                found_position = pos;
                break;
            }
        }

        if (found_position) |pos| {
            const entry = &self.slots[self.order[pos]];
            entry.count +|= 1;
            entry.timestamp = timestamp;
            entry.text_len = @intCast(copyBounded(&entry.text_buf, display_src));
            entry.dedup_len = @intCast(copyBounded(&entry.dedup_buf, dedup_src));
            if (cleaned_reason) |value| {
                entry.reason_len = @intCast(copyBounded(&entry.reason_buf, value));
            } else {
                entry.reason_len = 0;
                @memset(&entry.reason_buf, 0);
            }
            self.promoteToHead(pos);
            self.clampSelection();
            return;
        }

        self.evictTailIfFull();
        const slot_idx = self.allocSlot() orelse return error.OutOfMemory;
        const entry = &self.slots[slot_idx];
        resetEntry(entry, .blocked_host, timestamp);
        entry.text_len = @intCast(copyBounded(&entry.text_buf, display_src));
        entry.dedup_len = @intCast(copyBounded(&entry.dedup_buf, dedup_src));
        if (cleaned_reason) |value| {
            entry.reason_len = @intCast(copyBounded(&entry.reason_buf, value));
        }
        self.insertHead(slot_idx);
        self.clampSelection();
    }

    /// Push a sanitized single-line diagnostic notification with no host allow target.
    /// @implements(NET-NTF-001.I4#0856a3be)
    pub fn pushDiagnostic(
        self: *NotificationFeed,
        allocator: std.mem.Allocator,
        message: []const u8,
        timestamp: u64,
    ) Error!void {
        const cleaned = security.display.sanitizeUiText(allocator, message) catch return error.OutOfMemory;
        defer allocator.free(cleaned);
        const display_src = truncateUtf8(cleaned, max_text_bytes);

        self.evictTailIfFull();
        const slot_idx = self.allocSlot() orelse return error.OutOfMemory;
        const entry = &self.slots[slot_idx];
        resetEntry(entry, .diagnostic, timestamp);
        entry.text_len = @intCast(copyBounded(&entry.text_buf, display_src));
        self.insertHead(slot_idx);
        self.clampSelection();
    }

    /// Return the entry at ordered position `index` (0 = head), or null.
    pub fn entryAt(self: *const NotificationFeed, index: usize) ?*const Entry {
        if (index >= self.len) return null;
        return &self.slots[self.order[index]];
    }

    /// Return the currently selected entry, or null when empty.
    pub fn selectedEntry(self: *const NotificationFeed) ?*const Entry {
        return self.entryAt(self.selected);
    }

    /// Move selection toward the head (k / Up).
    pub fn moveUp(self: *NotificationFeed) void {
        if (self.len == 0) {
            self.selected = 0;
            return;
        }
        if (self.selected > 0) self.selected -= 1;
    }

    /// Move selection toward the tail (j / Down).
    pub fn moveDown(self: *NotificationFeed) void {
        if (self.len == 0) {
            self.selected = 0;
            return;
        }
        if (self.selected + 1 < self.len) self.selected += 1;
    }

    /// Move selection by `delta` rows, clamped to valid bounds.
    pub fn moveBy(self: *NotificationFeed, delta: isize) void {
        if (self.len == 0) {
            self.selected = 0;
            return;
        }
        const last: isize = @intCast(self.len - 1);
        const current: isize = @intCast(self.selected);
        self.selected = @intCast(std.math.clamp(current + delta, 0, last));
    }

    /// Remove the selected entry and clamp the cursor; returns false when empty.
    /// @implements(NET-NTF-001.I5#fb24092c)
    pub fn acknowledgeSelected(self: *NotificationFeed) bool {
        if (self.len == 0) return false;
        const pos = self.selected;
        const slot_idx = self.order[pos];
        var i = pos;
        while (i + 1 < self.len) : (i += 1) {
            self.order[i] = self.order[i + 1];
        }
        self.len -= 1;
        self.freeSlot(slot_idx);
        self.clampSelection();
        return true;
    }

    /// Clear all notification entries.
    /// @implements(NET-NTF-001.I5#fb24092c)
    pub fn clearAll(self: *NotificationFeed) void {
        for (0..self.len) |i| {
            self.freeSlot(self.order[i]);
        }
        self.len = 0;
        self.selected = 0;
    }

    /// Host allow target for the selected entry, or null for diagnostics/empty feed.
    /// @implements(NET-NTF-001.I4#0856a3be)
    /// @implements(NET-NTF-001.I5#fb24092c)
    pub fn selectedAllowHost(self: *const NotificationFeed) ?[]const u8 {
        const entry = self.selectedEntry() orelse return null;
        if (entry.kind != .blocked_host) return null;
        const host = entry.text();
        if (std.mem.eql(u8, host, "<unknown>")) return null;
        security.input.validateHostname(host) catch return null;
        return host;
    }
};

test "NET-NTF-001.I1 fixed capacity 256 under a flood of distinct hosts" {
    // @test(NET-NTF-001.I1#ce1e7daa)
    const allocator = std.testing.allocator;
    var feed = NotificationFeed{};
    try std.testing.expectEqual(@as(usize, 256), capacity);

    var host_buf: [64]u8 = undefined;
    for (0..1000) |i| {
        const host = try std.fmt.bufPrint(&host_buf, "h{d}.example.com", .{i});
        try feed.pushBlocked(allocator, host, @intCast(i), null);
        try std.testing.expect(feed.len <= capacity);
    }
    try std.testing.expectEqual(capacity, feed.len);
    try std.testing.expectEqualStrings("h999.example.com", feed.entryAt(0).?.text());
    try std.testing.expectEqualStrings("h744.example.com", feed.entryAt(capacity - 1).?.text());
}

test "NET-NTF-001.I2 repeat host dedups, saturates, refreshes and promotes to head" {
    // @test(NET-NTF-001.I2#249f358b)
    const allocator = std.testing.allocator;
    var feed = NotificationFeed{};

    try feed.pushBlocked(allocator, "alpha.example.com:443", 10, "first");
    try std.testing.expectEqualStrings("alpha.example.com", feed.entryAt(0).?.dedupKey());
    try feed.pushBlocked(allocator, "beta.example.com", 20, "beta");
    try std.testing.expectEqualStrings("beta.example.com", feed.entryAt(0).?.text());
    try std.testing.expectEqualStrings("alpha.example.com:443", feed.entryAt(1).?.text());

    // Same normalized host with a different port promotes to head and increments.
    try feed.pushBlocked(allocator, "alpha.example.com:8443", 30, "second");
    try std.testing.expectEqual(@as(usize, 2), feed.len);
    const head = feed.entryAt(0).?;
    try std.testing.expectEqual(Kind.blocked_host, head.kind);
    try std.testing.expectEqualStrings("alpha.example.com:8443", head.text());
    try std.testing.expectEqualStrings("alpha.example.com", head.dedupKey());
    try std.testing.expectEqual(@as(u64, 2), head.count);
    try std.testing.expectEqual(@as(u64, 30), head.timestamp);
    try std.testing.expectEqualStrings("second", head.reason());
    try std.testing.expectEqualStrings("beta.example.com", feed.entryAt(1).?.text());

    // Saturating count at u64 max.
    feed.slots[feed.order[0]].count = std.math.maxInt(u64);
    try feed.pushBlocked(allocator, "alpha.example.com", 40, null);
    try std.testing.expectEqual(std.math.maxInt(u64), feed.entryAt(0).?.count);
    try std.testing.expectEqual(@as(u64, 40), feed.entryAt(0).?.timestamp);
    try std.testing.expectEqualStrings("", feed.entryAt(0).?.reason());
}

test "NET-NTF-001.I3 full ring evicts oldest tail on new distinct host" {
    // @test(NET-NTF-001.I3#61ceda1e)
    const allocator = std.testing.allocator;
    var feed = NotificationFeed{};
    var host_buf: [64]u8 = undefined;
    for (0..capacity) |i| {
        const host = try std.fmt.bufPrint(&host_buf, "h{d}.example.com", .{i});
        try feed.pushBlocked(allocator, host, @intCast(i), null);
    }
    try std.testing.expectEqualStrings("h255.example.com", feed.entryAt(0).?.text());
    try std.testing.expectEqualStrings("h0.example.com", feed.entryAt(capacity - 1).?.text());

    try feed.pushBlocked(allocator, "h256.example.com", 256, null);
    try std.testing.expectEqual(capacity, feed.len);
    try std.testing.expectEqualStrings("h256.example.com", feed.entryAt(0).?.text());
    try std.testing.expectEqualStrings("h1.example.com", feed.entryAt(capacity - 1).?.text());
    for (0..feed.len) |i| {
        try std.testing.expect(!std.mem.eql(u8, feed.entryAt(i).?.text(), "h0.example.com"));
    }

    // Repeating an existing host increments and promotes but never evicts another entry.
    try feed.pushBlocked(allocator, "h100.example.com", 500, null);
    try std.testing.expectEqual(capacity, feed.len);
    try std.testing.expectEqualStrings("h100.example.com", feed.entryAt(0).?.text());
    try std.testing.expectEqual(@as(u64, 2), feed.entryAt(0).?.count);
    try std.testing.expectEqualStrings("h1.example.com", feed.entryAt(capacity - 1).?.text());
}

test "NET-NTF-001.I4 blocked format and single-line diagnostic sanitization" {
    // @test(NET-NTF-001.I4#0856a3be)
    const allocator = std.testing.allocator;
    var feed = NotificationFeed{};
    try feed.pushBlocked(allocator, "alpha.example.com", 1, null);
    try feed.pushBlocked(allocator, "alpha.example.com", 2, null);

    var buf: [512]u8 = undefined;
    try std.testing.expectEqualStrings("alpha.example.com blocked x2", feed.entryAt(0).?.formatLine(&buf));

    const diag_raw = "diag \x1b]2;SAFE-HIDDEN\x07ok\nline2\r\x1b[31m\x07\u{202E}end";
    try feed.pushDiagnostic(allocator, diag_raw, 5);
    const diag = feed.entryAt(0).?;
    try std.testing.expectEqual(Kind.diagnostic, diag.kind);
    try std.testing.expectEqualStrings("diag okline2end", diag.text());
    try std.testing.expectEqualStrings("diag okline2end", diag.formatLine(&buf));
    try std.testing.expect(std.mem.indexOf(u8, diag.text(), "\x1b") == null);
    try std.testing.expect(std.mem.indexOf(u8, diag.text(), "\x07") == null);
    try std.testing.expect(std.mem.indexOf(u8, diag.text(), "\n") == null);
    try std.testing.expect(std.mem.indexOf(u8, diag.text(), "\r") == null);
    try std.testing.expect(std.mem.indexOf(u8, diag.text(), "SAFE-HIDDEN") == null);
    try std.testing.expect(std.mem.indexOf(u8, diag.text(), "\u{202E}") == null);
    try std.testing.expect(feed.selectedAllowHost() == null);
}

test "NET-NTF-001.I5 navigation, acknowledge, clearAll and allow host target" {
    // @test(NET-NTF-001.I5#fb24092c)
    const allocator = std.testing.allocator;
    var feed = NotificationFeed{};
    try std.testing.expect(feed.selectedAllowHost() == null);
    feed.moveUp();
    feed.moveDown();
    try std.testing.expectEqual(@as(usize, 0), feed.selected);

    try feed.pushBlocked(allocator, "a.example.com", 1, null);
    try feed.pushDiagnostic(allocator, "diag only", 2);
    try feed.pushBlocked(allocator, "b.example.com", 3, null);
    // Head order: b, diag, a.
    try std.testing.expectEqualStrings("b.example.com blocked x1", blk: {
        var b: [128]u8 = undefined;
        break :blk feed.entryAt(0).?.formatLine(&b);
    });
    try std.testing.expectEqualStrings("b.example.com", feed.selectedAllowHost().?);

    feed.moveDown();
    try std.testing.expectEqual(@as(usize, 1), feed.selected);
    try std.testing.expect(feed.selectedAllowHost() == null); // diagnostic has no host target
    feed.moveDown();
    try std.testing.expectEqual(@as(usize, 2), feed.selected);
    try std.testing.expectEqualStrings("a.example.com", feed.selectedAllowHost().?);
    feed.moveDown();
    try std.testing.expectEqual(@as(usize, 2), feed.selected);
    feed.moveUp();
    feed.moveUp();
    feed.moveUp();
    try std.testing.expectEqual(@as(usize, 0), feed.selected);

    // Acknowledge the selected head (b), then clamp.
    try std.testing.expect(feed.acknowledgeSelected());
    try std.testing.expectEqual(@as(usize, 2), feed.len);
    try std.testing.expectEqualStrings("diag only", feed.entryAt(0).?.text());
    feed.moveDown();
    try std.testing.expectEqual(@as(usize, 1), feed.selected);
    // Remove last (a) while selected at last -> clamps to remaining head.
    try std.testing.expect(feed.acknowledgeSelected());
    try std.testing.expectEqual(@as(usize, 1), feed.len);
    try std.testing.expectEqual(@as(usize, 0), feed.selected);
    try std.testing.expect(feed.acknowledgeSelected());
    try std.testing.expectEqual(@as(usize, 0), feed.len);
    try std.testing.expect(!feed.acknowledgeSelected());
    try std.testing.expect(feed.selectedAllowHost() == null);

    // clearAll empties the feed and allows reuse.
    try feed.pushBlocked(allocator, "c.example.com", 4, null);
    try feed.pushDiagnostic(allocator, "d", 5);
    feed.clearAll();
    try std.testing.expectEqual(@as(usize, 0), feed.len);
    try std.testing.expectEqual(@as(usize, 0), feed.selected);
    try std.testing.expect(feed.selectedAllowHost() == null);
    try feed.pushBlocked(allocator, "c.example.com", 6, null);
    try std.testing.expectEqual(@as(usize, 1), feed.len);
    try std.testing.expectEqual(@as(u64, 1), feed.entryAt(0).?.count);
}

test "NET-NTF-001.S1 alpha, beta, then alpha increments to x2 and promotes head" {
    // @test(NET-NTF-001.S1#763a5535)
    const allocator = std.testing.allocator;
    var feed = NotificationFeed{};
    try feed.pushBlocked(allocator, "alpha.example.com", 1, null);
    try feed.pushBlocked(allocator, "beta.example.com", 2, null);
    try feed.pushBlocked(allocator, "alpha.example.com", 3, null);

    try std.testing.expectEqual(@as(usize, 2), feed.len);
    try std.testing.expectEqualStrings("alpha.example.com", feed.entryAt(0).?.text());
    try std.testing.expectEqual(@as(u64, 2), feed.entryAt(0).?.count);
    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("alpha.example.com blocked x2", feed.entryAt(0).?.formatLine(&buf));
    try std.testing.expectEqualStrings("beta.example.com", feed.entryAt(1).?.text());
    try std.testing.expectEqual(@as(u64, 1), feed.entryAt(1).?.count);
}

test "NET-NTF-001.E1 empty or control-only host sanitizes to <unknown>" {
    // @test(NET-NTF-001.E1#daeff7cb)
    const allocator = std.testing.allocator;
    var feed = NotificationFeed{};
    try feed.pushBlocked(allocator, "", 1, null);
    try std.testing.expectEqualStrings("<unknown>", feed.entryAt(0).?.text());
    try std.testing.expect(feed.selectedAllowHost() == null);

    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("<unknown> blocked x1", feed.entryAt(0).?.formatLine(&buf));
    try feed.pushBlocked(allocator, "\x1b[31m\x07\r\n\x1b]2;x\x07\u{202E}", 2, "\x1b[31mreason\x07\nline");
    try std.testing.expectEqual(@as(usize, 1), feed.len);
    const head = feed.entryAt(0).?;
    try std.testing.expectEqualStrings("<unknown>", head.text());
    try std.testing.expectEqual(@as(u64, 2), head.count);
    try std.testing.expectEqualStrings("reasonline", head.reason());
    try std.testing.expect(std.mem.indexOf(u8, head.reason(), "\x1b") == null);
    try std.testing.expect(feed.selectedAllowHost() == null);

    // Malformed/flag-injecting hosts render safely but never become an allow target.
    try feed.pushBlocked(allocator, "--all", 3, null);
    try std.testing.expectEqualStrings("--all", feed.entryAt(0).?.text());
    try std.testing.expect(feed.selectedAllowHost() == null);
    try feed.pushBlocked(allocator, "bad host", 4, null);
    try std.testing.expectEqualStrings("bad host", feed.entryAt(0).?.text());
    try std.testing.expect(feed.selectedAllowHost() == null);

    // Valid hosts remain allow targets (including optional port form).
    try feed.pushBlocked(allocator, "api.example.com", 5, null);
    try std.testing.expectEqualStrings("api.example.com", feed.selectedAllowHost().?);
    try feed.pushBlocked(allocator, "api.github.com:443", 6, null);
    try std.testing.expectEqualStrings("api.github.com:443", feed.selectedAllowHost().?);
}

test "NET-NTF-001.I1 feed pushes pass checkAllAllocationFailures without leaks" {
    // @test(NET-NTF-001.I1#ce1e7daa)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var feed = NotificationFeed{};
            try feed.pushBlocked(allocator, "alpha.example.com:443", 1, "reason");
            try feed.pushBlocked(allocator, "alpha.example.com", 2, "reason2");
            try feed.pushDiagnostic(allocator, "\x1b[31mdiag\x07\nline", 3);
            try feed.pushBlocked(allocator, "", 4, null);
            std.testing.expectEqual(@as(usize, 3), feed.len) catch return error.TestUnexpectedResult;
            feed.moveDown();
            std.testing.expect(feed.acknowledgeSelected()) catch return error.TestUnexpectedResult;
            feed.clearAll();
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "REVIEW-BUG network notification host truncation changes valid port suffix" {
    const allocator = std.testing.allocator;
    var host: [253]u8 = @splat('a');
    var raw_buf: [260]u8 = undefined;
    const raw = try std.fmt.bufPrint(&raw_buf, "{s}:443", .{host[0..]});
    var feed = NotificationFeed{};
    try feed.pushBlocked(allocator, raw, 1, null);
    try std.testing.expectEqualStrings(raw, feed.entryAt(0).?.text());
    try std.testing.expectEqualStrings(raw, feed.selectedAllowHost() orelse return error.TestUnexpectedResult);
}
