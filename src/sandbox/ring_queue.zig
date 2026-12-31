const std = @import("std");
const backend = @import("backend.zig");

const Allocator = std.mem.Allocator;

fn freeEvent(allocator: Allocator, ev: backend.Event) void {
    var owned = ev;
    owned.deinit(allocator);
}

/// Fixed capacity of the daemon event queue (SBX-EVT-001.I1, SBX-EVT-001.I5).
pub const capacity: usize = 256;

/// Result of pushing into a `RingQueue`. On overflow the evicted event is
/// returned by value so the caller can release it outside any lock.
pub const PushResult = struct {
    evicted: ?backend.Event = null,
    overflowed: bool = false,
};

fn dotFamilyMatches(text: []const u8, family: []const u8) bool {
    if (std.mem.eql(u8, text, family)) return true;
    return text.len > family.len and
        std.mem.startsWith(u8, text, family) and
        text[family.len] == '.';
}

/// Returns true when the event type belongs to the approval family (`approval`,
/// `approval.*`, `policy.approval`, or `policy.approval.*`), matching `sbx events`
/// dot-boundary family semantics.
pub fn isApprovalType(event_type: []const u8) bool {
    return dotFamilyMatches(event_type, "approval") or
        dotFamilyMatches(event_type, "policy.approval");
}

/// Returns true when an event is an approval event (protected from eviction by
/// non-approval overflow drops in SBX-EVT-001.I5).
pub fn isApprovalEvent(event: *const backend.Event) bool {
    return isApprovalType(event.event_type);
}

const SpinLock = struct {
    locked: std.atomic.Value(bool) = .init(false),

    fn acquire(self: *SpinLock) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn release(self: *SpinLock) void {
        self.locked.store(false, .release);
    }
};

/// Fixed-capacity 256-entry ring queue of owned `backend.Event` values.
/// Externally synchronized: callers sharing an instance across threads must hold
/// their own lock or use `SharedQueue`. `push` and `pop` never allocate or perform I/O.
/// @implements(SBX-EVT-001.I5#514aac7d)
pub const RingQueue = struct {
    entries: [capacity]backend.Event = undefined,
    order: [capacity]u16 = undefined,
    free_slots: [capacity]u16 = blk: {
        var arr: [capacity]u16 = undefined;
        for (&arr, 0..) |*slot, i| slot.* = @intCast(i);
        break :blk arr;
    },
    free_len: usize = capacity,
    count: usize = 0,
    overflow_resync_flag: bool = false,

    /// Pushes `item` (taking ownership of its heap strings) at the tail. When full,
    /// drops the oldest non-approval entry (or oldest entry when all are approvals),
    /// sets the resync flag, and returns the evicted entry for freeing by the caller.
    pub fn push(self: *RingQueue, item: backend.Event) PushResult {
        if (self.count < capacity) {
            self.free_len -= 1;
            const slot = self.free_slots[self.free_len];
            self.entries[slot] = item;
            self.order[self.count] = slot;
            self.count += 1;
            return .{ .evicted = null, .overflowed = false };
        }

        var drop_logical: usize = 0;
        while (drop_logical < self.count and isApprovalType(self.entries[self.order[drop_logical]].event_type)) {
            drop_logical += 1;
        }
        if (drop_logical >= self.count) drop_logical = 0;

        const slot = self.order[drop_logical];
        const evicted = self.entries[slot];
        @memmove(self.order[drop_logical .. self.count - 1], self.order[drop_logical + 1 .. self.count]);
        self.entries[slot] = item;
        self.order[self.count - 1] = slot;
        self.overflow_resync_flag = true;
        return .{ .evicted = evicted, .overflowed = true };
    }

    /// Pops the oldest queued event by value, transferring ownership to the caller.
    pub fn pop(self: *RingQueue) ?backend.Event {
        if (self.count == 0) return null;
        const slot = self.order[0];
        const item = self.entries[slot];
        @memmove(self.order[0 .. self.count - 1], self.order[1..self.count]);
        self.count -= 1;
        self.free_slots[self.free_len] = slot;
        self.free_len += 1;
        return item;
    }

    /// Number of currently queued events.
    pub fn len(self: *const RingQueue) usize {
        return self.count;
    }

    /// Returns true when all 256 slots are occupied.
    pub fn isFull(self: *const RingQueue) bool {
        return self.count == capacity;
    }

    /// Returns true when no events are queued.
    pub fn isEmpty(self: *const RingQueue) bool {
        return self.count == 0;
    }

    /// Returns true when an overflow set the resync flag (not yet consumed).
    pub fn resyncRequested(self: *const RingQueue) bool {
        return self.overflow_resync_flag;
    }

    /// Atomically (within external synchronization) reads and clears the resync flag.
    pub fn takeResyncFlag(self: *RingQueue) bool {
        const was = self.overflow_resync_flag;
        self.overflow_resync_flag = false;
        return was;
    }

    /// Sets the resync flag explicitly (e.g. external resync request).
    pub fn requestResync(self: *RingQueue) void {
        self.overflow_resync_flag = true;
    }

    /// Non-owning value copy of the entry at `logical_index` (0 is oldest).
    /// Caller must not call `deinit` on the returned copy.
    pub fn getAt(self: *const RingQueue, logical_index: usize) ?backend.Event {
        if (logical_index >= self.count) return null;
        return self.entries[self.order[logical_index]];
    }

    /// Removes all entries and releases their owned strings with `allocator`.
    pub fn clear(self: *RingQueue, allocator: Allocator) void {
        while (self.pop()) |ev| freeEvent(allocator, ev);
        self.count = 0;
    }

    /// Releases all queued events and resets the ring to empty.
    pub fn deinit(self: *RingQueue, allocator: Allocator) void {
        self.clear(allocator);
    }
};

/// Thread-safe wrapper around `RingQueue`. Never returns pointers to shared mutable
/// state and never performs I/O or external callbacks while holding its lock.
pub const SharedQueue = struct {
    allocator: Allocator,
    lock: SpinLock = .{},
    ring: RingQueue = .{},

    pub fn init(allocator: Allocator) SharedQueue {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *SharedQueue) void {
        self.clearAndReset();
    }

    /// Pushes an owned event, freeing any overflow-evicted event outside the lock.
    /// Returns true if an overflow occurred.
    pub fn push(self: *SharedQueue, item: backend.Event) bool {
        self.lock.acquire();
        const result = self.ring.push(item);
        self.lock.release();
        if (result.evicted) |evicted| freeEvent(self.allocator, evicted);
        return result.overflowed;
    }

    /// Pops an owned event by value (caller frees with `deinit`).
    pub fn pop(self: *SharedQueue) ?backend.Event {
        self.lock.acquire();
        defer self.lock.release();
        return self.ring.pop();
    }

    /// Moves up to `dest.len` owned events into caller storage and returns count.
    pub fn drain(self: *SharedQueue, dest: []backend.Event) usize {
        var n: usize = 0;
        self.lock.acquire();
        while (n < dest.len) {
            if (self.ring.pop()) |ev| {
                dest[n] = ev;
                n += 1;
            } else break;
        }
        self.lock.release();
        return n;
    }

    pub fn len(self: *SharedQueue) usize {
        self.lock.acquire();
        defer self.lock.release();
        return self.ring.len();
    }

    pub fn consumeResyncFlag(self: *SharedQueue) bool {
        self.lock.acquire();
        defer self.lock.release();
        return self.ring.takeResyncFlag();
    }

    pub fn requestResync(self: *SharedQueue) void {
        self.lock.acquire();
        defer self.lock.release();
        self.ring.requestResync();
    }

    fn clearAndReset(self: *SharedQueue) void {
        self.lock.acquire();
        var old = self.ring;
        self.ring = .{};
        self.lock.release();
        old.deinit(self.allocator);
    }
};

fn dupeOpt(allocator: Allocator, value: ?[]const u8) !?[]u8 {
    if (value) |text| return try allocator.dupe(u8, text);
    return null;
}

fn makeEvent(allocator: Allocator, event_type: []const u8, sandbox_name: ?[]const u8, id: []const u8) !backend.Event {
    const et = try allocator.dupe(u8, event_type);
    errdefer allocator.free(et);
    const sn = try dupeOpt(allocator, sandbox_name);
    errdefer if (sn) |v| allocator.free(v);
    const eid = try dupeOpt(allocator, id);
    errdefer if (eid) |v| allocator.free(v);
    return .{ .event_type = et, .sandbox_name = sn, .id = eid };
}

test "SBX-EVT-001.I5 approval family matching is dot-boundary exact" {
    // @test(SBX-EVT-001.I5#514aac7d)
    try std.testing.expect(isApprovalType("approval"));
    try std.testing.expect(isApprovalType("approval.opened"));
    try std.testing.expect(isApprovalType("approval.resolved"));
    try std.testing.expect(isApprovalType("policy.approval"));
    try std.testing.expect(isApprovalType("policy.approval.resolved"));
    try std.testing.expect(!isApprovalType("approvalist"));
    try std.testing.expect(!isApprovalType("approvals.opened"));
    try std.testing.expect(!isApprovalType("policy.approvalist"));
    try std.testing.expect(!isApprovalType("network.blocked"));
    try std.testing.expect(!isApprovalType(""));
}

test "SBX-EVT-001.I5 overflow preserves policy.approval events" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    var ring = RingQueue{};
    defer ring.deinit(allocator);

    for (0..capacity) |i| {
        var tag: [32]u8 = undefined;
        const tag_slice = std.fmt.bufPrint(&tag, "tag-{d}", .{i}) catch unreachable;
        const et = if (i == 0) "policy.approval" else "network.blocked";
        const res = ring.push(try makeEvent(allocator, et, "claude-demo", tag_slice));
        if (res.evicted) |old| freeEvent(allocator, old);
    }
    const res = ring.push(try makeEvent(allocator, "policy.network", "claude-demo", "overflow-new"));
    defer if (res.evicted) |old| freeEvent(allocator, old);

    try std.testing.expect(res.overflowed);
    try std.testing.expectEqualStrings("tag-1", res.evicted.?.id.?);
    const oldest = ring.getAt(0).?;
    try std.testing.expectEqualStrings("policy.approval", oldest.event_type);
    try std.testing.expectEqualStrings("tag-0", oldest.id.?);
}

test "SBX-EVT-001.I5 overflow drops oldest non-approval and preserves approvals" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    var ring = RingQueue{};
    defer ring.deinit(allocator);

    // Fill 256 entries where oldest (index 0) is an approval, index 1 and 2 are non-approvals,
    // and the tail is also an approval. Drop must skip approval-0 and evict non-approval-1.
    for (0..capacity) |i| {
        const etype = if (i == 0 or i >= 250) "approval.opened" else "network.blocked";
        var tag: [32]u8 = undefined;
        const tag_slice = std.fmt.bufPrint(&tag, "tag-{d}", .{i}) catch unreachable;
        const res = ring.push(try makeEvent(allocator, etype, "claude-demo", tag_slice));
        if (res.evicted) |old| freeEvent(allocator, old);
    }
    try std.testing.expectEqual(@as(usize, capacity), ring.len());
    try std.testing.expect(!ring.resyncRequested());

    const res = ring.push(try makeEvent(allocator, "network.blocked", "claude-demo", "overflow-new"));
    defer if (res.evicted) |old| freeEvent(allocator, old);

    try std.testing.expect(res.overflowed);
    try std.testing.expect(ring.isFull());
    try std.testing.expectEqual(@as(usize, capacity), ring.len());
    try std.testing.expect(res.evicted != null);
    try std.testing.expectEqualStrings("tag-1", res.evicted.?.id.?);

    const oldest = ring.getAt(0).?;
    try std.testing.expectEqualStrings("approval.opened", oldest.event_type);
    try std.testing.expectEqualStrings("tag-0", oldest.id.?);
    try std.testing.expectEqualStrings("tag-2", ring.getAt(1).?.id.?);
    try std.testing.expectEqualStrings("overflow-new", ring.getAt(capacity - 1).?.id.?);

    try std.testing.expect(ring.resyncRequested());
    try std.testing.expect(ring.takeResyncFlag());
    try std.testing.expect(!ring.takeResyncFlag());
}

test "SBX-EVT-001.I5 overflow with all approvals drops oldest entry" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    var ring = RingQueue{};
    defer ring.deinit(allocator);

    for (0..capacity) |i| {
        var id_buf: [32]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buf, "apr-{d}", .{i}) catch unreachable;
        const res = ring.push(try makeEvent(allocator, "approval.opened", "claude-demo", id));
        try std.testing.expect(!res.overflowed);
    }
    const res = ring.push(try makeEvent(allocator, "approval.opened", "claude-demo", "apr-new"));
    defer if (res.evicted) |old| freeEvent(allocator, old);

    try std.testing.expect(res.overflowed);
    try std.testing.expectEqualStrings("apr-0", res.evicted.?.id.?);
    try std.testing.expectEqualStrings("apr-1", ring.getAt(0).?.id.?);
    try std.testing.expectEqualStrings("apr-new", ring.getAt(capacity - 1).?.id.?);
    try std.testing.expectEqual(@as(usize, capacity), ring.len());
    try std.testing.expect(ring.resyncRequested());
}

test "SBX-EVT-001.I5 ring wrap-around preserves FIFO across thousands of mixed ops" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    var ring = RingQueue{};
    defer ring.deinit(allocator);

    var expected: std.ArrayList(u64) = .empty;
    defer expected.deinit(allocator);
    var next_id: u64 = 0;
    var prng = std.Random.DefaultPrng.init(0x52534b4556);
    const rng = prng.random();

    // 400 steps with random burst pushes and random pops forces head/ring wrap-around
    // well over a hundred times without unbounded allocation churn.
    for (0..400) |_| {
        if (rng.uintLessThan(u32, 3) != 0) {
            const burst = rng.intRangeAtMost(usize, 1, 280);
            for (0..burst) |_| {
                next_id += 1;
                const is_apr = rng.uintLessThan(u8, 3) == 0;
                const et = try allocator.dupe(u8, if (is_apr) "approval.opened" else "network.blocked");
                const ev: backend.Event = .{ .event_type = et, .seq = next_id };
                const res = ring.push(ev);
                if (res.evicted) |old_ev| {
                    const dropped_num = old_ev.seq.?;
                    var found: ?usize = null;
                    for (expected.items, 0..) |candidate, idx| {
                        if (candidate == dropped_num) {
                            found = idx;
                            break;
                        }
                    }
                    try std.testing.expect(found != null);
                    _ = expected.orderedRemove(found.?);
                    freeEvent(allocator, old_ev);
                }
                try expected.append(allocator, next_id);
            }
        } else {
            const pops = rng.intRangeAtMost(usize, 1, 80);
            for (0..pops) |_| {
                if (expected.items.len == 0) {
                    try std.testing.expect(ring.pop() == null);
                } else {
                    const ev_opt = ring.pop();
                    try std.testing.expect(ev_opt != null);
                    const ev_val = ev_opt.?;
                    try std.testing.expectEqual(expected.items[0], ev_val.seq.?);
                    _ = expected.orderedRemove(0);
                    freeEvent(allocator, ev_val);
                }
            }
        }
        try std.testing.expectEqual(expected.items.len, ring.len());
    }
}

test "SBX-EVT-001.I5 property: bounded ring queue matches reference model under wrap and overflow" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(backing_allocator: Allocator, rng: std.Random, _: u32) !void {
            // Per-iteration arena over std.testing.allocator keeps bulk random string creation
            // fast while guaranteeing all backing memory is reclaimed on every iteration.
            // Direct std.testing.allocator ownership tests above/below catch double-frees.
            var arena = std.heap.ArenaAllocator.init(backing_allocator);
            defer arena.deinit();
            const allocator = arena.allocator();

            var ring = RingQueue{};
            defer ring.deinit(allocator);
            // Fixed-size stack model avoids allocator churn and heavy list calls.
            var model_seq: [capacity]u64 = undefined;
            var model_apr: [capacity]bool = undefined;
            var model_len: usize = 0;

            var seq: u64 = 0;
            const rounds = rng.intRangeAtMost(usize, 12, 30);
            for (0..rounds) |round| {
                _ = round;
                const action = rng.uintLessThan(u8, 100);
                if (action < 68) {
                    const burst = rng.intRangeAtMost(usize, 1, 90);
                    for (0..burst) |_| {
                        seq += 1;
                        const approval_bias = rng.uintLessThan(u8, 2);
                        const is_apr = if (approval_bias == 0)
                            rng.uintLessThan(u8, 20) == 0
                        else
                            rng.uintLessThan(u8, 85) != 0;
                        const et = try allocator.dupe(u8, if (is_apr) "approval.opened" else "network.blocked");
                        const owned_ev: backend.Event = .{ .event_type = et, .seq = seq };

                        if (model_len == capacity) {
                            var drop_idx: usize = 0;
                            while (drop_idx < model_len and model_apr[drop_idx]) : (drop_idx += 1) {}
                            if (drop_idx >= model_len) drop_idx = 0;
                            const expected_drop_seq = model_seq[drop_idx];
                            const res = ring.push(owned_ev);
                            if (!res.overflowed or res.evicted == null) return error.ExpectedOverflow;
                            if (res.evicted.?.seq.? != expected_drop_seq) return error.WrongEvictedEntry;
                            @memmove(model_seq[drop_idx .. model_len - 1], model_seq[drop_idx + 1 .. model_len]);
                            @memmove(model_apr[drop_idx .. model_len - 1], model_apr[drop_idx + 1 .. model_len]);
                            model_seq[model_len - 1] = seq;
                            model_apr[model_len - 1] = is_apr;
                        } else {
                            const res = ring.push(owned_ev);
                            if (res.overflowed or res.evicted != null) return error.UnexpectedOverflow;
                            model_seq[model_len] = seq;
                            model_apr[model_len] = is_apr;
                            model_len += 1;
                        }
                    }
                } else if (action < 98) {
                    const pops = rng.intRangeAtMost(usize, 1, 120);
                    for (0..pops) |_| {
                        const popped = ring.pop();
                        if (model_len == 0) {
                            if (popped != null) return error.UnexpectedPop;
                        } else {
                            if (popped == null) return error.MissingPop;
                            if (model_seq[0] != popped.?.seq.?) return error.FifoOrderMismatch;
                            @memmove(model_seq[0 .. model_len - 1], model_seq[1..model_len]);
                            @memmove(model_apr[0 .. model_len - 1], model_apr[1..model_len]);
                            model_len -= 1;
                        }
                    }
                } else if (rng.uintLessThan(u8, 5) == 0) {
                    ring.clear(allocator);
                    model_len = 0;
                }

                if (model_len != ring.len()) return error.LengthMismatch;
                if (ring.free_len + ring.count != capacity) return error.SlotAccountingMismatch;
            }

            // Full order check at the end of every iteration via pop ownership transfer.
            for (0..model_len) |idx| {
                const got = ring.pop() orelse return error.MissingAtEnd;
                if (got.seq.? != model_seq[idx]) return error.OrderMismatchAtEnd;
            }
            if (ring.pop() != null) return error.ExtraEntryAtEnd;
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "SBX-EVT-001.I5 SharedQueue is thread-safe across concurrent producers and consumer" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    const total_per_producer = 1000;
    const producer_count = 3;
    const total = total_per_producer * producer_count;

    var shared = SharedQueue.init(allocator);
    defer shared.deinit();

    const Producer = struct {
        fn run(q: *SharedQueue, base: usize, overflows: *std.atomic.Value(usize)) void {
            for (0..total_per_producer) |i| {
                const id = base + i + 1;
                var id_buf: [32]u8 = undefined;
                const id_slice = std.fmt.bufPrint(&id_buf, "t-{d}", .{id}) catch unreachable;
                const ev = makeEvent(q.allocator, "network.blocked", "claude-demo", id_slice) catch unreachable;
                if (q.push(ev)) {
                    _ = overflows.fetchAdd(1, .acq_rel);
                }
            }
        }
    };

    var seen: [total]bool = @splat(false);
    var consumed_total: usize = 0;
    var overflow_count = std.atomic.Value(usize).init(0);

    var threads: [producer_count]std.Thread = undefined;
    var producers_done = std.atomic.Value(usize).init(0);
    const TrackingProducer = struct {
        fn run(q: *SharedQueue, base: usize, done: *std.atomic.Value(usize), overflows: *std.atomic.Value(usize)) void {
            Producer.run(q, base, overflows);
            _ = done.fetchAdd(1, .acq_rel);
        }
    };
    for (0..producer_count) |t| {
        threads[t] = try std.Thread.spawn(.{}, TrackingProducer.run, .{ &shared, t * total_per_producer, &producers_done, &overflow_count });
    }

    // Wait deterministically until producers trigger at least one overflow (3000 > 256)
    // before the consumer begins draining concurrently with remaining pushes.
    while (overflow_count.load(.acquire) == 0 and producers_done.load(.acquire) < producer_count) {
        std.Thread.yield() catch {};
    }

    // Consumer on main thread until producers done and queue drained.
    var local_buf: [64]backend.Event = undefined;
    var duplicate_or_out_of_range = false;
    while (producers_done.load(.acquire) < producer_count or shared.len() > 0) {
        const n = shared.drain(&local_buf);
        for (local_buf[0..n]) |*ev| {
            const num = std.fmt.parseInt(usize, ev.id.?[2..], 10) catch 0;
            if (num == 0 or num > total or seen[num - 1]) {
                duplicate_or_out_of_range = true;
            } else {
                seen[num - 1] = true;
                consumed_total += 1;
            }
            ev.deinit(allocator);
        }
        if (n == 0) std.Thread.yield() catch {};
    }
    for (threads) |th| th.join();

    // Drain any remainder after join.
    while (true) {
        const n = shared.drain(&local_buf);
        if (n == 0) break;
        for (local_buf[0..n]) |*ev| {
            const num = try std.fmt.parseInt(usize, ev.id.?[2..], 10);
            try std.testing.expect(num >= 1 and num <= total);
            if (!seen[num - 1]) {
                seen[num - 1] = true;
                consumed_total += 1;
            }
            ev.deinit(allocator);
        }
    }

    try std.testing.expect(!duplicate_or_out_of_range);
    // Every produced event was either consumed exactly once or overflow-evicted exactly once;
    // std.testing.allocator separately proves every backing string was freed with zero leaks.
    try std.testing.expectEqual(total, consumed_total + overflow_count.load(.acquire));
    try std.testing.expect(overflow_count.load(.acquire) > 0);
    try std.testing.expectEqual(@as(usize, 0), shared.len());
}

test "SBX-EVT-001.I5 queue and event ownership are OOM-safe" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const Impl = struct {
        fn run(allocator: Allocator) !void {
            var ring = RingQueue{};
            defer ring.deinit(allocator);

            for (0..12) |i| {
                var id_buf: [32]u8 = undefined;
                const id = try std.fmt.bufPrint(&id_buf, "ev-{d}", .{i});
                const ev = try makeEvent(allocator, if (i % 3 == 0) "approval.opened" else "network.blocked", "claude-demo", id);
                const res = ring.push(ev);
                if (res.evicted) |old| freeEvent(allocator, old);
            }
            const extra_batch = try allocator.alloc(u8, 64);
            defer allocator.free(extra_batch);
            while (ring.pop()) |item| {
                freeEvent(allocator, item);
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}
