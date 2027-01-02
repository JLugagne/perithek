const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const backend = @import("backend.zig");
const fake_backend = @import("fake_backend.zig");
const parsers = @import("json_parsers.zig");
const ring_queue = @import("ring_queue.zig");
const resync = @import("resync.zig");

const Allocator = std.mem.Allocator;
const posix = std.posix;
const linux = std.os.linux;

/// Maximum event line length in bytes (64 KiB, `SBX-EVT-001.I1`).
pub const max_line_bytes: usize = 64 * 1024;

/// Initial bounded reconnect backoff in milliseconds (`SBX-EVT-001.I4`).
pub const default_initial_backoff_ms: u64 = 100;
/// Maximum bounded reconnect backoff in milliseconds (`SBX-EVT-001.I4`).
pub const default_max_backoff_ms: u64 = 5000;
/// Default SIGTERM grace period before SIGKILL fallback in milliseconds (`TDR-0002`).
pub const default_terminate_timeout_ms: u64 = 1500;

/// Event types grounded in captured `testdata/sbx/json/events.json`. Any other
/// type is unknown and handled as malformed per `SBX-EVT-001.E1`.
pub const known_event_types = [_][]const u8{
    "policy.network",
    "policy.approval",
    "approval.opened",
    "approval.resolved",
    "approval.dismissed",
    "approval.closed",
    "approval.created",
    "sandbox.lifecycle",
    "sandbox.ports",
    "sync",
    "network.blocked",
    "daemon.started",
};

/// Returns true when `event_type` is a known ground-truth daemon event type.
pub fn isKnownEventType(event_type: []const u8) bool {
    for (known_event_types) |known| {
        if (std.mem.eql(u8, event_type, known)) return true;
    }
    return false;
}

fn eventActionEquals(event: *const backend.Event, expected: []const u8) bool {
    const action = event.action orelse return false;
    return std.mem.eql(u8, action, expected);
}

fn isBlockedNetworkEvent(event: *const backend.Event) bool {
    if (std.mem.eql(u8, event.event_type, "network.blocked")) return true;
    return std.mem.eql(u8, event.event_type, "policy.network") and eventActionEquals(event, "blocked");
}

/// Result emitted by the allocation-free `LineFramer`.
pub const LineResult = union(enum) {
    /// Complete line without trailing `\n` (borrowed view valid until next feedByte).
    line: []const u8,
    /// One oversized (>64 KiB) line fully drained through its next newline.
    oversized: void,
};

/// Allocation-free NDJSON line framer with a 64 KiB line cap. Lines longer than
/// `max_line_bytes` are discarded until the next newline and reported as exactly
/// one `.oversized` result. Stream stays open and subsequent lines are unaffected.
/// @implements(SBX-EVT-001.I1#169a39e5)
pub const LineFramer = struct {
    buf: [max_line_bytes]u8 = undefined,
    len: usize = 0,
    discarding: bool = false,

    /// Feeds one byte; returns `.line` on newline, `.oversized` once an oversized line drains, else null.
    pub fn feedByte(self: *LineFramer, b: u8) ?LineResult {
        if (self.discarding) {
            if (b == '\n') {
                self.discarding = false;
                self.len = 0;
                return .{ .oversized = {} };
            }
            return null;
        }
        if (b == '\n') {
            const n = self.len;
            self.len = 0;
            return .{ .line = self.buf[0..n] };
        }
        if (self.len >= max_line_bytes) {
            self.discarding = true;
            self.len = 0;
            return null;
        }
        self.buf[self.len] = b;
        self.len += 1;
        return null;
    }

    /// Clears buffered partial bytes and discard state without emitting a result.
    /// Call at the start of each new stream session so stale bytes never leak across reconnects.
    pub fn reset(self: *LineFramer) void {
        self.len = 0;
        self.discarding = false;
    }

    /// Flushes any trailing unterminated line at EOF. Returns null when empty/clean.
    pub fn finish(self: *LineFramer) ?LineResult {
        if (self.discarding) {
            self.discarding = false;
            self.len = 0;
            return .{ .oversized = {} };
        }
        if (self.len == 0) return null;
        const n = self.len;
        self.len = 0;
        return .{ .line = self.buf[0..n] };
    }
};

/// Deep-copies a `backend.Event` into caller-owned memory.
pub fn cloneEvent(allocator: Allocator, source: *const backend.Event) error{OutOfMemory}!backend.Event {
    const event_type = try allocator.dupe(u8, source.event_type);
    errdefer allocator.free(event_type);
    const sandbox_name = try dupeOpt(allocator, source.sandbox_name);
    errdefer if (sandbox_name) |v| allocator.free(v);
    const sandbox_id = try dupeOpt(allocator, source.sandbox_id);
    errdefer if (sandbox_id) |v| allocator.free(v);
    const id = try dupeOpt(allocator, source.id);
    errdefer if (id) |v| allocator.free(v);
    const action = try dupeOpt(allocator, source.action);
    errdefer if (action) |v| allocator.free(v);
    const host = try dupeOpt(allocator, source.host);
    errdefer if (host) |v| allocator.free(v);
    const message = try dupeOpt(allocator, source.message);
    errdefer if (message) |v| allocator.free(v);
    const timestamp = try dupeOpt(allocator, source.timestamp);
    errdefer if (timestamp) |v| allocator.free(v);
    const created_at = try dupeOpt(allocator, source.created_at);
    errdefer if (created_at) |v| allocator.free(v);
    const protocol = try dupeOpt(allocator, source.protocol);
    errdefer if (protocol) |v| allocator.free(v);

    return .{
        .event_type = event_type,
        .sandbox_name = sandbox_name,
        .sandbox_id = sandbox_id,
        .id = id,
        .action = action,
        .host = host,
        .message = message,
        .timestamp = timestamp,
        .created_at = created_at,
        .seq = source.seq,
        .count = source.count,
        .port = source.port,
        .protocol = protocol,
    };
}

fn freeEvent(allocator: Allocator, event: backend.Event) void {
    var owned = event;
    owned.deinit(allocator);
}

fn dupeOpt(allocator: Allocator, text: ?[]const u8) error{OutOfMemory}!?[]u8 {
    if (text) |value| return try allocator.dupe(u8, value);
    return null;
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

// ---------------------------------------------------------------------------
// POSIX fd / process / time primitives (libc and Linux raw-syscall parity)
// ---------------------------------------------------------------------------

const sys = struct {
    fn setCloexec(fd: posix.fd_t) bool {
        if (comptime builtin.link_libc) {
            return std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) == 0;
        } else {
            return linux.errno(linux.fcntl(fd, linux.F.SETFD, linux.FD_CLOEXEC)) == .SUCCESS;
        }
    }

    fn getFdFlags(fd: posix.fd_t) c_int {
        if (comptime builtin.link_libc) {
            return std.c.fcntl(fd, std.c.F.GETFD);
        } else {
            const rc = linux.fcntl(fd, linux.F.GETFD, 0);
            if (linux.errno(rc) != .SUCCESS) return -1;
            return @intCast(rc);
        }
    }

    fn nonblockFlagBits(comptime OType: type) usize {
        const o: OType = .{ .NONBLOCK = true };
        var out: usize = 0;
        const raw = std.mem.asBytes(&o);
        @memcpy(std.mem.asBytes(&out)[0..raw.len], raw);
        return out;
    }

    fn getStatusFlags(fd: posix.fd_t) ?usize {
        if (comptime builtin.link_libc) {
            const rc = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
            if (rc < 0 or std.c.errno(rc) != .SUCCESS) return null;
            return @intCast(rc);
        } else {
            const rc = linux.fcntl(fd, linux.F.GETFL, 0);
            if (linux.errno(rc) != .SUCCESS) return null;
            return rc;
        }
    }

    fn setNonblock(fd: posix.fd_t) bool {
        const existing = getStatusFlags(fd) orelse return false; // F_GETFL first; propagate failure
        const bits = nonblockFlagBits(if (comptime builtin.link_libc) std.c.O else linux.O);
        const merged = existing | bits;
        if (comptime builtin.link_libc) {
            const rc = std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @intCast(merged)));
            return rc >= 0 and std.c.errno(rc) == .SUCCESS;
        } else {
            return linux.errno(linux.fcntl(fd, linux.F.SETFL, merged)) == .SUCCESS;
        }
    }

    fn closeFd(fd: posix.fd_t) void {
        if (fd < 0) return;
        _ = posix.system.close(fd);
    }

    fn createPipe(fds: *[2]posix.fd_t) bool {
        fds.* = .{ -1, -1 };
        if (comptime builtin.os.tag == .linux and !builtin.link_libc) {
            if (linux.errno(linux.pipe2(fds, .{ .CLOEXEC = true, .NONBLOCK = true })) == .SUCCESS) return true;
            fds.* = .{ -1, -1 };
            return false;
        } else if (comptime builtin.os.tag == .linux) {
            if (std.c.pipe2(fds, std.c.O{ .CLOEXEC = true, .NONBLOCK = true }) == 0) return true;
            fds.* = .{ -1, -1 };
            return false;
        } else {
            if (std.c.pipe(fds) != 0) {
                fds.* = .{ -1, -1 };
                return false;
            }
            for (fds) |fd| {
                if (!setCloexec(fd) or !setNonblock(fd)) {
                    closeFd(fds[0]);
                    closeFd(fds[1]);
                    fds.* = .{ -1, -1 };
                    return false;
                }
            }
            return true;
        }
    }

    /// Nonblocking read with EINTR retry. Returns `null` on EAGAIN (would block),
    /// `0` on EOF, positive byte count on data, and `error.IoFailed` on fatal errors.
    fn readNonblocking(fd: posix.fd_t, buf: []u8) error{IoFailed}!?usize {
        while (true) {
            if (comptime builtin.link_libc) {
                const rc = std.c.read(fd, buf.ptr, buf.len);
                switch (std.c.errno(rc)) {
                    .SUCCESS => return @intCast(rc),
                    .INTR => continue,
                    .AGAIN => return null,
                    else => return error.IoFailed,
                }
            } else {
                const rc = linux.read(fd, buf.ptr, buf.len);
                switch (linux.errno(rc)) {
                    .SUCCESS => return @intCast(rc),
                    .INTR => continue,
                    .AGAIN => return null,
                    else => return error.IoFailed,
                }
            }
        }
    }

    /// Nonblocking single-byte wakeup write with EINTR retry. EAGAIN is harmless
    /// because pending bytes already wake the poller.
    fn writeByte(fd: posix.fd_t, byte: u8) void {
        if (fd < 0) return;
        var b = [1]u8{byte};
        while (true) {
            if (comptime builtin.link_libc) {
                const rc = std.c.write(fd, &b, 1);
                switch (std.c.errno(rc)) {
                    .SUCCESS => return,
                    .INTR => continue,
                    else => return,
                }
            } else {
                const rc = linux.write(fd, &b, 1);
                switch (linux.errno(rc)) {
                    .SUCCESS => return,
                    .INTR => continue,
                    else => return,
                }
            }
        }
    }

    fn drainPipe(fd: posix.fd_t) void {
        if (fd < 0) return;
        var scratch: [256]u8 = undefined;
        while (true) {
            const maybe_n = readNonblocking(fd, &scratch) catch return;
            if (maybe_n) |n| {
                if (n == 0) return;
                continue;
            }
            return;
        }
    }

    fn sendSignal(pid: posix.pid_t, sig: posix.SIG) bool {
        if (comptime builtin.link_libc) {
            return std.c.kill(pid, sig) == 0;
        } else {
            return linux.errno(linux.kill(pid, sig)) == .SUCCESS;
        }
    }

    fn processExists(pid: posix.pid_t) bool {
        if (pid <= 0) return false;
        if (comptime builtin.link_libc) {
            const rc = std.c.kill(pid, @fromBackingInt(@intCast(0)));
            if (rc == 0) return true;
            return std.c.errno(rc) != .SRCH;
        } else {
            const rc = linux.kill(pid, @fromBackingInt(@intCast(0)));
            return linux.errno(rc) != .SRCH;
        }
    }

    const WaitPoll = enum { reaped, running, already_reaped };

    fn waitNoHang(pid: posix.pid_t) WaitPoll {
        var status: c_int = 0;
        while (true) {
            if (comptime builtin.link_libc) {
                const rc = std.c.waitpid(pid, &status, std.c.W.NOHANG);
                switch (std.c.errno(rc)) {
                    .SUCCESS => return if (rc == pid) .reaped else .running,
                    .INTR => continue,
                    .CHILD => return .already_reaped,
                    else => return .already_reaped,
                }
            } else {
                const rc = linux.waitpid(pid, &status, linux.W.NOHANG);
                switch (linux.errno(rc)) {
                    .SUCCESS => return if (rc == @as(usize, @intCast(pid))) .reaped else .running,
                    .INTR => continue,
                    .CHILD => return .already_reaped,
                    else => return .already_reaped,
                }
            }
        }
    }

    fn waitReapBlocking(pid: posix.pid_t) void {
        var status: c_int = 0;
        while (true) {
            if (comptime builtin.link_libc) {
                const rc = std.c.waitpid(pid, &status, 0);
                switch (std.c.errno(rc)) {
                    .SUCCESS => return,
                    .INTR => continue,
                    else => return,
                }
            } else {
                const rc = linux.waitpid(pid, &status, 0);
                switch (linux.errno(rc)) {
                    .SUCCESS => return,
                    .INTR => continue,
                    else => return,
                }
            }
        }
    }

    fn monotonicMs() u64 {
        if (comptime builtin.link_libc) {
            var ts: std.c.timespec = undefined;
            _ = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
            const sec: u64 = @intCast(@max(ts.sec, 0));
            const nsec: u64 = @intCast(@max(ts.nsec, 0));
            return sec * 1000 + nsec / std.time.ns_per_ms;
        } else {
            var ts: linux.timespec = undefined;
            _ = linux.clock_gettime(linux.CLOCK.MONOTONIC, &ts);
            const sec: u64 = @intCast(@max(ts.sec, 0));
            const nsec: u64 = @intCast(@max(ts.nsec, 0));
            return sec * 1000 + nsec / std.time.ns_per_ms;
        }
    }

    fn nanosleepChunk(ms: u64) void {
        if (comptime builtin.link_libc) {
            var req = std.c.timespec{
                .sec = @intCast(ms / 1000),
                .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
            };
            var rem: std.c.timespec = undefined;
            while (true) {
                const rc = std.c.nanosleep(&req, &rem);
                switch (std.c.errno(rc)) {
                    .SUCCESS => return,
                    .INTR => req = rem,
                    else => return,
                }
            }
        } else {
            var req = linux.timespec{
                .sec = @intCast(ms / 1000),
                .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
            };
            var rem: linux.timespec = undefined;
            while (true) {
                const rc = linux.nanosleep(&req, &rem);
                switch (linux.errno(rc)) {
                    .SUCCESS => return,
                    .INTR => req = rem,
                    else => return,
                }
            }
        }
    }

    fn sleepMs(ms: u64) void {
        if (ms == 0) return;
        nanosleepChunk(ms);
    }
};

// ---------------------------------------------------------------------------
// Internally synchronized domain hub (state + 256-entry queue + line framer)
// ---------------------------------------------------------------------------

/// Thread-safe domain core combining `ResyncState` and `RingQueue` under one short
/// spin lock. Holds no locks across backend I/O, child process I/O, or callbacks.
const Hub = struct {
    allocator: Allocator,
    lock: SpinLock = .{},
    state: resync.ResyncState,
    queue: ring_queue.RingQueue = .{},
    framer: LineFramer = .{}, // accessed only on stream-consumer thread (or single-threaded tests)
    sync_completed: bool = false, // per stream session; accessed only on stream-consumer thread
    approvals_dirty: bool = false,
    external_reasons: std.atomic.Value(u8) = .init(0),
    wake_ctx: ?*anyopaque = null,
    wake_fn: ?*const fn (ctx: ?*anyopaque) void = null,

    fn init(allocator: Allocator, sandbox_name: []const u8) error{ OutOfMemory, InvalidSandboxName }!Hub {
        return .{
            .allocator = allocator,
            .state = try resync.ResyncState.init(allocator, sandbox_name),
        };
    }

    /// Caller must guarantee no concurrent access (e.g. after thread join).
    fn deinit(self: *Hub) void {
        var old_ring = self.queue;
        self.queue = .{};
        old_ring.deinit(self.allocator);
        self.state.deinit();
    }

    fn signalWake(self: *Hub) void {
        if (self.wake_fn) |f| f(self.wake_ctx);
    }

    fn recordMalformed(self: *Hub) void {
        self.lock.acquire();
        self.state.recordMalformed();
        self.lock.release();
    }

    fn markOffline(self: *Hub, cause: resync.OfflineCause) void {
        self.lock.acquire();
        self.state.markOffline(cause);
        self.lock.release();
    }

    fn resetStreamSession(self: *Hub) void {
        self.framer.reset();
        self.sync_completed = false;
    }

    fn feedChunk(self: *Hub, bytes: []const u8) error{OutOfMemory}!void {
        for (bytes) |b| {
            if (self.framer.feedByte(b)) |result| try self.handleLineResult(result);
        }
    }

    fn finishStream(self: *Hub) error{OutOfMemory}!void {
        if (self.framer.finish()) |result| try self.handleLineResult(result);
    }

    fn feedChunkSafe(self: *Hub, bytes: []const u8) void {
        self.feedChunk(bytes) catch return;
    }

    fn finishStreamSafe(self: *Hub) void {
        self.finishStream() catch return;
    }

    fn handleLineResult(self: *Hub, result: LineResult) error{OutOfMemory}!void {
        switch (result) {
            .oversized => self.recordMalformed(),
            .line => |line| try self.processLineBytes(line),
        }
    }

    fn processLineBytes(self: *Hub, raw_line: []const u8) error{OutOfMemory}!void {
        const trimmed = std.mem.trim(u8, raw_line, " \t\r");
        if (trimmed.len == 0) return;

        const owned = parsers.parseEventLine(self.allocator, trimmed) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.recordMalformed();
                return;
            },
        };
        // Ownership passed to ingestOwnedEvent (which frees or moves on all paths).
        try self.ingestOwnedEvent(owned);
    }

    /// Advances normalized blocked baselines and unread_count with ZERO heap allocation/free and
    /// ZERO I/O while `Hub.lock` is held. New host keys stage a CoW baseline box OUTSIDE
    /// `Hub.lock` and commit via pointer swap + version check (retrying if another writer changed
    /// baselines). Existing keys reconcile `data.count` via atomic CAS to `max(old +| 1, count)`.
    /// @implements(SBX-EVT-001.I3#ff056c8d)
    fn applyLiveBlockedAlloc(self: *Hub, host: ?[]const u8, count: ?u64) error{OutOfMemory}!void {
        const h_opt: ?[]const u8 = if (host) |raw_host| blk: {
            const normalized = resync.normalizeBaselineHost(raw_host);
            break :blk if (normalized.len > 0) normalized else null;
        } else null;
        const h = h_opt orelse {
            self.lock.acquire();
            if (!self.state.dialog_open) self.state.unread_count +|= 1;
            self.lock.release();
            return;
        };
        const reported = count orelse 0;

        // Fast path: existing baseline host updates value via atomic CAS loop (no map insert / alloc).
        self.lock.acquire();
        if (self.state.baselines_box.map.getPtr(h)) |existing| {
            var old = @atomicLoad(u64, existing, .monotonic);
            while (true) {
                const next = @max(old +| 1, reported);
                if (@cmpxchgWeak(u64, existing, old, next, .monotonic, .monotonic)) |observed| {
                    old = observed;
                    continue;
                }
                break;
            }
            self.state.baselines_version +%= 1;
            if (!self.state.dialog_open) self.state.unread_count +|= 1;
            self.lock.release();
            return;
        }
        self.lock.release();

        // Slow path (new host key): all allocations happen OUTSIDE Hub.lock.
        while (true) {
            self.lock.acquire();
            const old_box = self.state.baselines_box;
            old_box.acquire(); // atomic refcount fetchAdd only — no allocation under lock
            const start_ver = self.state.baselines_version;
            self.lock.release();

            const staged = old_box.stagedWithHost(self.allocator, h, count) catch |err| {
                old_box.release(); // outside lock (may free)
                return err;
            };

            var committed = false;
            self.lock.acquire();
            if (self.state.baselines_box == old_box and self.state.baselines_version == start_ver) {
                self.state.baselines_box = staged; // state slot adopts staged's initial ref
                self.state.baselines_version +%= 1;
                if (!self.state.dialog_open) self.state.unread_count +|= 1;
                committed = true;
            }
            self.lock.release();

            // Drop all retired/temp references strictly OUTSIDE Hub.lock.
            if (committed) {
                old_box.release(); // our snapshot ref
                old_box.release(); // replaced state-slot ref (state slot now points to `staged`)
                return;
            }
            old_box.release(); // discard only our temp snapshot ref; state still owns its slot ref
            staged.release(); // discard uncommitted staged box
        }
    }

    /// Takes ownership of `ev` on all paths (enqueues, or frees after inspection).
    /// Zero heap allocations and zero frees occur while `Hub.lock` is held.
    fn ingestOwnedEvent(self: *Hub, ev: backend.Event) error{OutOfMemory}!void {
        const owned = ev;
        var moved_to_queue = false;
        defer if (!moved_to_queue) freeEvent(self.allocator, owned);

        // E1: unknown event type -> ignore line, increment counter, keep stream open.
        if (!isKnownEventType(owned.event_type)) {
            self.recordMalformed();
            return;
        }

        // sync/complete marks the end of the initial snapshot burst for this stream session.
        if (std.mem.eql(u8, owned.event_type, "sync") and eventActionEquals(&owned, "complete")) {
            self.sync_completed = true;
            return;
        }

        // I2: filter strictly to active sandbox name; ignore unrelated, unnamed, and daemon-global events.
        const sname = owned.sandbox_name orelse return;
        if (!std.mem.eql(u8, sname, self.state.activeSandbox())) return;

        // Pre-sync policy.network blocked snapshots are historical replay; startup/reconnect
        // resync already establishes baselines, so they must not enqueue or inflate unread_count.
        if (std.mem.eql(u8, owned.event_type, "policy.network") and eventActionEquals(&owned, "blocked") and owned.seq == null and !self.sync_completed) {
            return;
        }

        const is_blocked = isBlockedNetworkEvent(&owned);
        const is_approval = ring_queue.isApprovalType(owned.event_type);
        const should_refresh_approvals = is_approval or is_blocked;

        // Baseline + unread update commits atomically under short lock sections with zero alloc/free.
        if (is_blocked) try self.applyLiveBlockedAlloc(owned.host, owned.count);

        self.lock.acquire();
        const push_res = self.queue.push(owned); // fixed 256-entry ring push never allocates
        moved_to_queue = true;
        if (should_refresh_approvals) self.approvals_dirty = true;
        self.lock.release();

        // Outside lock: release overflow-evicted event and wake worker via self-pipe.
        if (push_res.evicted) |old_ev| freeEvent(self.allocator, old_ev);
        if (push_res.overflowed or should_refresh_approvals) self.signalWake();
    }

    fn summary(self: *Hub) resync.Summary {
        self.lock.acquire();
        var s = self.state.summary();
        s.queue_len = self.queue.len();
        s.resync_pending = self.queue.resyncRequested() or self.external_reasons.load(.acquire) != 0;
        self.lock.release();
        return s;
    }

    fn popEvent(self: *Hub) ?backend.Event {
        self.lock.acquire();
        defer self.lock.release();
        return self.queue.pop();
    }

    fn drainEvents(self: *Hub, dest: []backend.Event) usize {
        var n: usize = 0;
        self.lock.acquire();
        while (n < dest.len) {
            if (self.queue.pop()) |item| {
                dest[n] = item;
                n += 1;
            } else break;
        }
        self.lock.release();
        return n;
    }

    fn copyStatus(self: *Hub, dest: []u8) []const u8 {
        self.lock.acquire();
        defer self.lock.release();
        return self.state.copyStatus(dest);
    }

    fn baselineForHost(self: *Hub, host: []const u8) u64 {
        self.lock.acquire();
        defer self.lock.release();
        return self.state.baselineForHost(host);
    }

    fn setDialogOpen(self: *Hub, open: bool) void {
        self.lock.acquire();
        self.state.setDialogOpen(open);
        self.lock.release();
    }

    fn clearUnread(self: *Hub) void {
        self.lock.acquire();
        self.state.clearUnread();
        self.lock.release();
    }

    fn consumeOverflowFlag(self: *Hub) bool {
        self.lock.acquire();
        defer self.lock.release();
        return self.queue.takeResyncFlag();
    }

    fn takeApprovalsDirty(self: *Hub) bool {
        self.lock.acquire();
        defer self.lock.release();
        const dirty = self.approvals_dirty;
        self.approvals_dirty = false;
        return dirty;
    }

    /// Deep-clones approvals OUTSIDE `Hub.lock` from a retained immutable ref-counted snapshot.
    /// Under lock only an atomic refcount fetchAdd runs (zero heap alloc, zero free, zero I/O).
    fn cloneApprovals(self: *Hub, allocator: Allocator) resync.Error![]backend.ApprovalRequest {
        self.lock.acquire();
        const box = self.state.approvals_box;
        box.acquire();
        self.lock.release();

        defer box.release(); // runs outside lock; frees only on last reference
        return box.cloneItems(allocator);
    }

    /// Deep-clones network log OUTSIDE `Hub.lock` from a retained immutable ref-counted snapshot.
    fn cloneNetworkLog(self: *Hub, allocator: Allocator) resync.Error![]backend.NetworkLogEntry {
        self.lock.acquire();
        const box = self.state.network_log_box;
        box.acquire();
        self.lock.release();

        defer box.release(); // runs outside lock; frees only on last reference
        return box.cloneItems(allocator);
    }
};

// ---------------------------------------------------------------------------
// Public dedicated-thread event worker & ingress entry point (SBX-IN-001)
// ---------------------------------------------------------------------------

/// Stream source mode. Production default `.posix_child` spawns `sbx events
/// --no-input --json` directly on the worker thread and frames stdout itself.
/// `.backend_vtable` uses `SbxBackend.streamEvents` (for backend-driven/fake tests).
pub const StreamMode = enum {
    posix_child,
    backend_vtable,
};

/// Configuration for the daemon event worker.
pub const Options = struct {
    sandbox_name: []const u8,
    io: std.Io,
    program: []const u8 = "sbx",
    stream_mode: StreamMode = .posix_child,
    initial_backoff_ms: u64 = default_initial_backoff_ms,
    max_backoff_ms: u64 = default_max_backoff_ms,
    terminate_timeout_ms: u64 = default_terminate_timeout_ms,
};

/// Explicit domain error set for constructing and starting `EventWorker`.
pub const Error = error{
    OutOfMemory,
    InvalidSandboxName,
    InvalidOptions,
    PipeFailed,
    ThreadSpawnFailed,
};

/// Test-only signal delivery counters for asserting SIGTERM/SIGKILL teardown behavior.
const TerminationSignals = struct {
    sigterm: u64 = 0,
    sigkill: u64 = 0,
};

/// Dedicated OS-thread daemon event worker consuming `sbx events --no-input --json`
/// (or `SbxBackend.streamEvents`) into a 256-entry bounded queue with full state
/// resynchronization on startup, reconnect, overflow, and sandbox recreation.
/// Zero periodic polling, self-pipe wakeups, clean SIGTERM/bounded-wait/SIGKILL stop.
/// @implements(SBX-EVT-001#ad8ccfa9)
/// @implements(SBX-EVT-001.I1#169a39e5)
/// @implements(SBX-EVT-001.I2#24f053d6)
/// @implements(SBX-EVT-001.I3#ff056c8d)
/// @implements(SBX-EVT-001.I4#c463c104)
/// @implements(SBX-EVT-001.I5#514aac7d)
/// @implements(SBX-EVT-001.I6#f74fb7fb)
/// @implements(SBX-EVT-001.I7#a9d93248)
/// @implements(SBX-IN-001#96219b70)
pub const EventWorker = struct {
    allocator: Allocator,
    io: std.Io,
    backend: backend.SbxBackend,
    program: []u8,
    stream_mode: StreamMode,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    terminate_timeout_ms: u64,
    hub: Hub,
    wake_fds: [2]posix.fd_t = .{ -1, -1 },
    thread: ?std.Thread = null,
    stop_requested: std.atomic.Value(bool) = .init(false),
    thread_finished: std.atomic.Value(bool) = .init(false),
    resync_busy: std.atomic.Value(bool) = .init(false),
    child_pid_current: std.atomic.Value(posix.pid_t) = .init(0),
    spawn_attempts: std.atomic.Value(u64) = .init(0),
    streams_connected: std.atomic.Value(u64) = .init(0),
    sigterm_sent: std.atomic.Value(u64) = .init(0),
    sigkill_sent: std.atomic.Value(u64) = .init(0),
    current_backoff_ms: std.atomic.Value(u64) = .init(0),
    max_backoff_seen: std.atomic.Value(u64) = .init(0),
    worker_thread_id: std.atomic.Value(u64) = .init(0),
    stream_attached: std.atomic.Value(bool) = .init(false),
    // Worker-thread-only fields driving post-connect / post-reconnect resync inside sessions.
    connect_resync_reason: resync.ResyncReason = .startup,
    last_session_attached: bool = false,
    last_session_loop_ms: u64 = 0,

    /// Allocates worker state, creates `FD_CLOEXEC|O_NONBLOCK` self-pipe fds, and
    /// spawns the dedicated OS thread. Caller owns returned pointer via `deinit`.
    pub fn start(allocator: Allocator, sx: backend.SbxBackend, options: Options) Error!*EventWorker {
        if (options.initial_backoff_ms == 0 or options.max_backoff_ms < options.initial_backoff_ms or options.terminate_timeout_ms == 0) {
            return error.InvalidOptions;
        }

        const program_copy = allocator.dupe(u8, options.program) catch return error.OutOfMemory;
        var wake_fds: [2]posix.fd_t = undefined;
        if (!sys.createPipe(&wake_fds)) {
            allocator.free(program_copy);
            return error.PipeFailed;
        }

        var hub = Hub.init(allocator, options.sandbox_name) catch |err| {
            sys.closeFd(wake_fds[0]);
            sys.closeFd(wake_fds[1]);
            allocator.free(program_copy);
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.InvalidSandboxName => error.InvalidSandboxName,
            };
        };

        const w = allocator.create(EventWorker) catch {
            hub.deinit();
            sys.closeFd(wake_fds[0]);
            sys.closeFd(wake_fds[1]);
            allocator.free(program_copy);
            return error.OutOfMemory;
        };
        w.* = .{
            .allocator = allocator,
            .io = options.io,
            .backend = sx,
            .program = program_copy,
            .stream_mode = options.stream_mode,
            .initial_backoff_ms = options.initial_backoff_ms,
            .max_backoff_ms = options.max_backoff_ms,
            .terminate_timeout_ms = options.terminate_timeout_ms,
            .hub = hub,
            .wake_fds = wake_fds,
        };
        w.hub.wake_ctx = w;
        w.hub.wake_fn = EventWorker.wakeCallback;
        // Start OFFLINE until the stream child attaches AND startup resync succeeds (E2).
        // Thread not yet spawned -> single-threaded access, no lock needed.
        w.hub.state.markOffline(.stream_disconnected);

        w.thread = std.Thread.spawn(.{}, workerMainEntry, .{w}) catch {
            w.hub.deinit();
            sys.closeFd(wake_fds[0]);
            sys.closeFd(wake_fds[1]);
            allocator.free(program_copy);
            allocator.destroy(w);
            return error.ThreadSpawnFailed;
        };
        return w;
    }

    /// Signals worker to stop and wakes it via the self-pipe (non-blocking, EINTR-safe).
    pub fn stop(self: *EventWorker) void {
        self.stop_requested.store(true, .release);
        self.wakeSelfPipe();
    }

    /// Signals stop, joins the OS thread, and ONLY THEN closes self-pipe fds.
    /// Idempotent on the owning caller thread.
    pub fn stopAndJoin(self: *EventWorker) void {
        self.stop();
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        if (self.wake_fds[0] >= 0) {
            sys.closeFd(self.wake_fds[0]);
            self.wake_fds[0] = -1;
        }
        if (self.wake_fds[1] >= 0) {
            sys.closeFd(self.wake_fds[1]);
            self.wake_fds[1] = -1;
        }
    }

    /// Full teardown: stop, join, free queue/state, and destroy worker.
    pub fn deinit(self: *EventWorker) void {
        const allocator = self.allocator;
        self.stopAndJoin();
        self.hub.deinit();
        if (self.program.len > 0) allocator.free(self.program);
        allocator.destroy(self);
    }

    /// Scalar + sanitized static-literal status snapshot safe to read on UI thread.
    pub fn summary(self: *EventWorker) resync.Summary {
        return self.hub.summary();
    }

    /// Pops oldest owned event by value (caller frees via `freeEvent` or `event.deinit`).
    pub fn popEvent(self: *EventWorker) ?backend.Event {
        return self.hub.popEvent();
    }

    /// Pops up to `dest.len` owned events into caller storage (never shared pointers).
    pub fn drainEvents(self: *EventWorker, dest: []backend.Event) usize {
        return self.hub.drainEvents(dest);
    }

    /// Frees an event returned by `popEvent` or `drainEvents`.
    pub fn freeEvent(self: *EventWorker, event: *backend.Event) void {
        event.deinit(self.allocator);
    }

    /// Copies sanitized sandbox status into caller-provided buffer and returns that slice.
    pub fn copySandboxStatus(self: *EventWorker, dest: []u8) []const u8 {
        return self.hub.copyStatus(dest);
    }

    /// Deep-clones open approvals into `allocator` without holding the internal spin lock.
    pub fn cloneApprovals(self: *EventWorker, allocator: Allocator) resync.Error![]backend.ApprovalRequest {
        return self.hub.cloneApprovals(allocator);
    }

    /// Deep-clones blocked network log into `allocator` without holding the internal spin lock.
    pub fn cloneNetworkLog(self: *EventWorker, allocator: Allocator) resync.Error![]backend.NetworkLogEntry {
        return self.hub.cloneNetworkLog(allocator);
    }

    /// Returns current blocked baseline count for `host` (0 when absent).
    pub fn baselineForHost(self: *EventWorker, host: []const u8) u64 {
        return self.hub.baselineForHost(host);
    }

    /// Host-user UI action only: tracks Notifications & Approvals dialog state.
    pub fn setDialogOpen(self: *EventWorker, open: bool) void {
        self.hub.setDialogOpen(open);
    }

    /// Host-user UI action only: resets unread counter when viewing notifications.
    pub fn clearUnread(self: *EventWorker) void {
        self.hub.clearUnread();
    }

    /// Requests full resync on the worker thread (coalesced atomically, self-pipe woken).
    pub fn requestResync(self: *EventWorker, reason: resync.ResyncReason) void {
        _ = self.hub.external_reasons.fetchOr(resync.bitForReason(reason), .release);
        self.wakeSelfPipe();
    }

    /// Triggers sandbox recreation resync (`SBX-EVT-001.I3`): resets baselines and
    /// clears stale approvals, then runs full `ls` + `policy approval ls` + `policy log`.
    pub fn notifySandboxRecreation(self: *EventWorker) void {
        self.requestResync(.recreation);
    }

    /// Runs full resync synchronously (or coalesces onto worker if already running).
    pub fn runFullResyncNow(self: *EventWorker, reason: resync.ResyncReason) resync.Error!void {
        if (self.resync_busy.cmpxchgStrong(false, true, .acquire, .monotonic) != null) {
            self.requestResync(reason);
            return;
        }
        defer self.resync_busy.store(false, .release);
        return self.runResyncNowInternal(reason);
    }

    fn runResyncNowInternal(self: *EventWorker, reason: resync.ResyncReason) resync.Error!void {
        const sandbox = self.hub.state.activeSandbox();

        if (reason == .recreation) {
            self.hub.lock.acquire();
            var retired = self.hub.state.resetForRecreation();
            self.hub.lock.release();
            retired.deinit(self.allocator);
        }

        var cause: ?resync.OfflineCause = null;
        var snap = resync.fetchSnapshot(self.allocator, self.backend, sandbox, &cause) catch |err| {
            self.hub.lock.acquire();
            self.hub.state.markOffline(cause orelse .daemon_unreachable);
            self.hub.lock.release();
            return err;
        };
        defer snap.deinit(self.allocator);

        self.hub.lock.acquire();
        const attached_now = self.stream_attached.load(.acquire);
        const prev_cause = self.hub.state.offline_cause;
        var retired = self.hub.state.applySnapshot(reason, &snap);
        if (!attached_now) {
            // SBX-EVT-001.E2: never clear OFFLINE from side-band backend resync while stream is down.
            self.hub.state.markOffline(prev_cause orelse .stream_disconnected);
        }
        self.hub.lock.release();
        retired.deinit(self.allocator); // outside lock
    }

    fn runResyncCycleSafe(self: *EventWorker, reason: resync.ResyncReason) bool {
        if (self.stop_requested.load(.acquire)) return false;
        self.runFullResyncNow(reason) catch return false;
        return true;
    }

    fn runApprovalsRefreshSafe(self: *EventWorker) bool {
        if (self.stop_requested.load(.acquire)) return false;
        const sandbox = self.hub.state.activeSandbox();
        const out = self.backend.listApprovals(self.allocator);
        switch (out) {
            .err => |be| {
                var owned = be;
                owned.deinit(self.allocator);
                return false;
            },
            .ok => |items| {
                // filterActiveApprovals consumes `items` on both success and OOM.
                const filtered = resync.filterActiveApprovals(self.allocator, items, sandbox) catch return false;
                // Stage box allocation OUTSIDE lock; stageApprovalsBox consumes `filtered` on OOM too.
                const new_box = self.hub.state.stageApprovalsBox(filtered) catch return false;
                self.hub.lock.acquire();
                var retired = self.hub.state.applyApprovalsOnly(new_box);
                self.hub.lock.release();
                retired.deinit(self.allocator); // outside lock
                return true;
            },
        }
    }

    fn serviceRequestedReasons(self: *EventWorker) void {
        if (self.stop_requested.load(.acquire)) return;
        var bits = self.hub.external_reasons.load(.acquire);
        if (!self.stream_attached.load(.acquire)) {
            // Defer .startup/.reconnect full resync until AFTER stream attach; leave their bits pending.
            bits &= ~(resync.bitForReason(.startup) | resync.bitForReason(.reconnect));
        }
        if (bits == 0) return;
        _ = self.hub.external_reasons.fetchAnd(~bits, .acq_rel); // claim coalesced bits atomically
        const reasons = [_]resync.ResyncReason{ .startup, .reconnect, .overflow, .recreation };
        for (reasons) |r| {
            if ((bits & resync.bitForReason(r)) == 0) continue;
            if (self.stop_requested.load(.acquire)) return;
            _ = self.runResyncCycleSafe(r);
        }
    }

    fn serviceSessionWork(self: *EventWorker) void {
        if (self.stop_requested.load(.acquire)) return;
        if (self.hub.consumeOverflowFlag()) {
            _ = self.runResyncCycleSafe(.overflow);
        }
        if (self.stop_requested.load(.acquire)) return;
        self.serviceRequestedReasons();
        if (self.stop_requested.load(.acquire)) return;
        if (self.hub.takeApprovalsDirty()) {
            _ = self.runApprovalsRefreshSafe();
        }
    }

    fn noteBackoffObserved(self: *EventWorker, ms: u64) void {
        var prev = self.max_backoff_seen.load(.monotonic);
        while (ms > prev) {
            prev = self.max_backoff_seen.cmpxchgWeak(prev, ms, .monotonic, .monotonic) orelse return;
        }
    }

    /// Bounded backoff sleep via self-pipe poll. Drains stale wake bytes up front and NEVER returns
    /// early on non-stop wakeups: continues waiting until `deadline` unless `stop_requested` becomes
    /// true (`SBX-EVT-001.I4`). Stale approval.opened/overflow bytes cannot collapse backoff.
    fn sleepInterruptible(self: *EventWorker, ms: u64) void {
        sys.drainPipe(self.wake_fds[0]);
        const deadline = sys.monotonicMs() +| ms;
        while (!self.stop_requested.load(.acquire)) {
            const now = sys.monotonicMs();
            if (now >= deadline) return;
            const remaining = deadline - now;
            const timeout: i32 = @intCast(@min(remaining, @as(u64, std.math.maxInt(i32))));
            var pfd = [_]posix.pollfd{.{ .fd = self.wake_fds[0], .events = posix.POLL.IN, .revents = 0 }};
            const ready = posix.poll(&pfd, timeout) catch return;
            if (ready > 0) sys.drainPipe(self.wake_fds[0]);
            // Loop re-checks deadline and stop_requested; non-stop wakeups never end the sleep early.
        }
    }

    /// SIGTERM -> bounded wait -> SIGKILL fallback -> blocking EINTR-safe waitpid reap.
    fn terminateAndReapChild(self: *EventWorker, pid: posix.pid_t) void {
        switch (sys.waitNoHang(pid)) {
            .reaped, .already_reaped => return,
            .running => {},
        }
        if (sys.sendSignal(pid, .TERM)) {
            _ = self.sigterm_sent.fetchAdd(1, .acq_rel);
        }
        const start_ms = sys.monotonicMs();
        while (true) {
            switch (sys.waitNoHang(pid)) {
                .reaped, .already_reaped => return,
                .running => {},
            }
            const now = sys.monotonicMs();
            const elapsed = if (now >= start_ms) now - start_ms else self.terminate_timeout_ms;
            if (elapsed >= self.terminate_timeout_ms) break;
            sys.sleepMs(@min(self.terminate_timeout_ms - elapsed, @as(u64, 2)));
        }
        if (sys.sendSignal(pid, .KILL)) {
            _ = self.sigkill_sent.fetchAdd(1, .acq_rel);
        }
        sys.waitReapBlocking(pid);
    }

    fn runStreamSession(self: *EventWorker) u64 {
        switch (self.stream_mode) {
            .posix_child => self.runPosixSession(),
            .backend_vtable => self.runBackendSession(),
        }
        return self.last_session_loop_ms;
    }

    /// Runs one `sbx events --no-input --json` child session on the worker thread.
    /// Resets `LineFramer` per session, spawns/attaches child FIRST, then runs `.startup` or
    /// `.reconnect` full resync (`SBX-EVT-001.I3`/`S2`) BEFORE entering the idle poll loop.
    fn runPosixSession(self: *EventWorker) void {
        self.last_session_attached = false;
        self.last_session_loop_ms = 0;
        // Fresh framing and sync state per stream session: never leak partial bytes or snapshot state across reconnects.
        self.hub.resetStreamSession();

        _ = self.spawn_attempts.fetchAdd(1, .acq_rel);
        var argv = [_][]const u8{ self.program, "events", "--no-input", "--json" };
        security.input.validateDirectArgv(argv[0], argv[1..]) catch {
            self.hub.markOffline(.spawn_failed);
            return;
        };

        const spawned = std.process.spawn(self.io, .{
            .argv = &argv,
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        });
        var child = spawned catch {
            self.hub.markOffline(.spawn_failed);
            return;
        };
        const pid = child.id orelse {
            if (child.stdout) |f| sys.closeFd(f.handle);
            if (child.stderr) |f| sys.closeFd(f.handle);
            self.hub.markOffline(.spawn_failed);
            return;
        };
        self.child_pid_current.store(pid, .release);

        const stdout_fd: posix.fd_t = if (child.stdout) |f| f.handle else -1;
        var stderr_fd: posix.fd_t = if (child.stderr) |f| f.handle else -1;
        _ = &child;

        defer {
            self.stream_attached.store(false, .release);
            self.terminateAndReapChild(pid);
            sys.closeFd(stdout_fd);
            sys.closeFd(stderr_fd);
            self.child_pid_current.store(0, .release);
        }

        if (stdout_fd < 0 or !sys.setNonblock(stdout_fd) or !sys.setCloexec(stdout_fd)) {
            self.hub.markOffline(.stream_disconnected);
            return;
        }
        if (stderr_fd >= 0 and (!sys.setNonblock(stderr_fd) or !sys.setCloexec(stderr_fd))) {
            self.hub.markOffline(.stream_disconnected);
            return;
        }

        // Stream child is spawned and attached -> mark attached and run post-connect resync NOW.
        self.stream_attached.store(true, .release);
        _ = self.streams_connected.fetchAdd(1, .acq_rel);
        self.last_session_attached = true;
        _ = self.runResyncCycleSafe(self.connect_resync_reason);

        const loop_start_ms = sys.monotonicMs();
        var buf: [8192]u8 = undefined;
        var stream_open = true;

        while (!self.stop_requested.load(.acquire) and stream_open) {
            self.serviceSessionWork();
            if (self.stop_requested.load(.acquire)) break;

            var poll_fds = [_]posix.pollfd{
                .{ .fd = stdout_fd, .events = posix.POLL.IN, .revents = 0 },
                .{ .fd = stderr_fd, .events = posix.POLL.IN, .revents = 0 },
                .{ .fd = self.wake_fds[0], .events = posix.POLL.IN, .revents = 0 },
            };
            // Infinite poll: zero periodic polling. Woken strictly by child pipes or self-pipe.
            _ = posix.poll(&poll_fds, -1) catch break;
            if (self.stop_requested.load(.acquire)) break;

            const wake_events = posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR;
            if ((poll_fds[2].revents & wake_events) != 0) {
                sys.drainPipe(self.wake_fds[0]);
            }

            const stderr_events = posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL;
            if (stderr_fd >= 0 and (poll_fds[1].revents & stderr_events) != 0) {
                var close_stderr = false;
                while (true) {
                    const maybe_n = sys.readNonblocking(stderr_fd, &buf) catch {
                        close_stderr = true; // error.IoFailed: close fd so poll never spins on error
                        break;
                    };
                    const n = maybe_n orelse break; // EAGAIN
                    if (n == 0) {
                        close_stderr = true; // EOF: close fd and set -1 so poll ignores closed stderr
                        break;
                    }
                }
                if (close_stderr or (poll_fds[1].revents & posix.POLL.NVAL) != 0) {
                    sys.closeFd(stderr_fd);
                    stderr_fd = -1;
                    poll_fds[1].fd = -1;
                }
            }

            const stdout_events = posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL;
            if ((poll_fds[0].revents & stdout_events) != 0) {
                while (true) {
                    const maybe_n = sys.readNonblocking(stdout_fd, &buf) catch {
                        stream_open = false;
                        break;
                    };
                    const n = maybe_n orelse break; // EAGAIN
                    if (n == 0) {
                        self.hub.finishStreamSafe();
                        stream_open = false;
                        break;
                    }
                    self.hub.feedChunkSafe(buf[0..n]);
                    if (self.stop_requested.load(.acquire)) break;
                }
            }
        }
        self.last_session_loop_ms = sys.monotonicMs() -| loop_start_ms;
    }

    fn runBackendSession(self: *EventWorker) void {
        self.hub.resetStreamSession();
        self.last_session_attached = true;
        self.stream_attached.store(true, .release);
        defer self.stream_attached.store(false, .release);
        _ = self.streams_connected.fetchAdd(1, .acq_rel);

        const loop_start_ms = sys.monotonicMs();
        _ = self.runResyncCycleSafe(self.connect_resync_reason);

        const outcome = self.backend.streamEvents(self.allocator, .{
            .ctx = self,
            .on_event = EventWorker.backendEventCallback,
            .on_malformed = EventWorker.backendMalformedCallback,
        });
        switch (outcome) {
            .ok => {
                // Clean end of backend stream (e.g. finite fixture consumed): do not replay.
                // Park on self-pipe, still servicing explicit resync requests until stop.
                while (!self.stop_requested.load(.acquire)) {
                    self.serviceSessionWork();
                    if (self.stop_requested.load(.acquire)) break;
                    var pfd = [_]posix.pollfd{.{ .fd = self.wake_fds[0], .events = posix.POLL.IN, .revents = 0 }};
                    _ = posix.poll(&pfd, -1) catch break;
                    sys.drainPipe(self.wake_fds[0]);
                }
                self.last_session_loop_ms = sys.monotonicMs() -| loop_start_ms;
            },
            .err => |be| {
                self.stream_attached.store(false, .release);
                self.last_session_attached = false;
                const kind = be.kind;
                var owned = be;
                owned.deinit(self.allocator);
                const cause: resync.OfflineCause = switch (kind) {
                    .malformed_json, .missing_field, .invalid_field_type => .malformed_response,
                    .missing_executable, .spawn_failed => .spawn_failed,
                    .io_failed => .daemon_unreachable,
                    else => .command_failed,
                };
                self.hub.markOffline(cause);
                self.last_session_loop_ms = sys.monotonicMs() -| loop_start_ms;
            },
        }
    }

    fn backendEventCallback(ctx: ?*anyopaque, event: *const backend.Event) void {
        if (ctx == null) return;
        const self: *EventWorker = @ptrCast(@alignCast(ctx.?));
        const copy = cloneEvent(self.allocator, event) catch return;
        // ingestOwnedEvent consumes ownership of `copy` on all paths (incl. OOM).
        self.hub.ingestOwnedEvent(copy) catch return;
    }

    fn backendMalformedCallback(ctx: ?*anyopaque) void {
        if (ctx == null) return;
        const self: *EventWorker = @ptrCast(@alignCast(ctx.?));
        self.hub.recordMalformed();
    }

    fn threadLoop(self: *EventWorker) void {
        self.worker_thread_id.store(@intCast(std.Thread.getCurrentId()), .release);
        defer self.thread_finished.store(true, .release);

        var backoff_ms: u64 = self.initial_backoff_ms;
        var startup_pending = true;

        while (!self.stop_requested.load(.acquire)) {
            self.serviceRequestedReasons();
            if (self.stop_requested.load(.acquire)) break;

            // Connect-class resync (.startup on first attached session, .reconnect afterwards) is
            // executed INSIDE the session AFTER the stream child is spawned/attached, never pre-spawn.
            self.connect_resync_reason = if (startup_pending) .startup else .reconnect;
            const session_loop_ms = self.runStreamSession();
            const session_attached = self.last_session_attached;
            if (session_attached) startup_pending = false;
            if (self.stop_requested.load(.acquire)) break;

            self.stream_attached.store(false, .release);
            if (session_attached) {
                // Stream disconnected -> keep last known state and show sanitized OFFLINE badge.
                // On spawn failure `runPosixSession` already set `.spawn_failed`; keep that cause.
                self.hub.markOffline(.stream_disconnected);
            }

            // Reset backoff only after a stream session proved stable; fast-exiting
            // children keep escalating backoff even if side-band resync succeeds.
            const stable_ms: u64 = @max(self.initial_backoff_ms *| 4, @as(u64, 200));
            const session_stable = session_attached and session_loop_ms >= stable_ms;
            if (session_stable) backoff_ms = self.initial_backoff_ms;

            self.current_backoff_ms.store(backoff_ms, .release);
            self.noteBackoffObserved(backoff_ms);
            sys.drainPipe(self.wake_fds[0]); // drain stale self-pipe wake bytes before backoff
            self.sleepInterruptible(backoff_ms);
            if (self.stop_requested.load(.acquire)) break;

            self.serviceRequestedReasons();
            if (self.stop_requested.load(.acquire)) break;

            backoff_ms = if (session_stable)
                self.initial_backoff_ms
            else
                resync.nextBackoffMs(backoff_ms, self.initial_backoff_ms, self.max_backoff_ms);
        }
    }

    fn workerMainEntry(w: *EventWorker) void {
        w.threadLoop();
    }

    /// Test-only: true while worker thread handle is retained (not yet joined).
    fn isRunning(self: *const EventWorker) bool {
        return self.thread != null;
    }

    /// Test-only: true after worker thread main loop has exited.
    fn hasStopped(self: *const EventWorker) bool {
        return self.thread_finished.load(.acquire);
    }

    /// Test-only: current reconnect backoff in milliseconds.
    fn currentBackoffMs(self: *const EventWorker) u64 {
        return self.current_backoff_ms.load(.acquire);
    }

    /// Test-only: maximum reconnect backoff observed in milliseconds.
    fn maxBackoffObserved(self: *const EventWorker) u64 {
        return self.max_backoff_seen.load(.acquire);
    }

    /// Test-only: number of stream spawn attempts performed by worker thread.
    fn spawnAttempts(self: *const EventWorker) u64 {
        return self.spawn_attempts.load(.acquire);
    }

    /// Test-only: number of stream sessions attached by worker thread.
    fn streamsConnected(self: *const EventWorker) u64 {
        return self.streams_connected.load(.acquire);
    }

    /// Test-only: OS thread ID of worker thread (0 before recorded).
    fn workerThreadId(self: *const EventWorker) u64 {
        return self.worker_thread_id.load(.acquire);
    }

    /// Test-only: SIGTERM and SIGKILL delivery counts for child teardown assertions.
    fn terminationSignals(self: *const EventWorker) TerminationSignals {
        return .{
            .sigterm = self.sigterm_sent.load(.acquire),
            .sigkill = self.sigkill_sent.load(.acquire),
        };
    }

    /// Test-only: internal self-pipe fds (exposed privately only to tests in this file).
    fn selfPipeFds(self: *const EventWorker) [2]posix.fd_t {
        return self.wake_fds;
    }

    fn wakeSelfPipe(self: *EventWorker) void {
        sys.writeByte(self.wake_fds[1], 1);
    }

    fn wakeCallback(ctx: ?*anyopaque) void {
        if (ctx) |ptr| {
            const self: *EventWorker = @ptrCast(@alignCast(ptr));
            self.wakeSelfPipe();
        }
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn readFixture(allocator: Allocator, path: []const u8) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
}

fn makePaddedEventLine(allocator: Allocator, target_len: usize) ![]u8 {
    const prefix = "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"pad.example.com\"},\"pad\":\"";
    const suffix = "\"}";
    std.debug.assert(target_len >= prefix.len + suffix.len);
    const fill = target_len - prefix.len - suffix.len;
    const out = try allocator.alloc(u8, target_len);
    @memcpy(out[0..prefix.len], prefix);
    @memset(out[prefix.len .. prefix.len + fill], 'x');
    @memcpy(out[prefix.len + fill ..], suffix);
    return out;
}

fn activeBlockedLine(host: []const u8) ![]u8 {
    return std.fmt.allocPrint(std.testing.allocator, "{{\"id\":\"id-{s}\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{{\"host\":\"{s}\"}}}}\n", .{ host, host });
}

test "SBX-EVT-001.I1 64 KiB line limit drains oversized lines to newline and counts malformed once" {
    // @test(SBX-EVT-001.I1#169a39e5)
    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    // Exactly 65536 bytes is within the 64 KiB limit.
    const exact = try makePaddedEventLine(allocator, max_line_bytes);
    defer allocator.free(exact);
    try hub.feedChunk(exact);
    try hub.feedChunk("\n");
    try std.testing.expectEqual(@as(usize, 1), hub.summary().queue_len);
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
    const first = hub.popEvent() orelse return error.MissingExpectedEvent;
    freeEvent(allocator, first);

    // 65537 bytes is oversized: drained to newline, counted malformed ONCE, stream stays open.
    const oversized = try makePaddedEventLine(allocator, max_line_bytes + 1);
    defer allocator.free(oversized);
    try hub.feedChunk(oversized);
    // Feed subsequent valid line before newline? Must be on NEXT line after \n.
    try hub.feedChunk("\n{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"after.example.com\"}}\n");
    try std.testing.expectEqual(@as(u64, 1), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(usize, 1), hub.summary().queue_len);
    const ev_after = hub.popEvent().?;
    defer freeEvent(allocator, ev_after);
    try std.testing.expectEqualStrings("after.example.com", ev_after.host.?);

    // Oversized line split across irregular chunks with embedded fake JSON (no newline)
    // must count as ONE malformed line and drain everything up to the real newline.
    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(allocator);
    try big.appendSlice(allocator, "junk");
    while (big.items.len <= max_line_bytes * 2 + 1024) {
        try big.appendSlice(allocator, "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\"}");
    }
    try std.testing.expect(big.items.len > max_line_bytes * 2);
    var offset: usize = 0;
    const step_sizes = [_]usize{ 1, 17, 4096, 3, 65536, 9, 12345 };
    var step_i: usize = 0;
    while (offset < big.items.len) {
        const step = step_sizes[step_i % step_sizes.len];
        const end = @min(big.items.len, offset + step);
        try hub.feedChunk(big.items[offset..end]);
        offset = end;
        step_i += 1;
    }
    try hub.feedChunk("\n{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"final.example.com\"}}\n");
    try std.testing.expectEqual(@as(u64, 2), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(usize, 1), hub.summary().queue_len);
    const ev_final = hub.popEvent().?;
    defer freeEvent(allocator, ev_final);
    try std.testing.expectEqualStrings("final.example.com", ev_final.host.?);

    // Unterminated oversized line at EOF also counts malformed once.
    try hub.feedChunk(oversized);
    try hub.finishStream();
    try std.testing.expectEqual(@as(u64, 3), hub.summary().malformed_count);
}

test "SBX-EVT-001.E1 invalid JSON and unknown event types increment counter while stream stays open" {
    // @test(SBX-EVT-001.E1#232e46f4)
    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    const stream_text =
        "\n" ++
        "   \r\n" ++
        "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"first.example.com\"}}\n" ++
        "not-json\n" ++
        "{\"type\":\n" ++
        "{\"type\":\"unknown.event\",\"sandbox_name\":\"claude-demo\"}\n" ++
        "{\"type\":\"network.unknown_kind\",\"sandbox_name\":\"claude-demo\"}\n" ++
        "{}\n" ++
        "[1,2,3]\n" ++
        "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"port\":99999}}\n" ++
        "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"second.example.com\"}}\n" ++
        "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"third.example.com\"}}\n";

    // Feed one byte at a time to prove framing never drops sync on malformed content.
    for (stream_text) |b| {
        var one = [1]u8{b};
        try hub.feedChunk(&one);
    }

    const s = hub.summary();
    try std.testing.expectEqual(@as(u64, 7), s.malformed_count); // 7 bad lines, blank lines excluded
    try std.testing.expectEqual(@as(usize, 3), s.queue_len); // stream stayed open through all errors

    const ids = [_][]const u8{ "first.example.com", "second.example.com", "third.example.com" };
    for (ids) |expected_host| {
        const ev = hub.popEvent() orelse return error.MissingExpectedEvent;
        defer freeEvent(allocator, ev);
        try std.testing.expectEqualStrings(expected_host, ev.host.?);
    }
}

test "SBX-EVT-001.I6 malformed diagnostic counter clamps at maxInt(u64) via ingestion" {
    // @test(SBX-EVT-001.I6#f74fb7fb)
    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();
    hub.lock.acquire();
    hub.state.malformed_count = std.math.maxInt(u64) - 1;
    hub.lock.release();
    try hub.feedChunk("bad1\nbad2\nbad3\n{\"type\":\"nope\"}\n");
    try std.testing.expectEqual(std.math.maxInt(u64), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(usize, 0), hub.summary().queue_len);
}

test "SBX-EVT-001.I2 filters arrived events to active sandbox name on ground-truth fixture" {
    // @test(SBX-EVT-001.I2#24f053d6)
    const allocator = std.testing.allocator;
    const input = try readFixture(allocator, "testdata/sbx/json/events.json");
    defer allocator.free(input);

    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();
    try hub.feedChunk(input);

    const s = hub.summary();
    try std.testing.expectEqual(@as(usize, 8), s.queue_len);
    try std.testing.expectEqual(@as(u64, 2), s.unread_count); // live policy.network blocked + legacy network.blocked
    try std.testing.expectEqual(@as(u64, 0), hub.baselineForHost("registry.npmjs.org")); // pre-sync snapshot replay skipped
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("blocked-live.example.com"));
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("blocked-live.example.com:443"));
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("legacy.example.com"));
    try std.testing.expectEqual(@as(u64, 0), hub.baselineForHost("ads.example.com")); // other-sandbox ignored
    try std.testing.expectEqual(@as(u64, 0), s.malformed_count);

    const expected_types = [_][]const u8{
        "sandbox.lifecycle",
        "sandbox.ports",
        "policy.network",
        "policy.network",
        "policy.network",
        "policy.approval",
        "approval.opened",
        "network.blocked",
    };
    const expected_hosts = [_]?[]const u8{
        null,
        null,
        "deb.debian.org:443",
        "blocked-live.example.com:443",
        "allowed-live.example.com:443",
        null,
        null,
        "legacy.example.com",
    };
    for (expected_types, expected_hosts) |expected_type, expected_host| {
        const ev = hub.popEvent() orelse return error.MissingExpectedEvent;
        defer freeEvent(allocator, ev);
        try std.testing.expectEqualStrings(expected_type, ev.event_type);
        try std.testing.expectEqualStrings("claude-demo", ev.sandbox_name.?);
        if (expected_host) |host| {
            try std.testing.expectEqualStrings(host, ev.host.?);
        } else {
            try std.testing.expect(ev.host == null);
        }
    }

    // Prefix/suffix and case variants of sandbox name must not match.
    try hub.feedChunk("{\"type\":\"network.blocked\",\"sandbox_name\":\"Claude-Demo\",\"data\":{\"host\":\"case.example.com\"}}\n");
    try hub.feedChunk("{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo.other\",\"data\":{\"host\":\"suffix.example.com\"}}\n");
    try hub.feedChunk("{\"type\":\"network.blocked\",\"data\":{\"host\":\"noname.example.com\"}}\n");
    try std.testing.expectEqual(@as(usize, 0), hub.summary().queue_len);
    try std.testing.expectEqual(@as(u64, 2), hub.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
}

test "SBX-EVT-001.S1 live blocked events enqueue, update baselines, and increment unread counter" {
    // @test(SBX-EVT-001.S1#cc2dccf9)
    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    const l1 = try activeBlockedLine("api.example.com");
    defer allocator.free(l1);
    const l2 = try activeBlockedLine("registry.npmjs.org");
    defer allocator.free(l2);
    const l_other = "{\"type\":\"network.blocked\",\"sandbox_name\":\"other-sb\",\"data\":{\"host\":\"other.example.com\"}}\n";
    try hub.feedChunk(l1);
    try hub.feedChunk(l2);
    try hub.feedChunk(l_other);

    const s = hub.summary();
    try std.testing.expectEqual(@as(usize, 2), s.queue_len);
    try std.testing.expectEqual(@as(u64, 2), s.unread_count);
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("api.example.com"));
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("registry.npmjs.org"));
    try std.testing.expectEqual(@as(u64, 0), hub.baselineForHost("other.example.com"));

    hub.setDialogOpen(true);
    try std.testing.expectEqual(@as(u64, 0), hub.summary().unread_count);
    try hub.feedChunk(l1); // baseline 2, unread stays 0 while dialog open
    try std.testing.expectEqual(@as(u64, 0), hub.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 2), hub.baselineForHost("api.example.com"));
    hub.setDialogOpen(false);
    try hub.feedChunk(l2);
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
}

test "SBX-EVT-001.S1 policy.network snapshot replay, sync complete, and live blocked refresh alerts" {
    // @test(SBX-EVT-001.S1#cc2dccf9)
    // @test(SBX-EVT-001.I2#24f053d6)
    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    // Initial sbx v0.54.1 snapshot burst: pre-sync events carry no seq field.
    try hub.feedChunk(
        "{\"type\":\"sandbox.lifecycle\",\"action\":\"started\",\"sandbox_name\":\"claude-demo\",\"data\":{\"status\":\"running\"}}\n" ++
            "{\"type\":\"sandbox.ports\",\"action\":\"published\",\"sandbox_name\":\"claude-demo\",\"data\":{\"ports\":[]}}\n" ++
            "{\"type\":\"policy.network\",\"action\":\"allowed\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"api.example.com\",\"reason\":\"matched allow rule\"}}\n" ++
            "{\"type\":\"policy.network\",\"action\":\"blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"snapshot.example.com\",\"reason\":\"No matching allow rule (default deny)\"}}\n",
    );
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(u64, 0), hub.summary().unread_count);
    try std.testing.expectEqual(@as(usize, 3), hub.summary().queue_len);
    try std.testing.expectEqual(@as(u64, 0), hub.baselineForHost("snapshot.example.com"));
    try std.testing.expect(!hub.takeApprovalsDirty());

    try hub.feedChunk("{\"type\":\"sync\",\"action\":\"complete\"}\n");
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(u64, 0), hub.summary().unread_count);
    try std.testing.expectEqual(@as(usize, 3), hub.summary().queue_len);

    // Live post-sync blocked event WITH seq: unread + baseline + queue + live approvals refresh.
    try hub.feedChunk("{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":1,\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"live-blocked.example.com\",\"reason\":\"No matching allow rule (default deny)\"}}\n");
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("live-blocked.example.com"));
    try std.testing.expectEqual(@as(usize, 4), hub.summary().queue_len);
    try std.testing.expect(hub.takeApprovalsDirty());
    try std.testing.expect(!hub.takeApprovalsDirty());

    // Live post-sync blocked event WITHOUT seq is also live once sync_completed is true.
    try hub.feedChunk("{\"type\":\"policy.network\",\"action\":\"blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"post-sync.example.com\",\"reason\":\"No matching allow rule (default deny)\"}}\n");
    try std.testing.expectEqual(@as(u64, 2), hub.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("post-sync.example.com"));
    try std.testing.expectEqual(@as(usize, 5), hub.summary().queue_len);
    try std.testing.expect(hub.takeApprovalsDirty());

    // Live blocked event for an unrelated sandbox is ignored (SBX-EVT-001.I2).
    try hub.feedChunk("{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":2,\"sandbox_name\":\"other-sandbox\",\"data\":{\"host\":\"other-live.example.com\",\"reason\":\"No matching allow rule (default deny)\"}}\n");
    try std.testing.expectEqual(@as(u64, 2), hub.summary().unread_count);
    try std.testing.expectEqual(@as(usize, 5), hub.summary().queue_len);
    try std.testing.expectEqual(@as(u64, 0), hub.baselineForHost("other-live.example.com"));

    // Allowed live event accepted with zero unread and no approvals refresh.
    try hub.feedChunk("{\"type\":\"policy.network\",\"action\":\"allowed\",\"seq\":3,\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"allowed-live.example.com\",\"reason\":\"matched allow rule\"}}\n");
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(u64, 2), hub.summary().unread_count);
    try std.testing.expectEqual(@as(usize, 6), hub.summary().queue_len);
    try std.testing.expect(!hub.takeApprovalsDirty());

    var drained: [8]backend.Event = undefined;
    const n = hub.drainEvents(&drained);
    defer for (drained[0..n]) |*ev| ev.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 6), n);
    for (drained[0..n]) |ev| {
        if (ev.host) |host| {
            try std.testing.expect(!std.mem.eql(u8, host, "snapshot.example.com"));
            try std.testing.expect(!std.mem.eql(u8, host, "other-live.example.com"));
        }
    }
}

test "SBX-EVT-001.S1 policy.network blocked with seq is live even before sync completes" {
    // @test(SBX-EVT-001.S1#cc2dccf9)
    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    try hub.feedChunk("{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":7,\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"seq-pre-sync.example.com\",\"reason\":\"No matching allow rule (default deny)\"}}\n");
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost("seq-pre-sync.example.com"));
    try std.testing.expectEqual(@as(usize, 1), hub.summary().queue_len);
    try std.testing.expect(hub.takeApprovalsDirty());

    // Unsequenced snapshot event before sync still gets ignored.
    try hub.feedChunk("{\"type\":\"policy.network\",\"action\":\"blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"snapshot-still-ignored.example.com\",\"reason\":\"No matching allow rule (default deny)\"}}\n");
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
    try std.testing.expectEqual(@as(usize, 1), hub.summary().queue_len);
    try std.testing.expectEqual(@as(u64, 0), hub.baselineForHost("snapshot-still-ignored.example.com"));
}

test "SBX-EVT-001.E1 accepts sbx v0.54.1 event families and rejects truly unknown types" {
    // @test(SBX-EVT-001.E1#232e46f4)
    const known = [_][]const u8{
        "policy.network",
        "policy.approval",
        "approval.opened",
        "approval.resolved",
        "approval.dismissed",
        "approval.created",
        "sandbox.lifecycle",
        "sandbox.ports",
        "sync",
        "network.blocked",
        "daemon.started",
    };
    for (known) |event_type| {
        try std.testing.expect(isKnownEventType(event_type));
    }
    try std.testing.expect(!isKnownEventType("unknown.future.event"));
    try std.testing.expect(!isKnownEventType("garbage.type"));
    try std.testing.expect(!isKnownEventType("network.unknown_kind"));

    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    try hub.feedChunk(
        "{\"type\":\"sandbox.lifecycle\",\"action\":\"started\",\"sandbox_name\":\"claude-demo\",\"data\":{}}\n" ++
            "{\"type\":\"sandbox.ports\",\"action\":\"published\",\"sandbox_name\":\"claude-demo\",\"data\":{\"ports\":[]}}\n" ++
            "{\"type\":\"policy.network\",\"action\":\"allowed\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"allowed.example.com\",\"reason\":\"matched allow rule\"}}\n" ++
            "{\"type\":\"sync\",\"action\":\"complete\"}\n" ++
            "{\"type\":\"policy.approval\",\"action\":\"opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"a\"}}\n" ++
            "{\"type\":\"approval.opened\",\"action\":\"opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"b\"}}\n" ++
            "{\"type\":\"approval.resolved\",\"action\":\"resolved\",\"sandbox_name\":\"claude-demo\",\"data\":{}}\n" ++
            "{\"type\":\"approval.dismissed\",\"action\":\"dismissed\",\"sandbox_name\":\"claude-demo\",\"data\":{}}\n" ++
            "{\"type\":\"approval.created\",\"action\":\"created\",\"sandbox_name\":\"claude-demo\",\"data\":{}}\n" ++
            "{\"type\":\"daemon.started\",\"action\":\"started\",\"data\":{}}\n",
    );
    const s = hub.summary();
    try std.testing.expectEqual(@as(u64, 0), s.malformed_count);
    try std.testing.expectEqual(@as(u64, 0), s.unread_count);
    try std.testing.expectEqual(@as(usize, 8), s.queue_len);
    try std.testing.expect(hub.takeApprovalsDirty()); // policy.approval/approval.* mark approvals dirty

    try hub.feedChunk(
        "{\"type\":\"unknown.future.event\",\"sandbox_name\":\"claude-demo\"}\n" ++
            "{\"type\":\"garbage.type\",\"sandbox_name\":\"claude-demo\"}\n",
    );
    try std.testing.expectEqual(@as(u64, 2), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(usize, 8), hub.summary().queue_len);
}

test "SBX-EVT-001.I5 overflow sets resync flag and drops oldest non-approval via ingestion" {
    // @test(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    // Push approval first, then 300 non-approval blocks: oldest (approval) survives non-approval eviction.
    try hub.feedChunk("{\"type\":\"approval.opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"m\"}}\n");
    for (0..300) |i| {
        var buf: [160]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "{{\"id\":\"ev-{d}\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{{\"host\":\"h{d}.example.com\"}}}}\n", .{ i, i });
        try hub.feedChunk(line);
    }
    try std.testing.expectEqual(@as(usize, 256), hub.summary().queue_len);
    try std.testing.expect(hub.summary().resync_pending);
    try std.testing.expect(hub.consumeOverflowFlag());
    try std.testing.expect(!hub.consumeOverflowFlag());

    var buf_batch: [256]backend.Event = undefined;
    const n = hub.drainEvents(&buf_batch);
    try std.testing.expectEqual(@as(usize, 256), n);
    defer for (buf_batch[0..n]) |*ev| ev.deinit(allocator);
    try std.testing.expectEqualStrings("approval.opened", buf_batch[0].event_type); // protected
    // 301 events into 256 queue -> 45 non-approvals evicted (ev-0..ev-44); approval at head kept.
    // Oldest remaining non-approval is ev-45 and newest tail entry is ev-299.
    try std.testing.expectEqualStrings("ev-45", buf_batch[1].id.?);
    try std.testing.expectEqualStrings("ev-299", buf_batch[255].id.?);
    var found_ev0 = false;
    for (buf_batch[0..n]) |ev| {
        if (ev.id) |id_text| {
            if (std.mem.eql(u8, id_text, "ev-0")) found_ev0 = true;
        }
    }
    try std.testing.expect(!found_ev0);
}

fn applyHubResyncForTest(allocator: Allocator, hub: *Hub, be: backend.SbxBackend, reason: resync.ResyncReason) !void {
    var cause: ?resync.OfflineCause = null;
    var snap = try resync.fetchSnapshot(allocator, be, hub.state.activeSandbox(), &cause);
    defer snap.deinit(allocator);
    hub.lock.acquire();
    var retired = hub.state.applySnapshot(reason, &snap);
    hub.lock.release();
    retired.deinit(allocator);
}

test "SBX-EVT-001.I3 host:443 live event advances bare policy_log baseline without reconnect double-counting" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"deb.debian.org\",\"count\":3}]}",
    });
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    try applyHubResyncForTest(allocator, &hub, fake.asBackend(), .startup);
    try std.testing.expectEqual(@as(u64, 3), hub.baselineForHost("deb.debian.org"));
    try std.testing.expectEqual(@as(u64, 3), hub.baselineForHost("deb.debian.org:443"));
    try std.testing.expectEqual(@as(usize, 1), hub.state.baselines_box.map.count());

    try hub.feedChunk(
        "{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":1,\"id\":\"evt-live\",\"sandbox_name\":\"claude-demo\",\"timestamp\":\"2026-12-30T10:01:00Z\",\"data\":{\"count\":4,\"host\":\"deb.debian.org:443\",\"last_seen\":\"2026-12-30T10:01:00Z\",\"proxy_type\":\"forward\",\"reason\":\"No matching allow rule (default deny)\",\"rule\":\"default deny\",\"since\":\"2026-12-30T09:58:00Z\"}}\n",
    );
    try std.testing.expectEqual(@as(u64, 0), hub.summary().malformed_count);
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
    try std.testing.expectEqual(@as(usize, 1), hub.summary().queue_len);
    try std.testing.expectEqual(@as(u64, 4), hub.baselineForHost("deb.debian.org"));
    try std.testing.expectEqual(@as(u64, 4), hub.baselineForHost("deb.debian.org:443"));
    try std.testing.expectEqual(@as(usize, 1), hub.state.baselines_box.map.count());

    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"deb.debian.org\",\"count\":4}]}";
    try applyHubResyncForTest(allocator, &hub, fake.asBackend(), .reconnect);
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 4), hub.baselineForHost("deb.debian.org"));
    try std.testing.expectEqual(@as(u64, 4), hub.baselineForHost("deb.debian.org:443"));
    try std.testing.expectEqual(@as(usize, 1), hub.state.baselines_box.map.count());
}

test "SBX-EVT-001.I3 reverse parity normalizes policy_log host:443 and live bare or host:443 equally" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    const live_hosts = [_][]const u8{ "deb.debian.org:443", "deb.debian.org" };
    for (live_hosts) |live_host| {
        var fake = fake_backend.FakeSbxBackend.init(.{
            .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
            .approvals_json = "[]",
            .policy_log_json = "{\"blocked\":[{\"host\":\"deb.debian.org:443\",\"count\":3}]}",
        });
        var hub = try Hub.init(allocator, "claude-demo");
        defer hub.deinit();

        try applyHubResyncForTest(allocator, &hub, fake.asBackend(), .startup);
        try std.testing.expectEqual(@as(u64, 3), hub.baselineForHost("deb.debian.org"));
        try std.testing.expectEqual(@as(u64, 3), hub.baselineForHost("deb.debian.org:443"));
        try std.testing.expectEqual(@as(usize, 1), hub.state.baselines_box.map.count());

        const line = try std.fmt.allocPrint(
            allocator,
            "{{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":1,\"id\":\"evt-live\",\"sandbox_name\":\"claude-demo\",\"timestamp\":\"2026-12-30T10:01:00Z\",\"data\":{{\"count\":4,\"host\":\"{s}\",\"last_seen\":\"2026-12-30T10:01:00Z\",\"proxy_type\":\"forward\",\"reason\":\"No matching allow rule (default deny)\",\"rule\":\"default deny\",\"since\":\"2026-12-30T09:58:00Z\"}}}}\n",
            .{live_host},
        );
        defer allocator.free(line);
        try hub.feedChunk(line);
        try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
        try std.testing.expectEqual(@as(u64, 4), hub.baselineForHost("deb.debian.org"));
        try std.testing.expectEqual(@as(usize, 1), hub.state.baselines_box.map.count());

        fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"deb.debian.org:443\",\"count\":4}]}";
        try applyHubResyncForTest(allocator, &hub, fake.asBackend(), .reconnect);
        try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
        try std.testing.expectEqual(@as(u64, 4), hub.baselineForHost("deb.debian.org"));
        try std.testing.expectEqual(@as(usize, 1), hub.state.baselines_box.map.count());
    }
}

test "SBX-EVT-001.I3 coalesced data.count advances baseline without reconnect double-counting" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"deb.debian.org\",\"count\":3}]}",
    });
    var hub = try Hub.init(allocator, "claude-demo");
    defer hub.deinit();

    try applyHubResyncForTest(allocator, &hub, fake.asBackend(), .startup);
    try std.testing.expectEqual(@as(u64, 3), hub.baselineForHost("deb.debian.org"));

    try hub.feedChunk(
        "{\"type\":\"policy.network\",\"action\":\"blocked\",\"seq\":1,\"id\":\"evt-coalesced\",\"sandbox_name\":\"claude-demo\",\"timestamp\":\"2026-12-30T10:01:00Z\",\"data\":{\"count\":5,\"host\":\"deb.debian.org:443\",\"last_seen\":\"2026-12-30T10:01:00Z\",\"proxy_type\":\"forward\",\"reason\":\"No matching allow rule (default deny)\",\"rule\":\"default deny\",\"since\":\"2026-12-30T09:58:00Z\"}}\n",
    );
    try std.testing.expectEqual(@as(u64, 5), hub.baselineForHost("deb.debian.org"));
    try std.testing.expectEqual(@as(u64, 5), hub.baselineForHost("deb.debian.org:443"));
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
    const live = hub.popEvent() orelse return error.MissingExpectedEvent;
    defer freeEvent(allocator, live);
    try std.testing.expectEqual(@as(?u64, 5), live.count);

    fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"deb.debian.org\",\"count\":5}]}";
    try applyHubResyncForTest(allocator, &hub, fake.asBackend(), .reconnect);
    try std.testing.expectEqual(@as(u64, 1), hub.summary().unread_count);
    try std.testing.expectEqual(@as(u64, 5), hub.baselineForHost("deb.debian.org"));
}

// --- Threaded integration helpers -------------------------------------------------

const AtomicBackend = struct {
    fake: *fake_backend.FakeSbxBackend,
    lock: SpinLock = .{},
    ls_calls: std.atomic.Value(usize) = .init(0),
    approvals_calls: std.atomic.Value(usize) = .init(0),
    log_calls: std.atomic.Value(usize) = .init(0),
    mutation_calls: std.atomic.Value(usize) = .init(0),
    stream_calls: std.atomic.Value(usize) = .init(0),

    fn listSandboxes(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.SandboxInfo) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.ls_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().listSandboxes(allocator);
    }
    fn loadNetworkLog(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.NetworkLogEntry) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.log_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().loadNetworkLog(allocator, sandbox);
    }
    fn listPolicies(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.PolicyRule) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        return self.fake.asBackend().listPolicies(allocator, sandbox);
    }
    fn listApprovals(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.ApprovalRequest) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.approvals_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().listApprovals(allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: Allocator, id: []const u8, opt: []const u8) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().respondApproval(allocator, id, opt);
    }
    fn listSecrets(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.SecretEntry) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        return self.fake.asBackend().listSecrets(allocator, sandbox);
    }
    fn setSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, opts: backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().setSecret(allocator, service, opts, secret);
    }
    fn removeSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, sandbox: []const u8) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().removeSecret(allocator, service, sandbox);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().allowNetwork(allocator, sandbox, host);
    }
    fn denyNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().denyNetwork(allocator, sandbox, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, sel: backend.RemoveRuleSelector) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().removeNetworkRule(allocator, sandbox, sel);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().removeEnvironment(allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().runEnvironment(allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        defer self.lock.release();
        _ = self.mutation_calls.fetchAdd(1, .acq_rel);
        return self.fake.asBackend().execEnvironment(allocator, paths, args);
    }
    fn streamEvents(ctx: *anyopaque, allocator: Allocator, cb: backend.EventCallback) backend.Outcome(void) {
        const self: *AtomicBackend = @ptrCast(@alignCast(ctx));
        self.lock.acquire();
        _ = self.stream_calls.fetchAdd(1, .acq_rel);
        const out = self.fake.asBackend().streamEvents(allocator, cb);
        self.lock.release();
        return out;
    }

    const vtable = backend.SbxBackend.VTable{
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

    fn asBackend(self: *AtomicBackend) backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }

    fn setPolicyLog(self: *AtomicBackend, json: []const u8) void {
        self.lock.acquire();
        self.fake.fixtures.policy_log_json = json;
        self.lock.release();
    }

    fn setApprovals(self: *AtomicBackend, json: []const u8) void {
        self.lock.acquire();
        self.fake.fixtures.approvals_json = json;
        self.lock.release();
    }

    fn setLs(self: *AtomicBackend, json: []const u8) void {
        self.lock.acquire();
        self.fake.fixtures.ls_json = json;
        self.lock.release();
    }

    fn setForcedError(self: *AtomicBackend, kind: ?backend.ErrorKind) void {
        self.lock.acquire();
        self.fake.forced_error_kind = kind;
        self.lock.release();
    }
};

fn waitUntil(timeout_ms: u64, comptime cond: fn () bool) bool {
    const deadline = sys.monotonicMs() + timeout_ms;
    while (sys.monotonicMs() < deadline) {
        if (cond()) return true;
        sys.sleepMs(5);
    }
    return cond();
}

fn writePerlScript(allocator: Allocator, tmp: *std.testing.TmpDir, body: []const u8) ![]u8 {
    const name = "fake_sbx_events.pl";
    const content = try std.fmt.allocPrint(allocator, "#!/usr/bin/perl\nuse strict;\nuse warnings;\n$| = 1;\n{s}\n", .{body});
    defer allocator.free(content);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = content });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        name,
        std.Io.File.Permissions.fromMode(0o755),
        .{ .follow_symlinks = true },
    );
    return std.fmt.allocPrint(allocator, "{s}/{s}/{s}", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..], name });
}

fn readTmpText(allocator: Allocator, sub_path: []const u8, tmp: *std.testing.TmpDir) ?[]u8 {
    return tmp.dir.readFileAlloc(std.testing.io, sub_path, allocator, .limited(4096)) catch null;
}

test "SBX-EVT-001.S1 threaded worker consumes FakeSbxBackend stream with zero policy mutations" {
    // @test(SBX-EVT-001.S1#cc2dccf9)
    // @integration(SBX-EVT-001.S1#cc2dccf9)
    const allocator = std.testing.allocator;
    const events_json =
        "{\"id\":\"b1\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"api.example.com\"}}\n" ++
        "{\"id\":\"b2\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"registry.npmjs.org\"}}\n" ++
        "{\"id\":\"b3\",\"type\":\"network.blocked\",\"sandbox_name\":\"other-box\",\"data\":{\"host\":\"unrelated.example.com\"}}\n" ++
        "{\"id\":\"a1\",\"type\":\"approval.opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"open\"}}\n" ++
        "garbage-line\n";

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"old.example.com\",\"count\":4}]}",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"t\",\"sandbox_name\":\"claude-demo\",\"options\":[]},{\"id\":\"apr-2\",\"title\":\"other\",\"sandbox_name\":\"other-box\",\"options\":[]}]",
        .events_json = events_json,
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const Ctx = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.summary().unread_count == 2 and w.summary().open_approvals == 1;
        }
    };
    Ctx.w = undefined;
    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .stream_mode = .backend_vtable,
        .initial_backoff_ms = 30,
        .max_backoff_ms = 120,
    });
    defer worker.deinit();
    Ctx.w = worker;

    try std.testing.expect(waitUntil(3000, Ctx.cond));
    try std.testing.expect(worker.workerThreadId() != 0);
    try std.testing.expect(worker.workerThreadId() != @as(u64, @intCast(std.Thread.getCurrentId())));

    // Let backend fixture stream settle and approvals refresh run.
    sys.sleepMs(80);
    const s = worker.summary();
    try std.testing.expectEqual(@as(u64, 2), s.unread_count); // b1, b2 only (not unrelated b3)
    try std.testing.expectEqual(@as(usize, 3), s.queue_len); // b1, b2, a1 enqueued; b3 filtered; garbage rejected
    try std.testing.expectEqual(@as(u64, 1), s.malformed_count); // garbage-line
    try std.testing.expectEqual(@as(usize, 1), s.open_approvals); // only claude-demo approval
    try std.testing.expectEqual(@as(usize, 0), atomic_b.mutation_calls.load(.acquire)); // SEC-AUT-001 zero policy mutations

    worker.stopAndJoin();
    try std.testing.expect(worker.hasStopped());
    try std.testing.expectEqual(@as(usize, 0), fake.allow_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.deny_calls);
    try std.testing.expectEqual(@as(usize, 0), fake.approval_responses);
}

test "SBX-EVT-001.S1 live policy.network blocked refreshes approvals without restarting worker" {
    // @test(SBX-EVT-001.S1#cc2dccf9)
    // @integration(SBX-EVT-001.S1#cc2dccf9)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const tmpl =
        \\$SIG{TERM} = sub { exit 0; };
        \\print '{"type":"sandbox.lifecycle","action":"started","sandbox_name":"claude-demo","data":{}}', "\n";
        \\print '{"type":"sandbox.ports","action":"published","data":{"ports":[]},"id":"evt-ports","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:01Z"}', "\n";
        \\print '{"type":"policy.network","action":"allowed","sandbox_name":"claude-demo","data":{"host":"api.example.com","reason":"matched allow rule"}}', "\n";
        \\print '{"type":"policy.network","action":"blocked","sandbox_name":"claude-demo","data":{"host":"snapshot.example.com","reason":"No matching allow rule (default deny)"}}', "\n";
        \\print '{"type":"sync","action":"complete"}', "\n";
        \\until (-e "TRIGGERFILE") { select(undef, undef, undef, 0.01); }
        \\print '{"type":"policy.network","action":"blocked","seq":1,"sandbox_name":"claude-demo","data":{"host":"live-blocked.example.com","reason":"No matching allow rule (default deny)"}}', "\n";
        \\while (1) { select(undef, undef, undef, 0.05); }
    ;
    const trigger_path = try std.fmt.allocPrint(allocator, "{s}/{s}/trigger.flag", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..] });
    defer allocator.free(trigger_path);
    const body = try replaceAllAlloc(allocator, tmpl, "TRIGGERFILE", trigger_path);
    defer allocator.free(body);
    const script = try writePerlScript(allocator, &tmp, body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 40,
        .max_backoff_ms = 160,
        .terminate_timeout_ms = 500,
    });
    defer worker.deinit();

    const CtxReady = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            const s = w.summary();
            return s.initialized and w.spawnAttempts() >= 1 and !s.offline;
        }
    };
    CtxReady.w = worker;
    try std.testing.expect(waitUntil(3000, CtxReady.cond));
    try std.testing.expectEqual(@as(usize, 0), worker.summary().open_approvals);
    const approvals_before = atomic_b.approvals_calls.load(.acquire);

    // Daemon now exposes a new pending approval; only the live blocked event can trigger refresh.
    atomic_b.setApprovals("[{\"id\":\"apr-live\",\"title\":\"Allow live blocked host\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]");
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "trigger.flag", .data = "go" });

    const CtxLive = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            const s = w.summary();
            return s.unread_count == 1 and s.open_approvals == 1;
        }
    };
    CtxLive.w = worker;
    try std.testing.expect(waitUntil(3000, CtxLive.cond));

    const s = worker.summary();
    try std.testing.expectEqual(@as(u64, 0), s.malformed_count);
    try std.testing.expectEqual(@as(u64, 1), s.unread_count);
    try std.testing.expect(atomic_b.approvals_calls.load(.acquire) >= approvals_before + 1);
    try std.testing.expectEqual(@as(u64, 1), worker.spawnAttempts()); // no restart/reconnect needed

    var events: [8]backend.Event = undefined;
    const n = worker.drainEvents(&events);
    defer for (events[0..n]) |ev| freeEvent(allocator, ev);
    try std.testing.expectEqual(@as(usize, 4), n);
    var found_live = false;
    for (events[0..n]) |ev| {
        if (ev.host) |host| {
            try std.testing.expect(!std.mem.eql(u8, host, "snapshot.example.com"));
            if (std.mem.eql(u8, host, "live-blocked.example.com")) found_live = true;
        }
    }
    try std.testing.expect(found_live);

    worker.stopAndJoin();
    try std.testing.expect(worker.hasStopped());
}

test "SBX-EVT-001.S1 reconnect resets sync_completed so snapshot replay is not double-counted" {
    // @test(SBX-EVT-001.S1#cc2dccf9)
    // @integration(SBX-EVT-001.S1#cc2dccf9)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const body =
        \\my $cf = "COUNTFILE";
        \\my $n = 0;
        \\if (open my $in, "<", $cf) { my $v = <$in>; close $in; $n = int($v // 0); }
        \\$n++;
        \\open my $out, ">", $cf or die $!; print $out "$n\n"; close $out;
        \\$SIG{TERM} = sub { exit 0; };
        \\print '{"type":"sandbox.lifecycle","action":"started","id":"evt-life","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:00Z","data":{}}', "\n";
        \\print '{"type":"sandbox.ports","action":"published","data":{"ports":[]},"id":"evt-ports","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:01Z"}', "\n";
        \\print '{"type":"policy.network","action":"allowed","id":"evt-allow","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:02Z","data":{"count":1,"host":"api.example.com:443","last_seen":"2026-12-30T10:00:02Z","proxy_type":"forward","reason":"matched allow rule","rule":"allow api.example.com","since":"2026-12-30T09:59:00Z"}}', "\n";
        \\if ($n == 1) {
        \\    print '{"type":"policy.network","action":"blocked","id":"evt-snap1","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:03Z","data":{"count":1,"host":"snapshot1.example.com:443","last_seen":"2026-12-30T10:00:03Z","proxy_type":"forward","reason":"No matching allow rule (default deny)","rule":"default deny","since":"2026-12-30T10:00:03Z"}}', "\n";
        \\    print '{"type":"sync","action":"complete","id":"evt-sync1","timestamp":"2026-12-30T10:00:04Z"}', "\n";
        \\    print '{"type":"policy.network","action":"blocked","seq":1,"id":"evt-live1","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:05Z","data":{"count":1,"host":"live1.example.com:443","last_seen":"2026-12-30T10:00:05Z","proxy_type":"forward","reason":"No matching allow rule (default deny)","rule":"default deny","since":"2026-12-30T10:00:05Z"}}', "\n";
        \\    exit 0;
        \\}
        \\print '{"type":"policy.network","action":"blocked","id":"evt-snap2","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:06Z","data":{"count":1,"host":"snapshot2.example.com:443","last_seen":"2026-12-30T10:00:06Z","proxy_type":"forward","reason":"No matching allow rule (default deny)","rule":"default deny","since":"2026-12-30T10:00:06Z"}}', "\n";
        \\print '{"type":"sync","action":"complete","id":"evt-sync2","timestamp":"2026-12-30T10:00:07Z"}', "\n";
        \\print '{"type":"policy.network","action":"blocked","seq":2,"id":"evt-live2","sandbox_name":"claude-demo","timestamp":"2026-12-30T10:00:08Z","data":{"count":1,"host":"live2.example.com:443","last_seen":"2026-12-30T10:00:08Z","proxy_type":"forward","reason":"No matching allow rule (default deny)","rule":"default deny","since":"2026-12-30T10:00:08Z"}}', "\n";
        \\while (1) { select(undef, undef, undef, 0.05); }
    ;
    const cf_path = try std.fmt.allocPrint(allocator, "{s}/{s}/attempts.txt", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..] });
    defer allocator.free(cf_path);
    const script_body = try replaceAllAlloc(allocator, body, "COUNTFILE", cf_path);
    defer allocator.free(script_body);
    const script = try writePerlScript(allocator, &tmp, script_body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"live1.example.com\",\"count\":1}]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 50,
        .max_backoff_ms = 160,
        .terminate_timeout_ms = 500,
    });
    defer worker.deinit();

    const Ctx = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            const s = w.summary();
            return w.spawnAttempts() >= 2 and s.queue_len >= 8 and !s.offline;
        }
    };
    Ctx.w = worker;
    try std.testing.expect(waitUntil(5000, Ctx.cond));
    sys.sleepMs(120);

    const s = worker.summary();
    try std.testing.expectEqual(@as(u64, 0), s.malformed_count);
    try std.testing.expectEqual(@as(u64, 2), s.unread_count); // live1 + live2 only; no reconnect snapshot double-count
    try std.testing.expectEqual(@as(usize, 8), s.queue_len);
    try std.testing.expectEqual(@as(u64, 0), worker.baselineForHost("snapshot1.example.com"));
    try std.testing.expectEqual(@as(u64, 0), worker.baselineForHost("snapshot2.example.com"));
    try std.testing.expectEqual(@as(u64, 1), worker.baselineForHost("live2.example.com"));
    try std.testing.expectEqual(@as(u64, 1), worker.baselineForHost("live2.example.com:443"));

    var events: [12]backend.Event = undefined;
    const n = worker.drainEvents(&events);
    defer for (events[0..n]) |ev| freeEvent(allocator, ev);
    try std.testing.expectEqual(@as(usize, 8), n);
    var found_live1 = false;
    var found_live2 = false;
    for (events[0..n]) |ev| {
        if (ev.host) |host| {
            try std.testing.expect(!std.mem.eql(u8, host, "snapshot1.example.com:443"));
            try std.testing.expect(!std.mem.eql(u8, host, "snapshot2.example.com:443"));
            if (std.mem.eql(u8, host, "live1.example.com:443")) found_live1 = true;
            if (std.mem.eql(u8, host, "live2.example.com:443")) found_live2 = true;
        }
    }
    try std.testing.expect(found_live1);
    try std.testing.expect(found_live2);

    worker.stopAndJoin();
    try std.testing.expect(worker.hasStopped());
}

test "SBX-EVT-001.I3 and ADR zero periodic polling and recreation trigger full resync on healthy stream" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    // @integration(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const script = try writePerlScript(allocator, &tmp,
        \\my $ready = "{\"type\":\"sandbox.lifecycle\",\"action\":\"started\",\"sandbox_name\":\"claude-demo\"}\n";
        \\print $ready;
        \\$SIG{TERM} = sub { exit 0; };
        \\while (1) { select(undef, undef, undef, 0.05); }
    );
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[{\"id\":\"apr-init\",\"title\":\"init\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"b0.example.com\",\"count\":3}]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .stream_mode = .posix_child,
        .initial_backoff_ms = 40,
        .max_backoff_ms = 200,
    });
    defer worker.deinit();

    const Ctx = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.summary().initialized and w.summary().queue_len >= 1 and w.spawnAttempts() >= 1;
        }
    };
    Ctx.w = worker;
    try std.testing.expect(waitUntil(3000, Ctx.cond));
    sys.sleepMs(60); // let startup settle completely

    const ls_before = atomic_b.ls_calls.load(.acquire);
    const ap_before = atomic_b.approvals_calls.load(.acquire);
    const log_before = atomic_b.log_calls.load(.acquire);
    const gen_before = worker.summary().resync_generation;
    try std.testing.expectEqual(@as(usize, 1), ls_before); // startup ran exactly once

    // Idle connected stream for 350ms: ZERO periodic polling must occur.
    sys.sleepMs(350);
    try std.testing.expectEqual(ls_before, atomic_b.ls_calls.load(.acquire));
    try std.testing.expectEqual(ap_before, atomic_b.approvals_calls.load(.acquire));
    try std.testing.expectEqual(log_before, atomic_b.log_calls.load(.acquire));
    try std.testing.expectEqual(gen_before, worker.summary().resync_generation);
    try std.testing.expect(!worker.summary().offline);

    // Sandbox recreation trigger: full resync without stream reconnect, baselines reset, approvals refreshed.
    atomic_b.setApprovals("[{\"id\":\"apr-new\",\"title\":\"fresh\",\"sandbox_name\":\"claude-demo\",\"options\":[]},{\"id\":\"apr-foreign\",\"title\":\"x\",\"sandbox_name\":\"other-box\",\"options\":[]}]");
    atomic_b.setPolicyLog("{\"blocked\":[{\"host\":\"newhost.example.com\",\"count\":2}]}");
    worker.notifySandboxRecreation();

    const Ctx2 = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.summary().resync_generation > 1 and w.summary().open_approvals == 1;
        }
    };
    Ctx2.w = worker;
    try std.testing.expect(waitUntil(3000, Ctx2.cond));

    try std.testing.expectEqual(ls_before + 1, atomic_b.ls_calls.load(.acquire));
    try std.testing.expectEqual(ap_before + 1, atomic_b.approvals_calls.load(.acquire));
    try std.testing.expectEqual(log_before + 1, atomic_b.log_calls.load(.acquire));
    try std.testing.expectEqual(@as(u64, 2), worker.baselineForHost("newhost.example.com"));
    try std.testing.expectEqual(@as(u64, 0), worker.baselineForHost("b0.example.com"));
    const s = worker.summary();
    try std.testing.expectEqual(@as(u64, 0), s.unread_count); // fresh baselines don't add unread
    try std.testing.expectEqual(@as(u64, 1), worker.spawnAttempts()); // stream child never respawned
}

test "SBX-EVT-001.I3 and I5 queue overflow on full 256 ring triggers overflow resync" {
    // @test(SBX-EVT-001.I5#514aac7d)
    // @integration(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Emit 400 distinct active-sandbox non-approval events in one write burst and keep
    // child alive. No consumer drains the queue -> ring overflows to 256 and triggers resync.
    const body =
        \\print "{\"type\":\"approval.opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"keep-me\"}}\n";
        \\for my $i (0..399) {
        \\    print "{\"id\":\"ev-$i\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"host$i.example.com\"}}\n";
        \\}
        \\$SIG{TERM} = sub { exit 0; };
        \\while (1) { select(undef, undef, undef, 0.05); }
    ;
    const script = try writePerlScript(allocator, &tmp, body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 50,
        .max_backoff_ms = 200,
    });
    defer worker.deinit();

    const Ctx = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            const s = w.summary();
            return s.queue_len == 256 and s.resync_generation >= 2 and atomic_b_ref.ls_calls.load(.acquire) >= 2;
        }
        var atomic_b_ref: *AtomicBackend = undefined;
    };
    Ctx.w = worker;
    Ctx.atomic_b_ref = &atomic_b;
    try std.testing.expect(waitUntil(4000, Ctx.cond));

    const s = worker.summary();
    try std.testing.expectEqual(@as(usize, 256), s.queue_len);
    try std.testing.expect(s.resync_generation >= 2); // startup + overflow resync
    try std.testing.expect(atomic_b.ls_calls.load(.acquire) >= 2);
    try std.testing.expect(worker.spawnAttempts() == 1); // overflow resync did not reconnect stream
}

test "SBX-EVT-001.S2 and I4 unexpected child exit reconnects with bounded exponential backoff and full resync" {
    // @test(SBX-EVT-001.S2#0bd02693)
    // @integration(SBX-EVT-001.S2#0bd02693)
    // @test(SBX-EVT-001.I4#c463c104)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Script exits non-zero on first 3 invocations, then streams and stays alive on 4th.
    const body =
        \\my $cf = "COUNTFILE";
        \\my $n = 0;
        \\if (open my $in, "<", $cf) { my $v = <$in>; close $in; $n = int($v // 0); }
        \\$n++;
        \\open my $out, ">", $cf or die $!; print $out "$n\n"; close $out;
        \\if ($n <= 3) {
        \\    print "{\"id\":\"early-$n\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"early$n.example.com\"}}\n";
        \\    exit 3;
        \\}
        \\print "{\"id\":\"recovered\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"recovered.example.com\"}}\n";
        \\$SIG{TERM} = sub { exit 0; };
        \\while (1) { select(undef, undef, undef, 0.05); }
    ;
    const cf_path = try std.fmt.allocPrint(allocator, "{s}/{s}/attempts.txt", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..] });
    defer allocator.free(cf_path);
    const script_body = try replaceAllAlloc(allocator, body, "COUNTFILE", cf_path);
    defer allocator.free(script_body);

    const script = try writePerlScript(allocator, &tmp, script_body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"starting\"}]",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"a1\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"loghost.example.com\",\"count\":2}]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 50,
        .max_backoff_ms = 180,
        .terminate_timeout_ms = 500,
    });
    defer worker.deinit();

    // Simulate daemon state changing while stream reconnects in backoff.
    const CtxWait = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.spawnAttempts() >= 2;
        }
    };
    CtxWait.w = worker;
    try std.testing.expect(waitUntil(3000, CtxWait.cond));

    atomic_b.setLs("[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]");
    atomic_b.setApprovals("[{\"id\":\"apr-1\",\"title\":\"a1\",\"sandbox_name\":\"claude-demo\",\"options\":[]},{\"id\":\"apr-2\",\"title\":\"a2\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]");
    atomic_b.setPolicyLog("{\"blocked\":[{\"host\":\"loghost.example.com\",\"count\":6}]}"); // +4 delta above baseline 2

    const CtxDone = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            const s = w.summary();
            return w.spawnAttempts() >= 4 and s.queue_len >= 4 and s.open_approvals == 2 and !s.offline;
        }
    };
    CtxDone.w = worker;
    try std.testing.expect(waitUntil(4000, CtxDone.cond));

    const s = worker.summary();
    try std.testing.expect(!s.offline);
    try std.testing.expectEqual(@as(usize, 2), s.open_approvals);
    var st_buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("running", worker.copySandboxStatus(&st_buf));
    // Baseline reconciled to daemon log count 6 after reconnect resync.
    try std.testing.expectEqual(@as(u64, 6), worker.baselineForHost("loghost.example.com"));
    // Reconnect resync ran ls + approvals + log more than startup once each.
    try std.testing.expect(atomic_b.ls_calls.load(.acquire) >= 4);
    try std.testing.expect(atomic_b.approvals_calls.load(.acquire) >= 4);
    try std.testing.expect(atomic_b.log_calls.load(.acquire) >= 4);
    // Exponential backoff grew beyond initial 50ms and stayed bounded <= 180ms.
    try std.testing.expect(worker.maxBackoffObserved() > 50);
    try std.testing.expect(worker.maxBackoffObserved() <= 180);

    // Clean stop of final long-lived child via SIGTERM without SIGKILL fallback.
    worker.stopAndJoin();
    try std.testing.expect(worker.hasStopped());
    const sigs = worker.terminationSignals();
    try std.testing.expect(sigs.sigterm >= 1);
    try std.testing.expectEqual(@as(u64, 0), sigs.sigkill);
}

fn replaceAllAlloc(allocator: Allocator, input: []const u8, needle: []const u8, replacement: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var rest = input;
    while (std.mem.indexOf(u8, rest, needle)) |idx| {
        try out.appendSlice(allocator, rest[0..idx]);
        try out.appendSlice(allocator, replacement);
        rest = rest[idx + needle.len ..];
    }
    try out.appendSlice(allocator, rest);
    return out.toOwnedSlice(allocator);
}

test "SBX-EVT-001.E2 offline indicator on daemon unreachability preserves state and clears after reconnect resync" {
    // @test(SBX-EVT-001.E2#0f84bba9)
    // @integration(SBX-EVT-001.E2#0f84bba9)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Child #1 emits a live block then exits 2; subsequent children stay connected.
    const body =
        \\my $cf = "COUNTFILE";
        \\my $n = 0;
        \\if (open my $in, "<", $cf) { my $v = <$in>; close $in; $n = int($v // 0); }
        \\$n++;
        \\open my $out, ">", $cf or die $!; print $out "$n\n"; close $out;
        \\$SIG{TERM} = sub { exit 0; };
        \\if ($n == 1) {
        \\    print "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"live1.example.com\"}}\n";
        \\}
        \\select(undef, undef, undef, 0.03);
        \\exit 2;
    ;
    const cf_path = try std.fmt.allocPrint(allocator, "{s}/{s}/attempts.txt", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..] });
    defer allocator.free(cf_path);
    const script_body = try replaceAllAlloc(allocator, body, "COUNTFILE", cf_path);
    defer allocator.free(script_body);
    const script = try writePerlScript(allocator, &tmp, script_body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"a\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]",
        .policy_log_json = "{\"blocked\":[]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 60,
        .max_backoff_ms = 200,
    });
    defer worker.deinit();

    // Startup resync + first live event processed.
    const CtxInit = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            const s = w.summary();
            return s.initialized and s.unread_count == 1;
        }
    };
    CtxInit.w = worker;
    try std.testing.expect(waitUntil(3000, CtxInit.cond));

    // Simulate daemon unreachable for resync while stream child #1 exits.
    atomic_b.setForcedError(.non_zero_exit);

    const CtxOffline = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.summary().offline and w.spawnAttempts() >= 2;
        }
    };
    CtxOffline.w = worker;
    try std.testing.expect(waitUntil(3000, CtxOffline.cond));

    const s_off = worker.summary();
    try std.testing.expect(s_off.offline);
    try std.testing.expectEqualStrings("OFFLINE", s_off.offline_label);
    try std.testing.expect(s_off.offline_detail.len > 0);
    try std.testing.expectEqual(@as(usize, 1), s_off.open_approvals); // last known kept
    try std.testing.expect(s_off.unread_count >= 1); // last known unread kept

    // Let another failed retry cycle run: last known counters remain intact.
    const gen_off = s_off.resync_generation;
    sys.sleepMs(200);
    const s_off2 = worker.summary();
    try std.testing.expect(s_off2.offline);
    try std.testing.expectEqual(@as(usize, 1), s_off2.open_approvals);
    try std.testing.expectEqual(gen_off, s_off2.resync_generation); // failed resync doesn't commit generation

    // Daemon reachable again: reconnect resync succeeds and clears offline indicator.
    atomic_b.setForcedError(null);
    const CtxRecovered = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return !w.summary().offline;
        }
    };
    CtxRecovered.w = worker;
    try std.testing.expect(waitUntil(3000, CtxRecovered.cond));
    try std.testing.expectEqualStrings("", worker.summary().offline_label);
    try std.testing.expectEqual(@as(usize, 0), atomic_b.mutation_calls.load(.acquire));
}

test "SBX-EVT-001.I7 clean thread stop joins, sets FD_CLOEXEC self-pipe, SIGTERM then SIGKILL fallback and reaps" {
    // @test(SBX-EVT-001.I7#a9d93248)
    // @integration(SBX-EVT-001.I7#a9d93248)
    const allocator = std.testing.allocator;

    // Default options carry TDR-0002 1500 ms bounded wait.
    const default_opts = Options{ .sandbox_name = "x", .io = std.testing.io };
    try std.testing.expectEqual(@as(u64, 1500), default_opts.terminate_timeout_ms);

    // Case A: child handles SIGTERM cleanly and exits fast -> no SIGKILL needed, reaped.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const pidfile = "pid_a.txt";
        const pid_full_path = try std.fmt.allocPrint(allocator, "{s}/{s}/{s}", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..], pidfile });
        defer allocator.free(pid_full_path);
        const tmpl =
            \\$SIG{TERM} = sub { exit 0; };
            \\print '{"type":"network.blocked","sandbox_name":"claude-demo","data":{"host":"a.example.com"}}', "\n";
            \\open my $pf, ">", "PIDFILE" or die $!; print $pf "$$"; close $pf;
            \\while (1) { select(undef, undef, undef, 0.05); }
        ;
        const body = try replaceAllAlloc(allocator, tmpl, "PIDFILE", pid_full_path);
        defer allocator.free(body);
        const script = try writePerlScript(allocator, &tmp, body);
        defer allocator.free(script);

        var fake = fake_backend.FakeSbxBackend.init(.{});
        var atomic_b = AtomicBackend{ .fake = &fake };
        const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
            .sandbox_name = "claude-demo",
            .io = std.testing.io,
            .program = script,
            .terminate_timeout_ms = 800,
        });
        defer worker.deinit();

        // Verify FD_CLOEXEC is set on both self-pipe descriptors.
        const wake_fds = worker.selfPipeFds();
        for (wake_fds) |fd| {
            try std.testing.expect(fd >= 0);
            const fl = sys.getFdFlags(fd);
            try std.testing.expect(fl >= 0);
            try std.testing.expect((fl & std.c.FD_CLOEXEC) != 0);
        }

        const Ctx = struct {
            var tmp_ptr: *std.testing.TmpDir = undefined;
            fn cond() bool {
                const txt = readTmpText(std.testing.allocator, "pid_a.txt", tmp_ptr) orelse return false;
                defer std.testing.allocator.free(txt);
                return txt.len > 0;
            }
        };
        Ctx.tmp_ptr = &tmp;
        try std.testing.expect(waitUntil(3000, Ctx.cond));
        const pid_txt = readTmpText(allocator, pidfile, &tmp).?;
        defer allocator.free(pid_txt);
        const pid_num = try std.fmt.parseInt(posix.pid_t, std.mem.trim(u8, pid_txt, " \r\n\t"), 10);
        try std.testing.expect(sys.processExists(pid_num));

        const t0 = sys.monotonicMs();
        worker.stopAndJoin();
        const elapsed = sys.monotonicMs() - t0;
        try std.testing.expect(elapsed < 800); // SIGTERM exited promptly without waiting full timeout

        try std.testing.expect(!worker.isRunning());
        try std.testing.expect(worker.hasStopped());
        const sigs = worker.terminationSignals();
        try std.testing.expectEqual(@as(u64, 1), sigs.sigterm);
        try std.testing.expectEqual(@as(u64, 0), sigs.sigkill);
        try std.testing.expect(!sys.processExists(pid_num)); // reaped (ESRCH), not a zombie

        // Self-pipe fds closed only AFTER join (already closed now -> EBADF).
        for (wake_fds) |fd| {
            try std.testing.expect(sys.getFdFlags(fd) < 0);
        }
        // Idempotent repeated stop/join and deinit.
        worker.stopAndJoin();
    }

    // Case B: child IGNORES SIGTERM -> bounded wait elapses -> SIGKILL fallback + waitpid reap before join.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const pid_full_path = try std.fmt.allocPrint(allocator, "{s}/{s}/pid_b.txt", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..] });
        defer allocator.free(pid_full_path);
        const tmpl =
            \\open my $pf, ">", "PIDFILE" or die $!; print $pf "$$"; close $pf;
            \\$SIG{TERM} = 'IGNORE';
            \\print '{"type":"sandbox.lifecycle","action":"started","sandbox_name":"claude-demo"}', "\n";
            \\while (1) { select(undef, undef, undef, 0.05); }
        ;
        const body = try replaceAllAlloc(allocator, tmpl, "PIDFILE", pid_full_path);
        defer allocator.free(body);
        const script = try writePerlScript(allocator, &tmp, body);
        defer allocator.free(script);

        var fake = fake_backend.FakeSbxBackend.init(.{});
        var atomic_b = AtomicBackend{ .fake = &fake };
        const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
            .sandbox_name = "claude-demo",
            .io = std.testing.io,
            .program = script,
            .terminate_timeout_ms = 120,
        });
        defer worker.deinit();

        const Ctx = struct {
            var tmp_ptr: *std.testing.TmpDir = undefined;
            fn cond() bool {
                const txt = readTmpText(std.testing.allocator, "pid_b.txt", tmp_ptr) orelse return false;
                defer std.testing.allocator.free(txt);
                return txt.len > 0 and w_summary_q(w_global) > 0;
            }
            var w_global: *EventWorker = undefined;
            fn w_summary_q(w: *EventWorker) usize {
                return w.summary().queue_len;
            }
        };
        Ctx.tmp_ptr = &tmp;
        Ctx.w_global = worker;
        try std.testing.expect(waitUntil(3000, Ctx.cond));

        const pid_txt = readTmpText(allocator, "pid_b.txt", &tmp).?;
        defer allocator.free(pid_txt);
        const pid_num = try std.fmt.parseInt(posix.pid_t, std.mem.trim(u8, pid_txt, " \r\n\t"), 10);
        try std.testing.expect(sys.processExists(pid_num));

        const t0 = sys.monotonicMs();
        worker.stopAndJoin();
        const elapsed = sys.monotonicMs() - t0;
        try std.testing.expect(elapsed >= 100); // waited bounded SIGTERM grace period
        try std.testing.expect(elapsed < 2000); // SIGKILL fallback kept teardown bounded

        const sigs = worker.terminationSignals();
        try std.testing.expectEqual(@as(u64, 1), sigs.sigterm);
        try std.testing.expectEqual(@as(u64, 1), sigs.sigkill);
        try std.testing.expect(!sys.processExists(pid_num)); // reaped after SIGKILL, zero zombies
        try std.testing.expect(worker.hasStopped());
    }
}

test "SBX-EVT-001.I7 EventWorker lifecycle options validation and OOM safety" {
    // @test(SBX-EVT-001.I7#a9d93248)
    // @test(SBX-EVT-001.E2#0f84bba9)
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{});

    // Invalid backoff bounds rejected cleanly before thread spawn (no leaks).
    try std.testing.expectError(error.InvalidOptions, EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .initial_backoff_ms = 0,
    }));
    try std.testing.expectError(error.InvalidOptions, EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .initial_backoff_ms = 500,
        .max_backoff_ms = 100,
    }));
    try std.testing.expectError(error.InvalidSandboxName, EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "",
        .io = std.testing.io,
    }));
    try std.testing.expectError(error.InvalidOptions, EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .terminate_timeout_ms = 0,
    }));

    // Program path missing: worker spawns, keeps retrying without crash, offline indicator set, clean stop.
    const w = try EventWorker.start(allocator, fake.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = "/nonexistent/sbx-binary-does-not-exist",
        .initial_backoff_ms = 20,
        .max_backoff_ms = 60,
        .stream_mode = .posix_child,
    });
    defer w.deinit();

    const Ctx = struct {
        var worker: *EventWorker = undefined;
        fn cond() bool {
            return worker.summary().offline and worker.spawnAttempts() >= 2;
        }
    };
    Ctx.worker = w;
    try std.testing.expect(waitUntil(2000, Ctx.cond));
    try std.testing.expectEqualStrings("OFFLINE", w.summary().offline_label);
}

test "SBX-EVT-001.E1 and I1 live POSIX stream drains oversized and skips bad lines without closing or resetting counter" {
    // @test(SBX-EVT-001.E1#232e46f4)
    // @integration(SBX-EVT-001.E1#232e46f4)
    // @test(SBX-EVT-001.I1#169a39e5)
    // @test(SBX-EVT-001.I6#f74fb7fb)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const body =
        \\my $cf = "COUNTFILE";
        \\my $n = 0;
        \\if (open my $in, "<", $cf) { my $v = <$in>; close $in; $n = int($v // 0); }
        \\$n++;
        \\open my $out, ">", $cf or die $!; print $out "$n\n"; close $out;
        \\$SIG{TERM} = sub { exit 0; };
        \\if ($n == 1) {
        \\    print '{"type":"network.blocked","sandbox_name":"claude-demo","data":{"host":"first.example.com"}}', "\n";
        \\    print "x" x 70000, "\n";
        \\    print "not-json\n";
        \\    print '{"type":"unknown.family","sandbox_name":"claude-demo"}', "\n";
        \\    print '{"type":"network.blocked","sandbox_name":"other-box","data":{"host":"foreign.example.com"}}', "\n";
        \\    # Flood 200 KiB to stderr (> pipe capacity) before emitting next stdout line:
        \\    # worker must drain stderr concurrently so child never deadlocks on stderr.
        \\    print STDERR "\x1b[31mE\x1b[0m" x 40000;
        \\    print '{"type":"network.blocked","sandbox_name":"claude-demo","data":{"host":"second.example.com"}}', "\n";
        \\    exit 0;
        \\}
        \\while (1) { select(undef, undef, undef, 0.05); }
    ;
    const cf_path = try std.fmt.allocPrint(allocator, "{s}/{s}/attempts.txt", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..] });
    defer allocator.free(cf_path);
    const script_body = try replaceAllAlloc(allocator, body, "COUNTFILE", cf_path);
    defer allocator.free(script_body);
    const script = try writePerlScript(allocator, &tmp, script_body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"first.example.com\",\"count\":1},{\"host\":\"second.example.com\",\"count\":1}]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 40,
        .max_backoff_ms = 120,
    });
    defer worker.deinit();

    const Ctx = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            const s = w.summary();
            // Reconnected (spawnAttempts >= 2) and offline cleared after reconnect resync.
            return w.spawnAttempts() >= 2 and s.queue_len == 2 and !s.offline and s.initialized;
        }
    };
    Ctx.w = worker;
    try std.testing.expect(waitUntil(4000, Ctx.cond));
    sys.sleepMs(120); // extra cycles must not replay or reset counters

    const s = worker.summary();
    try std.testing.expectEqual(@as(u64, 3), s.malformed_count); // 1 oversized + 1 bad JSON + 1 unknown type; survives reconnect
    try std.testing.expectEqual(@as(usize, 2), s.queue_len); // only first and second for claude-demo; unrelated ignored
    try std.testing.expectEqual(@as(u64, 2), s.unread_count); // two live blocks, reconnect delta 0 (baselines match)

    var events: [4]backend.Event = undefined;
    const n = worker.drainEvents(&events);
    defer for (events[0..n]) |ev| freeEvent(allocator, ev);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqualStrings("first.example.com", events[0].host.?);
    try std.testing.expectEqualStrings("second.example.com", events[1].host.?);
}

test "SBX-EVT-001.E1 and I1 cloneEvent and Hub ingestion pass checkAllAllocationFailures" {
    // @test(SBX-EVT-001.E1#232e46f4)
    // @test(SBX-EVT-001.I1#169a39e5)
    const allocator = std.testing.allocator;

    var src: backend.Event = .{
        .event_type = @constCast("network.blocked"),
        .sandbox_name = @constCast("claude-demo"),
        .sandbox_id = @constCast("sbx-1"),
        .id = @constCast("evt-9"),
        .action = @constCast("blocked"),
        .host = @constCast("api.example.com"),
        .message = @constCast("blocked by rule"),
        .timestamp = @constCast("2026-12-29T10:00:00Z"),
        .created_at = @constCast("2026-12-29T10:00:00Z"),
        .seq = 42,
        .port = 443,
        .protocol = @constCast("tcp"),
    };
    const Impl = struct {
        fn run(a: Allocator, source: *const backend.Event) !void {
            var cloned = try cloneEvent(a, source);
            cloned.deinit(a);

            var hub = try Hub.init(a, "claude-demo");
            defer hub.deinit();
            hub.feedChunk(
                "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"x.example.com\",\"port\":443,\"protocol\":\"tcp\",\"message\":\"hi\"}}\n" ++
                    "{\"type\":\"approval.opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"open\"}}\n" ++
                    "{\"type\":\"unknown.t\",\"sandbox_name\":\"claude-demo\"}\n" ++
                    "malformed{\n",
            ) catch |err| {
                // Must be able to acquire lock for reads after OOM (lock never leaked on error path).
                const s = hub.summary();
                if (s.queue_len > 256) return error.QueueOverCapacity;
                return err;
            };
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Impl.run, .{&src});
}

// --- SL-01-f1 regression tests ------------------------------------------------

fn processCpuMsForTest() u64 {
    if (comptime builtin.link_libc) {
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(std.c.CLOCK.PROCESS_CPUTIME_ID, &ts);
        const sec: u64 = @intCast(@max(ts.sec, 0));
        const nsec: u64 = @intCast(@max(ts.nsec, 0));
        return sec * 1000 + nsec / std.time.ns_per_ms;
    } else {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(linux.CLOCK.PROCESS_CPUTIME_ID, &ts);
        const sec: u64 = @intCast(@max(ts.sec, 0));
        const nsec: u64 = @intCast(@max(ts.nsec, 0));
        return sec * 1000 + nsec / std.time.ns_per_ms;
    }
}

fn appendBitForTest(comptime OType: type) usize {
    const o: OType = .{ .APPEND = true };
    var out: usize = 0;
    const raw = std.mem.asBytes(&o);
    @memcpy(std.mem.asBytes(&out)[0..raw.len], raw);
    return out;
}

fn getStatusFlagsTest(fd: posix.fd_t) ?usize {
    if (comptime builtin.link_libc) {
        const rc = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
        if (rc < 0 or std.c.errno(rc) != .SUCCESS) return null;
        return @intCast(rc);
    } else {
        const rc = linux.fcntl(fd, linux.F.GETFL, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        return rc;
    }
}

fn setStatusFlagsTest(fd: posix.fd_t, flags: usize) bool {
    if (comptime builtin.link_libc) {
        const rc = std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @intCast(flags)));
        return rc >= 0 and std.c.errno(rc) == .SUCCESS;
    } else {
        return linux.errno(linux.fcntl(fd, linux.F.SETFL, flags)) == .SUCCESS;
    }
}

fn oNonblockBitsTest() usize {
    const OType = if (comptime builtin.link_libc) std.c.O else linux.O;
    const o: OType = .{ .NONBLOCK = true };
    var out: usize = 0;
    const raw = std.mem.asBytes(&o);
    @memcpy(std.mem.asBytes(&out)[0..raw.len], raw);
    return out;
}

test "SBX-EVT-001.I7 setNonblock ORs O_NONBLOCK via F_GETFL preserving existing status flags" {
    // @test(SBX-EVT-001.I7#a9d93248)
    var fds: [2]posix.fd_t = undefined;
    try std.testing.expect(sys.createPipe(&fds));
    defer {
        sys.closeFd(fds[0]);
        sys.closeFd(fds[1]);
    }

    const nonblock_bit = oNonblockBitsTest();
    const append_bit = appendBitForTest(if (comptime builtin.link_libc) std.c.O else linux.O);

    // Start from flags with O_APPEND set and O_NONBLOCK cleared.
    const initial = getStatusFlagsTest(fds[0]) orelse return error.FcntlFailed;
    const prepared = (initial & ~nonblock_bit) | append_bit;
    try std.testing.expect(setStatusFlagsTest(fds[0], prepared));
    const before = getStatusFlagsTest(fds[0]) orelse return error.FcntlFailed;
    try std.testing.expect((before & append_bit) != 0);
    try std.testing.expect((before & nonblock_bit) == 0);

    try std.testing.expect(sys.setNonblock(fds[0]));
    const after = getStatusFlagsTest(fds[0]) orelse return error.FcntlFailed;
    try std.testing.expect((after & nonblock_bit) != 0);
    try std.testing.expect((after & append_bit) != 0); // F_GETFL | O_NONBLOCK must preserve O_APPEND

    // Invalid descriptor fails cleanly (no silent success).
    try std.testing.expect(!sys.setNonblock(-1));
}

test "SBX-EVT-001.I4 POSIX child closing stderr while stdout stays open does not busy-spin" {
    // @test(SBX-EVT-001.I4#c463c104)
    // @integration(SBX-EVT-001.I4#c463c104)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const body =
        \\close(STDERR);
        \\$SIG{TERM} = sub { exit 0; };
        \\print "{\"id\":\"s1\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"first-stderr-closed.example.com\"}}\n";
        \\select(undef, undef, undef, 0.4);
        \\print "{\"id\":\"s2\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"second-stderr-closed.example.com\"}}\n";
        \\while (1) { select(undef, undef, undef, 0.05); }
    ;
    const script = try writePerlScript(allocator, &tmp, body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 40,
        .max_backoff_ms = 120,
    });
    defer worker.deinit();

    const CtxFirst = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.summary().queue_len >= 1;
        }
    };
    CtxFirst.w = worker;
    try std.testing.expect(waitUntil(3000, CtxFirst.cond));

    // Child closed stderr before emitting line 1; measure CPU while child idles with stdout open.
    const cpu0 = processCpuMsForTest();
    const wall0 = sys.monotonicMs();
    sys.sleepMs(220);
    const cpu_delta = processCpuMsForTest() -| cpu0;
    const wall_delta = sys.monotonicMs() -| wall0;

    if (wall_delta < 200) return error.TestSleepTooShort;
    if (cpu_delta >= 70) {
        std.debug.print("\n[stderr-eof] process CPU consumed while idle: {d}ms over {d}ms wall (busy-spin suspected)\n", .{ cpu_delta, wall_delta });
        return error.StderrBusySpin;
    }

    const CtxSecond = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.summary().queue_len >= 2;
        }
    };
    CtxSecond.w = worker;
    if (!waitUntil(3000, CtxSecond.cond)) return error.MissingPostStderrCloseEvent;

    const s = worker.summary();
    if (s.queue_len != 2 or s.offline or worker.spawnAttempts() != 1) {
        return error.UnexpectedStreamStateAfterStderrEof;
    }

    const ev1 = worker.popEvent() orelse return error.MissingExpectedEvent;
    defer freeEvent(allocator, ev1);
    const ev2 = worker.popEvent() orelse return error.MissingExpectedEvent;
    defer freeEvent(allocator, ev2);
    try std.testing.expectEqualStrings("first-stderr-closed.example.com", ev1.host.?);
    try std.testing.expectEqualStrings("second-stderr-closed.example.com", ev2.host.?);

    worker.stopAndJoin();
    try std.testing.expect(worker.hasStopped());
    const sigs = worker.terminationSignals();
    try std.testing.expectEqual(@as(u64, 1), sigs.sigterm);
    try std.testing.expectEqual(@as(u64, 0), sigs.sigkill);
}

test "SBX-EVT-001.E2 spawn_failed with healthy backend keeps OFFLINE continuously without flapping" {
    // @test(SBX-EVT-001.E2#0f84bba9)
    // @integration(SBX-EVT-001.E2#0f84bba9)
    // @test(SBX-EVT-001.I3#ff056c8d)
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"a\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"healthy.example.com\",\"count\":3}]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = "/nonexistent/sbx-missing-event-stream",
        .stream_mode = .posix_child,
        .initial_backoff_ms = 15,
        .max_backoff_ms = 40,
    });
    defer worker.deinit();

    const CtxOff = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.summary().offline and w.spawnAttempts() >= 2;
        }
    };
    CtxOff.w = worker;
    try std.testing.expect(waitUntil(3000, CtxOff.cond));
    try std.testing.expectEqual(@as(u64, 0), worker.streamsConnected());

    const gen_at_start = worker.summary().resync_generation;
    const attempts_at_start = worker.spawnAttempts();

    var flapped = false;
    const deadline = sys.monotonicMs() + 320;
    while (sys.monotonicMs() < deadline) {
        const s = worker.summary();
        if (!s.offline or !std.mem.eql(u8, s.offline_label, "OFFLINE")) {
            flapped = true;
            break;
        }
        sys.sleepMs(1);
    }
    if (flapped) {
        std.debug.print("\n[offline-flap] OFFLINE became false while stream spawning kept failing\n", .{});
        return error.OfflineFlappedWhileSpawnFailing;
    }

    const after = worker.summary();
    if (after.resync_generation != gen_at_start) {
        std.debug.print("\n[offline-flap] reconnect resync committed {d} -> {d} generations while stream never attached\n", .{ gen_at_start, after.resync_generation });
        return error.ReconnectResyncCommittedWhileDisconnected;
    }
    if (worker.spawnAttempts() < attempts_at_start + 3) return error.InsufficientRetryCyclesObserved;

    // Even an explicit side-band resync while disconnected must not clear OFFLINE when stream is down.
    try worker.runFullResyncNow(.overflow);
    if (!worker.summary().offline) return error.SideBandResyncClearedOfflineWhileDisconnected;

    worker.stopAndJoin();
    try std.testing.expect(worker.hasStopped());
}

const AttachProbeBackend = struct {
    inner: AtomicBackend,
    probe_lock: SpinLock = .{},
    ls_streams_at_call: [64]u64 = undefined,
    ls_streams_len: usize = 0,
    attach_target_streams: u64 = 3,
    mutated: std.atomic.Value(bool) = .init(false),
    mutated_at_streams: std.atomic.Value(u64) = .init(0),
    w_addr: std.atomic.Value(usize) = .init(0),

    fn listSandboxes(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.SandboxInfo) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        const addr = self.w_addr.load(.acquire);
        const sc = if (addr != 0) @as(*EventWorker, @ptrFromInt(addr)).streamsConnected() else 0;

        self.probe_lock.acquire();
        if (self.ls_streams_len < self.ls_streams_at_call.len) {
            self.ls_streams_at_call[self.ls_streams_len] = sc;
            self.ls_streams_len += 1;
        }
        if (!self.mutated.load(.acquire) and sc >= self.attach_target_streams) {
            // State updated AT the moment the final reconnecting child is attached, BEFORE resync reads snapshot.
            self.inner.fake.fixtures.ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]";
            self.inner.fake.fixtures.approvals_json = "[{\"id\":\"apr-a\",\"title\":\"a\",\"sandbox_name\":\"claude-demo\",\"options\":[]},{\"id\":\"apr-b\",\"title\":\"b\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]";
            self.inner.fake.fixtures.policy_log_json = "{\"blocked\":[{\"host\":\"loghost.example.com\",\"count\":5}]}";
            self.mutated.store(true, .release);
            self.mutated_at_streams.store(sc, .release);
        }
        self.probe_lock.release();

        return AtomicBackend.listSandboxes(@ptrCast(&self.inner), allocator);
    }

    fn loadNetworkLog(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.NetworkLogEntry) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.loadNetworkLog(@ptrCast(&self.inner), allocator, sandbox);
    }
    fn listPolicies(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.PolicyRule) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.listPolicies(@ptrCast(&self.inner), allocator, sandbox);
    }
    fn listApprovals(ctx: *anyopaque, allocator: Allocator) backend.Outcome([]backend.ApprovalRequest) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.listApprovals(@ptrCast(&self.inner), allocator);
    }
    fn respondApproval(ctx: *anyopaque, allocator: Allocator, id: []const u8, opt: []const u8) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.respondApproval(@ptrCast(&self.inner), allocator, id, opt);
    }
    fn listSecrets(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8) backend.Outcome([]backend.SecretEntry) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.listSecrets(@ptrCast(&self.inner), allocator, sandbox);
    }
    fn setSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, opts: backend.SetSecretOptions, secret: ?*security.secret_buf.DefaultSecretBuffer) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.setSecret(@ptrCast(&self.inner), allocator, service, opts, secret);
    }
    fn removeSecret(ctx: *anyopaque, allocator: Allocator, service: []const u8, sandbox: []const u8) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.removeSecret(@ptrCast(&self.inner), allocator, service, sandbox);
    }
    fn allowNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.allowNetwork(@ptrCast(&self.inner), allocator, sandbox, host);
    }
    fn denyNetwork(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, host: []const u8) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.denyNetwork(@ptrCast(&self.inner), allocator, sandbox, host);
    }
    fn removeNetworkRule(ctx: *anyopaque, allocator: Allocator, sandbox: []const u8, sel: backend.RemoveRuleSelector) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.removeNetworkRule(@ptrCast(&self.inner), allocator, sandbox, sel);
    }
    fn removeEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.removeEnvironment(@ptrCast(&self.inner), allocator, paths);
    }
    fn runEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.runEnvironment(@ptrCast(&self.inner), allocator, paths, args);
    }
    fn execEnvironment(ctx: *anyopaque, allocator: Allocator, paths: []const []const u8, args: []const []const u8) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.execEnvironment(@ptrCast(&self.inner), allocator, paths, args);
    }
    fn streamEvents(ctx: *anyopaque, allocator: Allocator, cb: backend.EventCallback) backend.Outcome(void) {
        const self: *AttachProbeBackend = @ptrCast(@alignCast(ctx));
        return AtomicBackend.streamEvents(@ptrCast(&self.inner), allocator, cb);
    }

    const vtable = backend.SbxBackend.VTable{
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

    fn asBackend(self: *AttachProbeBackend) backend.SbxBackend {
        return .{ .ctx = self, .vtable = &vtable };
    }
};

test "SBX-EVT-001.S2 reconnect resync runs after stream attach and reconciles state at attach time" {
    // @test(SBX-EVT-001.S2#0bd02693)
    // @integration(SBX-EVT-001.S2#0bd02693)
    // @test(SBX-EVT-001.I3#ff056c8d)
    // @test(SBX-EVT-001.E2#0f84bba9)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const body =
        \\my $cf = "COUNTFILE";
        \\my $n = 0;
        \\if (open my $in, "<", $cf) { my $v = <$in>; close $in; $n = int($v // 0); }
        \\$n++;
        \\open my $out, ">", $cf or die $!; print $out "$n\n"; close $out;
        \\$SIG{TERM} = sub { exit 0; };
        \\if ($n < 3) { exit 5; }
        \\print "{\"id\":\"at-attach-live\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"live-at-attach.example.com\"}}\n";
        \\while (1) { select(undef, undef, undef, 0.05); }
    ;
    const cf_path = try std.fmt.allocPrint(allocator, "{s}/{s}/attempts.txt", .{ std.testing.TmpDir.parent_dir_path, tmp.sub_path[0..] });
    defer allocator.free(cf_path);
    const script_body = try replaceAllAlloc(allocator, body, "COUNTFILE", cf_path);
    defer allocator.free(script_body);
    const script = try writePerlScript(allocator, &tmp, script_body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"starting\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"loghost.example.com\",\"count\":2}]}",
    });
    var probe = AttachProbeBackend{
        .inner = .{ .fake = &fake },
        .attach_target_streams = 3,
    };

    const worker = try EventWorker.start(allocator, probe.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .stream_mode = .posix_child,
        .initial_backoff_ms = 60,
        .max_backoff_ms = 120,
        .terminate_timeout_ms = 500,
    });
    defer worker.deinit();
    probe.w_addr.store(@intFromPtr(worker), .release);

    const Ctx = struct {
        var w: *EventWorker = undefined;
        var pr: *AttachProbeBackend = undefined;
        fn cond() bool {
            const s = w.summary();
            return pr.mutated.load(.acquire) and !s.offline and w.spawnAttempts() >= 3 and s.queue_len >= 1;
        }
    };
    Ctx.w = worker;
    Ctx.pr = &probe;
    if (!waitUntil(5000, Ctx.cond)) {
        std.debug.print("\n[S2-order] post-attach reconnect resync did not reconcile: mutated={} spawn={d} streams={d} offline={} q={d}\n", .{
            probe.mutated.load(.acquire), worker.spawnAttempts(), worker.streamsConnected(), worker.summary().offline, worker.summary().queue_len,
        });
        return error.PostAttachReconnectResyncMissing;
    }

    try std.testing.expect(probe.mutated_at_streams.load(.acquire) >= 3);

    // Every full resync `ls` must run AFTER at least one stream has attached (never pre-spawn).
    probe.probe_lock.acquire();
    const ls_len = probe.ls_streams_len;
    var min_ls_streams: u64 = std.math.maxInt(u64);
    const first_ls_streams = if (ls_len > 0) probe.ls_streams_at_call[0] else 0;
    for (probe.ls_streams_at_call[0..ls_len]) |v| {
        if (v < min_ls_streams) min_ls_streams = v;
    }
    probe.probe_lock.release();

    if (first_ls_streams == 0 or min_ls_streams == 0) {
        std.debug.print("\n[S2-order] ls ran BEFORE stream attach: first={d} min={d} count={d}\n", .{ first_ls_streams, min_ls_streams, ls_len });
        return error.ResyncRanBeforeStreamAttach;
    }

    var status_buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("running", worker.copySandboxStatus(&status_buf));
    try std.testing.expectEqual(@as(usize, 2), worker.summary().open_approvals);
    try std.testing.expectEqual(@as(u64, 5), worker.baselineForHost("loghost.example.com"));

    // Live event emitted right at attach must ALSO be delivered (no lost-event gap across resync).
    var found_live = false;
    for (0..8) |_| {
        const ev = worker.popEvent() orelse break;
        defer freeEvent(allocator, ev);
        if (ev.host) |h| {
            if (std.mem.eql(u8, h, "live-at-attach.example.com")) found_live = true;
        }
    }
    if (!found_live) return error.LiveEventAtAttachLost;

    sys.sleepMs(120);
    try std.testing.expect(!worker.summary().offline);

    worker.stopAndJoin();
    try std.testing.expect(worker.hasStopped());
}

const LockCheckingAllocator = struct {
    backing: Allocator,
    lock_ptr: std.atomic.Value(?*SpinLock) = .init(null),
    alloc_under_lock: std.atomic.Value(usize) = .init(0),
    free_under_lock: std.atomic.Value(usize) = .init(0),

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *LockCheckingAllocator = @ptrCast(@alignCast(ctx));
        if (self.lock_ptr.load(.acquire)) |l| {
            if (l.locked.load(.acquire)) _ = self.alloc_under_lock.fetchAdd(1, .acq_rel);
        }
        return Allocator.rawAlloc(self.backing, len, alignment, ret_addr);
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *LockCheckingAllocator = @ptrCast(@alignCast(ctx));
        if (self.lock_ptr.load(.acquire)) |l| {
            if (l.locked.load(.acquire) and new_len > memory.len) _ = self.alloc_under_lock.fetchAdd(1, .acq_rel);
        }
        return Allocator.rawResize(self.backing, memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *LockCheckingAllocator = @ptrCast(@alignCast(ctx));
        if (self.lock_ptr.load(.acquire)) |l| {
            if (l.locked.load(.acquire) and new_len > memory.len) _ = self.alloc_under_lock.fetchAdd(1, .acq_rel);
        }
        return Allocator.rawRemap(self.backing, memory, alignment, new_len, ret_addr);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *LockCheckingAllocator = @ptrCast(@alignCast(ctx));
        if (self.lock_ptr.load(.acquire)) |l| {
            if (l.locked.load(.acquire)) _ = self.free_under_lock.fetchAdd(1, .acq_rel);
        }
        Allocator.rawFree(self.backing, memory, alignment, ret_addr);
    }

    const vtable = Allocator.VTable{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocator(self: *LockCheckingAllocator) Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

fn freeEventList(allocator: Allocator, items: []backend.Event) void {
    for (items) |*ev| ev.deinit(allocator);
}

test "SBX-EVT-001.I3 Hub lock critical sections do zero heap allocations and zero frees" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    // @test(SBX-EVT-001.I5#514aac7d)
    const allocator = std.testing.allocator;
    var tracker = LockCheckingAllocator{ .backing = allocator };

    var hub = try Hub.init(tracker.allocator(), "claude-demo");
    defer hub.deinit();
    tracker.lock_ptr.store(&hub.lock, .release);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"Allow net\",\"detail\":\"d1\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"o1\",\"label\":\"Once\"},{\"id\":\"o2\",\"label\":\"Persist\"}]},{\"id\":\"apr-2\",\"title\":\"Mount\",\"sandbox_name\":\"claude-demo\",\"options\":[]}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":4},{\"host\":\"b.example.com\",\"count\":2}]}",
    });

    // Seed initial baselines and approvals outside lock.
    var cause: ?resync.OfflineCause = null;
    var snap = try resync.fetchSnapshot(allocator, fake.asBackend(), "claude-demo", &cause);
    hub.lock.acquire();
    var retired = hub.state.applySnapshot(.startup, &snap);
    hub.lock.release();
    retired.deinit(allocator);
    snap.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 0), tracker.alloc_under_lock.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), tracker.free_under_lock.load(.acquire));

    // Live blocked events on existing AND brand-new hosts (forces baseline map growth).
    try hub.feedChunk("{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"a.example.com\"}}\n");
    try hub.feedChunk("{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"a.example.com\"}}\n");
    for (0..40) |i| {
        var buf: [200]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "{{\"id\":\"ev-{d}\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{{\"host\":\"brand-new-{d}.example.com\"}}}}\n", .{ i, i });
        try hub.feedChunk(line);
    }
    try hub.feedChunk("{\"type\":\"approval.opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"open\"}}\n");

    const cloned_ap = try hub.cloneApprovals(allocator);
    defer backend.freeItems(backend.ApprovalRequest, allocator, cloned_ap);
    try std.testing.expectEqual(@as(usize, 2), cloned_ap.len);
    try std.testing.expectEqual(@as(usize, 2), cloned_ap[0].options.len);

    const cloned_nl = try hub.cloneNetworkLog(allocator);
    defer backend.freeItems(backend.NetworkLogEntry, allocator, cloned_nl);
    try std.testing.expectEqual(@as(usize, 2), cloned_nl.len);

    try std.testing.expectEqual(@as(u64, 6), hub.baselineForHost("a.example.com"));
    for (0..40) |i| {
        var host_buf: [64]u8 = undefined;
        const host = try std.fmt.bufPrint(&host_buf, "brand-new-{d}.example.com", .{i});
        try std.testing.expectEqual(@as(u64, 1), hub.baselineForHost(host));
    }

    // Queue overflow (>256 entries) evicts oldest non-approval events: evicted frees MUST be outside lock too.
    for (0..300) |i| {
        var line_buf: [200]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "{{\"id\":\"ov-{d}\",\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{{\"host\":\"ov-host-{d}.example.com\"}}}}\n", .{ i, i });
        try hub.feedChunk(line);
    }
    try std.testing.expectEqual(@as(usize, 256), hub.summary().queue_len);

    const seq_allocs_locked = tracker.alloc_under_lock.load(.acquire);
    const seq_frees_locked = tracker.free_under_lock.load(.acquire);
    if (seq_allocs_locked != 0 or seq_frees_locked != 0) {
        std.debug.print("\n[lock-alloc] sequential: detected {d} allocs and {d} frees while current thread holds Hub.lock\n", .{ seq_allocs_locked, seq_frees_locked });
        return error.HeapOperationUnderSpinLock;
    }

    // Drain events so concurrent stress starts from a clean bounded queue (outside lock frees).
    {
        var batch: [256]backend.Event = undefined;
        var n = hub.drainEvents(&batch);
        while (n > 0) {
            freeEventList(allocator, batch[0..n]);
            n = hub.drainEvents(&batch);
        }
    }

    // Concurrent stress phase: clear single-thread checker pointer (global spinlock `locked` flag
    // reflects OTHER threads' critical sections too) and stress RC lifetimes with leak-checked allocator.
    tracker.lock_ptr.store(null, .release);

    // Concurrent snapshot swaps vs clone-out and live ingestion (RC lifetime stress).
    const StressCtx = struct {
        fn run(h: *Hub, be: backend.SbxBackend) void {
            var i: usize = 0;
            while (i < 40) : (i += 1) {
                var c: ?resync.OfflineCause = null;
                var s = resync.fetchSnapshot(std.testing.allocator, be, "claude-demo", &c) catch continue;
                h.lock.acquire();
                var r = h.state.applySnapshot(.overflow, &s);
                h.lock.release();
                r.deinit(std.testing.allocator);
                s.deinit(std.testing.allocator);
                sys.sleepMs(1);
            }
        }
    };
    var fake_ptr = &fake;
    const t = try std.Thread.spawn(.{}, StressCtx.run, .{ &hub, fake_ptr.asBackend() });
    for (0..80) |i| {
        var host_buf: [64]u8 = undefined;
        const host = try std.fmt.bufPrint(&host_buf, "stress-host-{d}.example.com", .{i % 12});
        const ev = try cloneEvent(allocator, &backend.Event{
            .event_type = @constCast("network.blocked"),
            .sandbox_name = @constCast("claude-demo"),
            .host = @constCast(host),
        });
        hub.ingestOwnedEvent(ev) catch |err| {
            t.join();
            return err;
        };
        const ca = try hub.cloneApprovals(allocator);
        backend.freeItems(backend.ApprovalRequest, allocator, ca);
        const cn = try hub.cloneNetworkLog(allocator);
        backend.freeItems(backend.NetworkLogEntry, allocator, cn);
    }
    t.join();

    // Re-enable sequential lock tracking AFTER worker thread joined and verify one more ingest+clone cycle.
    tracker.lock_ptr.store(&hub.lock, .release);
    {
        const ev = try cloneEvent(allocator, &backend.Event{
            .event_type = @constCast("network.blocked"),
            .sandbox_name = @constCast("claude-demo"),
            .host = @constCast("post-join-new-host.example.com"),
        });
        try hub.ingestOwnedEvent(ev);
        const ca = try hub.cloneApprovals(allocator);
        backend.freeItems(backend.ApprovalRequest, allocator, ca);
        const cn = try hub.cloneNetworkLog(allocator);
        backend.freeItems(backend.NetworkLogEntry, allocator, cn);
    }
    tracker.lock_ptr.store(null, .release);

    const allocs_locked = tracker.alloc_under_lock.load(.acquire);
    const frees_locked = tracker.free_under_lock.load(.acquire);
    if (allocs_locked != 0 or frees_locked != 0) {
        std.debug.print("\n[lock-alloc] detected {d} allocs and {d} frees while Hub.lock held\n", .{ allocs_locked, frees_locked });
        return error.HeapOperationUnderSpinLock;
    }

    // Drain and free queued events so nothing leaks.
    var batch: [256]backend.Event = undefined;
    var n = hub.drainEvents(&batch);
    while (n > 0) {
        freeEventList(allocator, batch[0..n]);
        n = hub.drainEvents(&batch);
    }
}

test "SBX-EVT-001.I4 sleepInterruptible ignores stale self-pipe bytes until deadline and stops fast" {
    // @test(SBX-EVT-001.I4#c463c104)
    const allocator = std.testing.allocator;
    var fake = fake_backend.FakeSbxBackend.init(.{});
    var wake_fds: [2]posix.fd_t = undefined;
    try std.testing.expect(sys.createPipe(&wake_fds));
    defer {
        sys.closeFd(wake_fds[0]);
        sys.closeFd(wake_fds[1]);
    }

    const prog = try allocator.dupe(u8, "unused-test-sbx");
    defer allocator.free(prog);

    var w = EventWorker{
        .allocator = allocator,
        .io = std.testing.io,
        .backend = fake.asBackend(),
        .program = prog,
        .stream_mode = .posix_child,
        .initial_backoff_ms = 80,
        .max_backoff_ms = 400,
        .terminate_timeout_ms = 200,
        .hub = try Hub.init(allocator, "claude-demo"),
        .wake_fds = wake_fds,
    };
    defer w.hub.deinit();

    // Pre-existing stale wake bytes must be drained and ignored.
    for (0..8) |_| sys.writeByte(wake_fds[1], 1);
    var t0 = sys.monotonicMs();
    w.sleepInterruptible(120);
    const first_sleep_ms = sys.monotonicMs() -| t0;
    if (first_sleep_ms < 115) {
        std.debug.print("\n[backoff-wake] stale wake bytes collapsed 120ms sleep to {d}ms\n", .{first_sleep_ms});
        return error.BackoffCollapsedByStaleWake;
    }

    // Bytes arriving DURING backoff must not collapse it either.
    const Writer = struct {
        fn run(fd: posix.fd_t) void {
            sys.sleepMs(25);
            for (0..4) |_| sys.writeByte(fd, 1);
        }
    };
    const wt = try std.Thread.spawn(.{}, Writer.run, .{wake_fds[1]});
    t0 = sys.monotonicMs();
    w.sleepInterruptible(160);
    wt.join();
    const second_sleep_ms = sys.monotonicMs() -| t0;
    if (second_sleep_ms < 150) {
        std.debug.print("\n[backoff-wake] concurrent wake bytes collapsed 160ms sleep to {d}ms\n", .{second_sleep_ms});
        return error.BackoffCollapsedByConcurrentWake;
    }

    // stop_requested must interrupt promptly.
    const Stopper = struct {
        fn run(worker: *EventWorker) void {
            sys.sleepMs(20);
            worker.stop();
        }
    };
    const st = try std.Thread.spawn(.{}, Stopper.run, .{&w});
    t0 = sys.monotonicMs();
    w.sleepInterruptible(3000);
    st.join();
    const stop_sleep_ms = sys.monotonicMs() -| t0;
    if (stop_sleep_ms >= 500) return error.StopDidNotInterruptBackoff;
}

test "SBX-EVT-001.I4 child emitting approval.opened before non-zero exit still sleeps escalating backoff" {
    // @test(SBX-EVT-001.I4#c463c104)
    // @integration(SBX-EVT-001.I4#c463c104)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const body =
        \\print "{\"type\":\"approval.opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"just-before-exit\"}}\n";
        \\close(STDOUT);
        \\close(STDERR);
        \\exit 7;
    ;
    const script = try writePerlScript(allocator, &tmp, body);
    defer allocator.free(script);

    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[]",
        .policy_log_json = "{\"blocked\":[]}",
    });
    var atomic_b = AtomicBackend{ .fake = &fake };

    const t0 = sys.monotonicMs();
    const worker = try EventWorker.start(allocator, atomic_b.asBackend(), .{
        .sandbox_name = "claude-demo",
        .io = std.testing.io,
        .program = script,
        .initial_backoff_ms = 80,
        .max_backoff_ms = 400,
    });
    defer worker.deinit();

    const Ctx = struct {
        var w: *EventWorker = undefined;
        fn cond() bool {
            return w.spawnAttempts() >= 4;
        }
    };
    Ctx.w = worker;
    try std.testing.expect(waitUntil(8000, Ctx.cond));
    const elapsed_to_4th = sys.monotonicMs() -| t0;

    // Expected backoff sleeps before attempts 2, 3, 4: 80 + 160 + 320 = 560 ms.
    if (elapsed_to_4th < 500) {
        std.debug.print("\n[backoff] reached attempt 4 in {d}ms (< 500ms; expected >= 560ms of backoff sleeps)\n", .{elapsed_to_4th});
        return error.StaleWakeupCollapsedBackoff;
    }
    try std.testing.expect(worker.maxBackoffObserved() >= 160);
    try std.testing.expect(worker.maxBackoffObserved() <= 400);

    const ts = sys.monotonicMs();
    worker.stopAndJoin();
    try std.testing.expect(sys.monotonicMs() -| ts < 500);
    try std.testing.expect(worker.hasStopped());
}

test "SBX-EVT-001.I1 LineFramer.reset clears partial bytes and discard mode without emitting" {
    // @test(SBX-EVT-001.I1#169a39e5)
    var framer = LineFramer{};
    // Partial line followed by reset -> next line unaffected.
    const partial = "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"stale";
    for (partial) |b| try std.testing.expect(framer.feedByte(b) == null);
    try std.testing.expect(framer.len > 0);
    framer.reset();
    try std.testing.expectEqual(@as(usize, 0), framer.len);
    try std.testing.expect(!framer.discarding);

    const clean_body = "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"clean1.example.com\"}}";
    const clean_line = clean_body ++ "\n";
    var got_line: ?[]const u8 = null;
    for (clean_line) |b| {
        if (framer.feedByte(b)) |r| got_line = r.line;
    }
    try std.testing.expect(got_line != null);
    try std.testing.expectEqualStrings(clean_body, got_line.?);

    // Unterminated oversized line sets discarding=true -> reset clears it without spurious .oversized.
    for (0..max_line_bytes + 128) |_| try std.testing.expect(framer.feedByte('x') == null);
    try std.testing.expect(framer.discarding);
    framer.reset();
    try std.testing.expect(!framer.discarding);
    try std.testing.expectEqual(@as(usize, 0), framer.len);

    got_line = null;
    for (clean_line) |b| {
        if (framer.feedByte(b)) |r| switch (r) {
            .line => |l| got_line = l,
            .oversized => return error.SpuriousOversizedAfterReset,
        };
    }
    try std.testing.expect(got_line != null);
    try std.testing.expectEqualStrings(clean_body, got_line.?);
}

test "SBX-EVT-001.I1 runPosixSession resets framer state so partial or oversized session never corrupts next stream" {
    // @test(SBX-EVT-001.I1#169a39e5)
    // @integration(SBX-EVT-001.I1#169a39e5)
    const allocator = std.testing.allocator;

    // Case A: stale partial line bytes in framer before new runPosixSession.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const script = try writePerlScript(allocator, &tmp,
            \\print "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"fresh-after-partial.example.com\"}}\n";
            \\exit 0;
        );
        defer allocator.free(script);

        var fake = fake_backend.FakeSbxBackend.init(.{
            .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
            .approvals_json = "[]",
            .policy_log_json = "{\"blocked\":[]}",
        });
        const prog = try allocator.dupe(u8, script);
        defer allocator.free(prog);

        var w = EventWorker{
            .allocator = allocator,
            .io = std.testing.io,
            .backend = fake.asBackend(),
            .program = prog,
            .stream_mode = .posix_child,
            .initial_backoff_ms = 40,
            .max_backoff_ms = 120,
            .terminate_timeout_ms = 500,
            .hub = try Hub.init(allocator, "claude-demo"),
        };
        defer w.hub.deinit();

        try w.hub.feedChunk("{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"stale-fragment");
        try std.testing.expect(w.hub.framer.len > 0);

        w.runPosixSession();

        const s = w.hub.summary();
        if (s.queue_len != 1 or s.malformed_count != 0) {
            std.debug.print("\n[framer-reset-A] stale partial line leaked into new session: queue={d} malformed={d}\n", .{ s.queue_len, s.malformed_count });
            return error.StalePartialLineLeakedAcrossSession;
        }
        const ev = w.hub.popEvent() orelse return error.MissingExpectedEvent;
        defer freeEvent(allocator, ev);
        try std.testing.expectEqualStrings("fresh-after-partial.example.com", ev.host.?);
    }

    // Case B: unterminated oversized line leaves discarding=true before new runPosixSession.
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const script = try writePerlScript(allocator, &tmp,
            \\print "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"fresh-after-oversized.example.com\"}}\n";
            \\exit 0;
        );
        defer allocator.free(script);

        var fake = fake_backend.FakeSbxBackend.init(.{
            .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
            .approvals_json = "[]",
            .policy_log_json = "{\"blocked\":[]}",
        });
        const prog = try allocator.dupe(u8, script);
        defer allocator.free(prog);

        var w = EventWorker{
            .allocator = allocator,
            .io = std.testing.io,
            .backend = fake.asBackend(),
            .program = prog,
            .stream_mode = .posix_child,
            .initial_backoff_ms = 40,
            .max_backoff_ms = 120,
            .terminate_timeout_ms = 500,
            .hub = try Hub.init(allocator, "claude-demo"),
        };
        defer w.hub.deinit();

        const oversize = try makePaddedEventLine(allocator, max_line_bytes + 64);
        defer allocator.free(oversize);
        try w.hub.feedChunk(oversize); // NO trailing newline -> framer.discarding == true!
        try std.testing.expect(w.hub.framer.discarding);

        w.runPosixSession();

        const s = w.hub.summary();
        if (s.queue_len != 1 or s.malformed_count != 0) {
            std.debug.print("\n[framer-reset-B] discarding=true leaked into new session: queue={d} malformed={d}\n", .{ s.queue_len, s.malformed_count });
            return error.OversizedDiscardLeakedAcrossSession;
        }
        const ev = w.hub.popEvent() orelse return error.MissingExpectedEvent;
        defer freeEvent(allocator, ev);
        try std.testing.expectEqualStrings("fresh-after-oversized.example.com", ev.host.?);
    }
}

test "SBX-EVT-001.I3 CoW baselines and RC snapshot swaps pass checkAllAllocationFailures without leaks" {
    // @test(SBX-EVT-001.I3#ff056c8d)
    // @test(SBX-EVT-001.I1#169a39e5)
    const allocator = std.testing.allocator;

    // Prebuild rich source snapshot with std.testing.allocator OUTSIDE failing-allocator closure.
    var fake = fake_backend.FakeSbxBackend.init(.{
        .ls_json = "[{\"name\":\"claude-demo\",\"agent\":\"claude\",\"status\":\"running\"}]",
        .approvals_json = "[{\"id\":\"apr-1\",\"title\":\"Allow net\",\"detail\":\"d1\",\"sandbox_name\":\"claude-demo\",\"options\":[{\"id\":\"o1\",\"label\":\"Once\"},{\"id\":\"o2\",\"label\":\"Persist\"}]}]",
        .policy_log_json = "{\"blocked\":[{\"host\":\"a.example.com\",\"count\":4},{\"host\":\"b.example.com\",\"count\":2}]}",
    });
    var cause: ?resync.OfflineCause = null;
    var base_snap = try resync.fetchSnapshot(allocator, fake.asBackend(), "claude-demo", &cause);
    defer base_snap.deinit(allocator);

    const Impl = struct {
        fn run(a: Allocator, src: *const resync.Snapshot) !void {
            var hub = try Hub.init(a, "claude-demo");
            defer hub.deinit();

            // Snapshot clone allocates boxes on `a`; applySnapshot swaps under lock with zero alloc;
            // retired snapshots released outside lock with matching `a`.
            var snap_copy = try src.clone(a);
            defer snap_copy.deinit(a);

            hub.lock.acquire();
            var retired = hub.state.applySnapshot(.startup, &snap_copy);
            hub.lock.release();
            retired.deinit(a);

            // Ingest live events: new hosts trigger CoW baseline box staging (allocates on `a` outside
            // lock), `a.example.com` hits existing host fast path. On OOM lock must not be held.
            hub.feedChunk(
                "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"live-new-1.example.com\"}}\n" ++
                    "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"a.example.com\"}}\n" ++
                    "{\"type\":\"network.blocked\",\"sandbox_name\":\"claude-demo\",\"data\":{\"host\":\"live-new-2.example.com\"}}\n" ++
                    "{\"type\":\"approval.opened\",\"sandbox_name\":\"claude-demo\",\"data\":{\"message\":\"m\"}}\n",
            ) catch |err| {
                const s = hub.summary();
                if (s.queue_len > 256) return error.QueueOverCapacity;
                return err;
            };

            // Deep clone-out outside lock on `a` (caller frees on `a`).
            const ca = try hub.cloneApprovals(a);
            defer backend.freeItems(backend.ApprovalRequest, a, ca);
            const cn = try hub.cloneNetworkLog(a);
            defer backend.freeItems(backend.NetworkLogEntry, a, cn);

            // Approvals-only refresh: cloneApprovals returns an owned `a` slice; stageApprovalsBox
            // consumes it on BOTH success and OOM (so no local errdefer here).
            const owned_items = try hub.state.cloneApprovals(a);
            const new_ap_box = try hub.state.stageApprovalsBox(owned_items);
            hub.lock.acquire();
            var retired_ap = hub.state.applyApprovalsOnly(new_ap_box);
            hub.lock.release();
            retired_ap.deinit(a);

            // Recreation reset swaps to pre-allocated empty boxes (zero alloc under lock).
            hub.lock.acquire();
            var retired_rec = hub.state.resetForRecreation();
            hub.lock.release();
            retired_rec.deinit(a);
        }
    };
    try std.testing.checkAllAllocationFailures(allocator, Impl.run, .{&base_snap});
}

test "REVIEW-BUG sandbox known_event_types omits approval.closed handled by TUI" {
    try std.testing.expect(isKnownEventType("approval.closed"));
}
