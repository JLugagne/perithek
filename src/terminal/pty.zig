const std = @import("std");
const builtin = @import("builtin");

extern "c" fn openpty(
    amaster: *c_int,
    aslave: *c_int,
    name: ?[*:0]u8,
    termp: ?*const std.posix.termios,
    winp: ?*const std.posix.winsize,
) c_int;

extern "c" fn execvp(
    file: [*:0]const u8,
    argv: [*:null]const ?[*:0]const u8,
) c_int;

pub const Error = error{
    InvalidArgument,
    OpenPtyFailed,
    ForkFailed,
    PipeFailed,
    ReaderThreadFailed,
    OutOfMemory,
    NotRunning,
    AlreadyClosed,
    WriteFailed,
    ResizeFailed,
};

pub const ExitInfo = struct {
    code: u8,
    signal: ?u32 = null,

    pub fn exitCode(self: ExitInfo) u8 {
        return self.code;
    }
};

pub const Size = struct {
    rows: u16,
    cols: u16,
};

pub const terminate_timeout_ms: u64 = 1500;
pub const output_queue_capacity: usize = 4096;
pub const vt_capacity: usize = 16384;

pub const SpawnOptions = struct {
    argv: []const []const u8,
    rows: u16 = 24,
    cols: u16 = 80,
};

pub const SpawnFaults = struct {
    fail_openpty: bool = false,
    fail_fork: bool = false,
};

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

const VtEmulator = struct {
    lock: SpinLock = .{},
    buf: [vt_capacity]u8 = undefined,
    len: usize = 0,

    fn feed(self: *VtEmulator, bytes: []const u8) void {
        self.lock.acquire();
        defer self.lock.release();
        if (bytes.len >= vt_capacity) {
            @memcpy(self.buf[0..vt_capacity], bytes[bytes.len - vt_capacity ..]);
            self.len = vt_capacity;
            return;
        }
        if (self.len + bytes.len > vt_capacity) {
            const drop = self.len + bytes.len - vt_capacity;
            const keep = self.len - drop;
            std.mem.copyForwards(u8, self.buf[0..keep], self.buf[drop..self.len]);
            self.len = keep;
        }
        @memcpy(self.buf[self.len .. self.len + bytes.len], bytes);
        self.len += bytes.len;
    }

    fn reset(self: *VtEmulator) void {
        self.lock.acquire();
        defer self.lock.release();
        self.len = 0;
    }

    fn snapshot(self: *VtEmulator, dest: []u8) []const u8 {
        self.lock.acquire();
        defer self.lock.release();
        const n = @min(dest.len, self.len);
        @memcpy(dest[0..n], self.buf[0..n]);
        return dest[0..n];
    }
};

const OutputQueue = struct {
    buf: [output_queue_capacity]u8 = undefined,
    head: std.atomic.Value(usize) = .init(0),
    tail: std.atomic.Value(usize) = .init(0),
    dropped: std.atomic.Value(usize) = .init(0),

    fn pushSlice(self: *OutputQueue, bytes: []const u8) void {
        for (bytes) |byte| self.push(byte);
    }

    fn push(self: *OutputQueue, byte: u8) void {
        const t = self.tail.load(.monotonic);
        const h = self.head.load(.acquire);
        if (t -% h >= output_queue_capacity) {
            _ = self.dropped.fetchAdd(1, .monotonic);
            return;
        }
        self.buf[t % output_queue_capacity] = byte;
        self.tail.store(t +% 1, .release);
    }

    fn pop(self: *OutputQueue, dest: []u8) usize {
        var h = self.head.load(.monotonic);
        const t = self.tail.load(.acquire);
        var n: usize = 0;
        while (h != t and n < dest.len) : (h +%= 1) {
            dest[n] = self.buf[h % output_queue_capacity];
            n += 1;
        }
        self.head.store(h, .release);
        return n;
    }

    fn droppedCount(self: *const OutputQueue) usize {
        return self.dropped.load(.monotonic);
    }
};

const OsState = struct {
    master_fd: c_int = -1,
    child_pid: std.posix.pid_t = 0,
    reader_thread: ?std.Thread = null,
    wake_pipe: [2]c_int = .{ -1, -1 },
    stop_requested: std.atomic.Value(bool) = .init(false),
    exit_info: ?ExitInfo = null,
    rows: u16 = 24,
    cols: u16 = 80,
};

const FakeState = struct {
    exit_on_reap: ?ExitInfo = null,
    rows: u16 = 24,
    cols: u16 = 80,
    writes: usize = 0,
    last_write: [256]u8 = @splat(0),
    last_write_len: usize = 0,
};

const Impl = union(enum) {
    posix: OsState,
    fake: FakeState,
};

/// Replaceable PTY handle encapsulating master fd, child pid, reader thread,
/// self-pipe wakeup descriptors, bounded output queue and headless VT state.
/// @implements(TRM-PTY-001#176970bc)
/// @implements(TRM-PTY-001.I2#fbb0936a)
/// @implements(TRM-PTY-001.I3#6581e22a)
pub const PtyHandle = struct {
    allocator: std.mem.Allocator,
    impl: Impl,
    vt: VtEmulator = .{},
    output: OutputQueue = .{},
    closed: bool = false,

    pub fn spawn(allocator: std.mem.Allocator, options: SpawnOptions) Error!*PtyHandle {
        return spawnWithFaults(allocator, options, .{});
    }

    fn spawnWithFaults(allocator: std.mem.Allocator, options: SpawnOptions, faults: SpawnFaults) Error!*PtyHandle {
        if (options.argv.len == 0) return error.InvalidArgument;

        const argv_strings = try allocator.alloc([:0]u8, options.argv.len);
        defer {
            for (argv_strings) |item| allocator.free(item);
            allocator.free(argv_strings);
        }
        for (options.argv, 0..) |arg, index| {
            argv_strings[index] = try allocator.dupeSentinel(u8, arg, 0);
        }
        const argv_z = try allocator.allocSentinel(?[*:0]const u8, options.argv.len, null);
        defer allocator.free(argv_z);
        for (argv_strings, 0..) |item, index| argv_z[index] = item.ptr;

        if (faults.fail_openpty) return error.OpenPtyFailed;

        var master: c_int = -1;
        var slave: c_int = -1;
        var winsize = std.posix.winsize{
            .row = options.rows,
            .col = options.cols,
            .xpixel = 0,
            .ypixel = 0,
        };
        if (openpty(&master, &slave, null, null, &winsize) != 0) {
            return error.OpenPtyFailed;
        }
        var master_open = true;
        var slave_open = true;
        errdefer {
            if (master_open) _ = std.c.close(master);
            if (slave_open) _ = std.c.close(slave);
        }

        if (faults.fail_fork) return error.ForkFailed;

        const fork_result = std.c.fork();
        if (fork_result < 0) return error.ForkFailed;
        if (fork_result == 0) {
            _ = std.c.close(master);
            _ = std.c.setsid();
            _ = std.c.ioctl(slave, @intCast(std.c.T.IOCSCTTY), @as(c_int, 0));
            if (std.c.dup2(slave, std.posix.STDIN_FILENO) < 0) std.c._exit(126);
            if (std.c.dup2(slave, std.posix.STDOUT_FILENO) < 0) std.c._exit(126);
            if (std.c.dup2(slave, std.posix.STDERR_FILENO) < 0) std.c._exit(126);
            if (slave > std.posix.STDERR_FILENO) _ = std.c.close(slave);
            _ = execvp(argv_strings[0].ptr, argv_z.ptr);
            std.c._exit(127);
        }

        _ = std.c.close(slave);
        slave_open = false;
        const child_pid: std.posix.pid_t = @intCast(fork_result);
        var child_alive = true;
        errdefer if (child_alive) killAndReapChild(child_pid);

        var wake_pipe: [2]c_int = .{ -1, -1 };
        try createWakePipe(&wake_pipe);
        var wake_open = true;
        errdefer if (wake_open) {
            if (wake_pipe[0] >= 0) _ = std.c.close(wake_pipe[0]);
            if (wake_pipe[1] >= 0) _ = std.c.close(wake_pipe[1]);
        };

        const handle = try allocator.create(PtyHandle);
        handle.* = .{
            .allocator = allocator,
            .impl = .{ .posix = .{
                .master_fd = master,
                .child_pid = child_pid,
                .wake_pipe = wake_pipe,
                .rows = options.rows,
                .cols = options.cols,
            } },
        };
        master_open = false;

        const thread = std.Thread.spawn(.{}, readerLoop, .{handle}) catch |err| {
            _ = std.c.close(master);
            _ = std.c.close(wake_pipe[0]);
            _ = std.c.close(wake_pipe[1]);
            allocator.destroy(handle);
            killAndReapChild(child_pid);
            master_open = false;
            wake_open = false;
            child_alive = false;
            return if (err == error.OutOfMemory) error.OutOfMemory else error.ReaderThreadFailed;
        };
        handle.impl.posix.reader_thread = thread;
        child_alive = false;
        wake_open = false;
        return handle;
    }

    pub fn initFake(allocator: std.mem.Allocator, exit_on_reap: ?ExitInfo) Error!*PtyHandle {
        const handle = try allocator.create(PtyHandle);
        handle.* = .{
            .allocator = allocator,
            .impl = .{ .fake = .{ .exit_on_reap = exit_on_reap } },
        };
        return handle;
    }

    pub fn deinit(self: *PtyHandle) void {
        if (!self.closed) _ = self.terminate();
        self.allocator.destroy(self);
    }

    pub fn write(self: *PtyHandle, bytes: []const u8) Error!void {
        switch (self.impl) {
            .posix => |*real| {
                if (self.closed or real.master_fd < 0) return error.NotRunning;
                var offset: usize = 0;
                while (offset < bytes.len) {
                    const rc = std.c.write(real.master_fd, bytes[offset..].ptr, bytes.len - offset);
                    if (rc > 0) {
                        offset += @intCast(rc);
                        continue;
                    }
                    if (rc < 0) {
                        switch (std.posix.errno(rc)) {
                            .INTR => continue,
                            .AGAIN => {
                                sleepMs(1);
                                continue;
                            },
                            else => return error.WriteFailed,
                        }
                    }
                    return error.WriteFailed;
                }
            },
            .fake => |*state| {
                state.writes += 1;
                const n = @min(bytes.len, state.last_write.len);
                @memcpy(state.last_write[0..n], bytes[0..n]);
                state.last_write_len = n;
            },
        }
    }

    pub fn resize(self: *PtyHandle, rows: u16, cols: u16) Error!void {
        switch (self.impl) {
            .posix => |*real| {
                if (self.closed or real.master_fd < 0) return error.NotRunning;
                var winsize = std.posix.winsize{
                    .row = rows,
                    .col = cols,
                    .xpixel = 0,
                    .ypixel = 0,
                };
                if (std.c.ioctl(real.master_fd, tiocswinsz(), &winsize) != 0) return error.ResizeFailed;
                real.rows = rows;
                real.cols = cols;
            },
            .fake => |*state| {
                state.rows = rows;
                state.cols = cols;
            },
        }
    }

    pub fn size(self: *const PtyHandle) Size {
        return switch (self.impl) {
            .posix => |real| blk: {
                if (!self.closed and real.master_fd >= 0) {
                    var winsize: std.posix.winsize = undefined;
                    if (std.c.ioctl(real.master_fd, tiocgwinsz(), &winsize) == 0) {
                        break :blk .{ .rows = winsize.row, .cols = winsize.col };
                    }
                }
                break :blk .{ .rows = real.rows, .cols = real.cols };
            },
            .fake => |state| .{ .rows = state.rows, .cols = state.cols },
        };
    }

    pub fn wakeReader(self: *PtyHandle) void {
        switch (self.impl) {
            .posix => |*real| {
                if (self.closed or real.wake_pipe[1] < 0) return;
                const byte = [_]u8{'w'};
                _ = std.c.write(real.wake_pipe[1], &byte, byte.len);
            },
            .fake => {},
        }
    }

    pub fn pollExit(self: *PtyHandle) ?ExitInfo {
        switch (self.impl) {
            .posix => |*real| {
                if (self.closed) return real.exit_info;
                if (real.child_pid <= 0) return real.exit_info;
                if (real.exit_info == null) {
                    var status: c_int = 0;
                    while (true) {
                        const rc = std.c.waitpid(real.child_pid, &status, std.posix.W.NOHANG);
                        if (rc == 0) return null;
                        if (rc == real.child_pid) {
                            real.exit_info = parseStatus(status);
                            break;
                        }
                        if (rc < 0) {
                            const wait_err = std.posix.errno(rc);
                            if (wait_err == .INTR) continue;
                            if (wait_err == .CHILD) {
                                real.exit_info = real.exit_info orelse .{ .code = 0 };
                                break;
                            }
                            real.exit_info = real.exit_info orelse .{ .code = 1 };
                            break;
                        }
                    }
                }
                self.finalizePosix(real);
                return real.exit_info;
            },
            .fake => |*state| {
                if (self.closed) return state.exit_on_reap;
                if (state.exit_on_reap) |info| {
                    self.closed = true;
                    return info;
                }
                return null;
            },
        }
    }

    pub fn terminate(self: *PtyHandle) ExitInfo {
        switch (self.impl) {
            .posix => |*real| {
                if (self.closed) return real.exit_info orelse .{ .code = 0 };
                real.stop_requested.store(true, .release);
                self.wakeReader();
                if (real.exit_info == null and real.child_pid > 0) {
                    _ = std.c.kill(real.child_pid, .TERM);
                    var status: c_int = 0;
                    const deadline = monotonicMs() + terminate_timeout_ms;
                    var reaped = false;
                    while (true) {
                        const rc = std.c.waitpid(real.child_pid, &status, std.posix.W.NOHANG);
                        if (rc == real.child_pid) {
                            real.exit_info = parseStatus(status);
                            reaped = true;
                            break;
                        }
                        if (rc < 0) {
                            const wait_err = std.posix.errno(rc);
                            if (wait_err == .INTR) continue;
                            if (wait_err == .CHILD) {
                                real.exit_info = real.exit_info orelse .{ .code = 0 };
                                reaped = true;
                                break;
                            }
                            real.exit_info = real.exit_info orelse .{ .code = 1 };
                            reaped = true;
                            break;
                        }
                        if (monotonicMs() >= deadline) break;
                        sleepMs(5);
                    }
                    if (!reaped) {
                        _ = std.c.kill(real.child_pid, .KILL);
                        while (true) {
                            const rc = std.c.waitpid(real.child_pid, &status, 0);
                            if (rc == real.child_pid) {
                                real.exit_info = parseStatus(status);
                                break;
                            }
                            if (rc < 0) {
                                const wait_err = std.posix.errno(rc);
                                if (wait_err == .INTR) continue;
                                real.exit_info = real.exit_info orelse .{
                                    .code = 137,
                                    .signal = @backingInt(std.posix.SIG.KILL),
                                };
                                break;
                            }
                        }
                    }
                }
                self.finalizePosix(real);
                return real.exit_info orelse .{ .code = 1 };
            },
            .fake => |*state| {
                self.closed = true;
                return state.exit_on_reap orelse .{
                    .code = 143,
                    .signal = @backingInt(std.posix.SIG.TERM),
                };
            },
        }
    }

    fn finalizePosix(self: *PtyHandle, real: *OsState) void {
        if (self.closed) return;
        if (real.reader_thread) |thread| {
            thread.join();
            real.reader_thread = null;
        }
        if (real.master_fd >= 0) {
            _ = std.c.close(real.master_fd);
            real.master_fd = -1;
        }
        if (real.wake_pipe[0] >= 0) {
            _ = std.c.close(real.wake_pipe[0]);
            real.wake_pipe[0] = -1;
        }
        if (real.wake_pipe[1] >= 0) {
            _ = std.c.close(real.wake_pipe[1]);
            real.wake_pipe[1] = -1;
        }
        self.closed = true;
    }

    pub fn resetVt(self: *PtyHandle) void {
        self.vt.reset();
    }

    pub fn pushOutput(self: *PtyHandle, bytes: []const u8) void {
        self.vt.feed(bytes);
        self.output.pushSlice(bytes);
    }

    pub fn screen(self: *PtyHandle, dest: []u8) []const u8 {
        return self.vt.snapshot(dest);
    }

    pub fn drainOutput(self: *PtyHandle, dest: []u8) usize {
        return self.output.pop(dest);
    }

    pub fn droppedOutput(self: *const PtyHandle) usize {
        return self.output.droppedCount();
    }

    pub fn writeCount(self: *const PtyHandle) usize {
        return switch (self.impl) {
            .posix => 0,
            .fake => |state| state.writes,
        };
    }

    pub fn lastWritten(self: *const PtyHandle, dest: []u8) []const u8 {
        return switch (self.impl) {
            .posix => dest[0..0],
            .fake => |state| blk: {
                const n = @min(dest.len, state.last_write_len);
                @memcpy(dest[0..n], state.last_write[0..n]);
                break :blk dest[0..n];
            },
        };
    }

    pub fn childPid(self: *const PtyHandle) ?std.posix.pid_t {
        return switch (self.impl) {
            .posix => |state| if (state.child_pid == 0) null else state.child_pid,
            .fake => null,
        };
    }

    pub fn masterFd(self: *const PtyHandle) ?c_int {
        return switch (self.impl) {
            .posix => |state| if (state.master_fd < 0) null else state.master_fd,
            .fake => null,
        };
    }

    pub fn isClosed(self: *const PtyHandle) bool {
        return self.closed;
    }

    pub fn simulateExit(self: *PtyHandle, info: ExitInfo) void {
        switch (self.impl) {
            .fake => |*state| state.exit_on_reap = info,
            .posix => {},
        }
    }
};

/// @implements(TRM-PTY-002#c00c4f5d)
/// @implements(TRM-PTY-002.I6#c6d3c4be)
fn readerLoop(handle: *PtyHandle) void {
    switch (handle.impl) {
        .posix => |*real| {
            var poll_fds = [2]std.posix.pollfd{
                .{ .fd = real.master_fd, .events = std.posix.POLL.IN, .revents = 0 },
                .{ .fd = real.wake_pipe[0], .events = std.posix.POLL.IN, .revents = 0 },
            };
            var buf: [4096]u8 = undefined;
            while (true) {
                poll_fds[0].revents = 0;
                poll_fds[1].revents = 0;
                _ = std.posix.poll(&poll_fds, -1) catch break;

                if ((poll_fds[1].revents & std.posix.POLL.IN) != 0) {
                    var drain_buf: [64]u8 = undefined;
                    while (true) {
                        const rc = std.c.read(real.wake_pipe[0], &drain_buf, drain_buf.len);
                        if (rc <= 0) break;
                    }
                    if (real.stop_requested.load(.acquire)) break;
                }

                const master_events = std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR | std.posix.POLL.NVAL;
                if ((poll_fds[0].revents & master_events) != 0) {
                    const rc = std.c.read(real.master_fd, &buf, buf.len);
                    if (rc > 0) {
                        handle.pushOutput(buf[0..@intCast(rc)]);
                    } else if (rc == 0) {
                        break;
                    } else {
                        switch (std.posix.errno(rc)) {
                            .INTR, .AGAIN => {},
                            else => break,
                        }
                    }
                }
                if (real.stop_requested.load(.acquire)) break;
            }
        },
        .fake => {},
    }
}

fn parseStatus(status: c_int) ExitInfo {
    const raw: u32 = @bitCast(status);
    if (std.posix.W.IFEXITED(raw)) {
        return .{ .code = std.posix.W.EXITSTATUS(raw) };
    }
    if (std.posix.W.IFSIGNALED(raw)) {
        const signal = std.posix.W.TERMSIG(raw);
        const number: u32 = @backingInt(signal);
        return .{
            .code = @intCast(@min(@as(u32, 255), 128 + number)),
            .signal = number,
        };
    }
    return .{ .code = 1 };
}

fn killAndReapChild(pid: std.posix.pid_t) void {
    _ = std.c.kill(pid, .KILL);
    var status: c_int = 0;
    while (true) {
        const rc = std.c.waitpid(pid, &status, 0);
        if (rc == pid) return;
        if (rc < 0) {
            if (std.posix.errno(rc) == .INTR) continue;
            return;
        }
        return;
    }
}

fn createWakePipe(fds: *[2]c_int) Error!void {
    fds.* = .{ -1, -1 };
    if (comptime builtin.os.tag == .linux) {
        const flags = std.c.O{ .CLOEXEC = true, .NONBLOCK = true };
        if (std.c.pipe2(fds, flags) != 0) {
            fds.* = .{ -1, -1 };
            return error.PipeFailed;
        }
        return;
    }
    if (std.c.pipe(fds) != 0) {
        fds.* = .{ -1, -1 };
        return error.PipeFailed;
    }
    errdefer {
        _ = std.c.close(fds[0]);
        _ = std.c.close(fds[1]);
        fds.* = .{ -1, -1 };
    }
    for (fds) |fd| {
        const flags_raw = std.c.fcntl(fd, std.c.F.GETFL);
        if (flags_raw < 0) return error.PipeFailed;
        var flags: std.c.O = @bitCast(@as(u32, @intCast(flags_raw)));
        flags.NONBLOCK = true;
        if (std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @bitCast(flags))) < 0) return error.PipeFailed;
        if (std.c.fcntl(fd, std.c.F.SETFD, std.c.FD_CLOEXEC) < 0) return error.PipeFailed;
    }
}

fn tiocswinsz() c_int {
    return switch (builtin.os.tag) {
        .linux => @intCast(std.c.T.IOCSWINSZ),
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => 0x80087467,
        else => @intCast(std.c.T.IOCSWINSZ),
    };
}

fn tiocgwinsz() c_int {
    return switch (builtin.os.tag) {
        .linux => @intCast(std.c.T.IOCGWINSZ),
        else => @intCast(std.c.T.IOCGWINSZ),
    };
}

fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
}

fn monotonicMs() u64 {
    var ts: std.posix.timespec = undefined;
    _ = std.c.clock_gettime(std.c.CLOCK.MONOTONIC, &ts);
    const sec: u64 = @intCast(ts.sec);
    const ms: u64 = @intCast(@divTrunc(ts.nsec, std.time.ns_per_ms));
    return sec * 1000 + ms;
}

fn waitForExit(handle: *PtyHandle, timeout_ms: u64) !ExitInfo {
    var elapsed: u64 = 0;
    while (elapsed < timeout_ms) : (elapsed += 10) {
        if (handle.pollExit()) |info| return info;
        sleepMs(10);
    }
    return error.TestTimeout;
}

fn waitForScreen(handle: *PtyHandle, needle: []const u8, timeout_ms: u64) !void {
    var buf: [2048]u8 = undefined;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ms) : (elapsed += 10) {
        const snap = handle.screen(&buf);
        if (std.mem.indexOf(u8, snap, needle) != null) return;
        sleepMs(10);
    }
    return error.TestTimeout;
}

fn countOpenFds() !usize {
    if (builtin.os.tag != .linux) return 0;
    var dir = try std.Io.Dir.openDirAbsolute(std.testing.io, "/proc/self/fd", .{ .iterate = true });
    defer dir.close(std.testing.io);
    var it = dir.iterate();
    var count: usize = 0;
    while (try it.next(std.testing.io)) |_| count += 1;
    return count;
}

test "TRM-PTY-001.I2 real PTY spawns child, captures VT output and reaps normally" {
    // @test(TRM-PTY-001.I2#fbb0936a)
    const allocator = std.testing.allocator;
    const before = try countOpenFds();
    var handle = try PtyHandle.spawn(allocator, .{
        .argv = &.{ "/bin/echo", "hello-pty" },
        .rows = 30,
        .cols = 100,
    });
    defer handle.deinit();

    try std.testing.expect(handle.childPid() != null);
    try std.testing.expect(handle.masterFd() != null);
    try std.testing.expectEqual(Size{ .rows = 30, .cols = 100 }, handle.size());

    const info = try waitForExit(handle, 3000);
    try std.testing.expectEqual(@as(u8, 0), info.code);
    try std.testing.expect(info.signal == null);
    try std.testing.expect(handle.isClosed());
    try std.testing.expect(handle.masterFd() == null);

    var screen_buf: [512]u8 = undefined;
    const snap = handle.screen(&screen_buf);
    try std.testing.expect(std.mem.indexOf(u8, snap, "hello-pty") != null);

    var out_buf: [512]u8 = undefined;
    const n = handle.drainOutput(&out_buf);
    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.indexOf(u8, out_buf[0..n], "hello-pty") != null);
    try std.testing.expectEqual(before, try countOpenFds());
}

test "TRM-PTY-001.I2 real PTY supports host write, TIOCSWINSZ resize and echo" {
    // @test(TRM-PTY-001.I2#fbb0936a)
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{"/bin/cat"} });
    defer handle.deinit();

    try handle.write("ping-pty-42\n");
    try waitForScreen(handle, "ping-pty-42", 3000);

    try handle.resize(42, 132);
    const sz = handle.size();
    try std.testing.expectEqual(@as(u16, 42), sz.rows);
    try std.testing.expectEqual(@as(u16, 132), sz.cols);

    const info = handle.terminate();
    try std.testing.expect(info.signal != null);
    try std.testing.expect(handle.isClosed());
}

test "TRM-PTY-001.I2 bounded output queue caps memory and reports dropped bytes" {
    // @test(TRM-PTY-001.I2#fbb0936a)
    var handle = try PtyHandle.initFake(std.testing.allocator, null);
    defer handle.deinit();
    const chunk: [1024]u8 = @splat('x');
    for (0..8) |_| handle.pushOutput(&chunk);

    try std.testing.expect(handle.droppedOutput() > 0);
    var out: [8192]u8 = undefined;
    const n = handle.drainOutput(&out);
    try std.testing.expectEqual(output_queue_capacity, n);
    var screen_buf: [vt_capacity + 16]u8 = undefined;
    const snap = handle.screen(&screen_buf);
    try std.testing.expect(snap.len <= vt_capacity);
    try std.testing.expect(snap.len > 0);
}

test "TRM-PTY-001.I3 self-pipe wakeup unblocks reader thread" {
    // @test(TRM-PTY-001.I3#6581e22a)
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/sleep", "30" } });
    defer handle.deinit();
    const real = &handle.impl.posix;
    real.stop_requested.store(true, .release);
    handle.wakeReader();
    if (real.reader_thread) |thread| {
        thread.join();
        real.reader_thread = null;
    }
    try std.testing.expect(real.reader_thread == null);
    const info = handle.terminate();
    try std.testing.expect(info.signal != null);
}

test "TRM-PTY-001.I3 terminate wakes, reaps child and closes fds without leaks" {
    // @test(TRM-PTY-001.I3#6581e22a)
    const allocator = std.testing.allocator;
    const before = try countOpenFds();
    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/sleep", "30" } });
    defer handle.deinit();
    const pid = handle.childPid().?;

    const start = monotonicMs();
    const info = handle.terminate();
    const elapsed = monotonicMs() - start;
    try std.testing.expect(elapsed < 1000);
    try std.testing.expect(info.signal != null);
    try std.testing.expect(handle.isClosed());
    try std.testing.expect(handle.masterFd() == null);

    var status: c_int = 0;
    const reaped = std.c.waitpid(pid, &status, std.posix.W.NOHANG);
    try std.testing.expect(reaped < 0);
    try std.testing.expectEqual(before, try countOpenFds());
}

test "TRM-PTY-001.E2 escalates to SIGKILL after 1500 ms without zombies" {
    // @test(TRM-PTY-001.E2#90398717)
    const allocator = std.testing.allocator;
    const before = try countOpenFds();
    var mask = std.posix.sigemptyset();
    std.posix.sigaddset(&mask, .TERM);
    var old: std.posix.sigset_t = undefined;
    std.posix.sigprocmask(@intCast(std.posix.SIG.BLOCK), &mask, &old);
    errdefer std.posix.sigprocmask(@intCast(std.posix.SIG.SETMASK), &old, null);
    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/sleep", "30" } });
    std.posix.sigprocmask(@intCast(std.posix.SIG.SETMASK), &old, null);
    defer handle.deinit();
    const pid = handle.childPid().?;

    const start = monotonicMs();
    const info = handle.terminate();
    const elapsed = monotonicMs() - start;
    try std.testing.expect(elapsed >= 1450);
    try std.testing.expect(elapsed < 4000);
    try std.testing.expectEqual(@as(?u32, @backingInt(std.posix.SIG.KILL)), info.signal);

    var status: c_int = 0;
    try std.testing.expect(std.c.waitpid(pid, &status, std.posix.W.NOHANG) < 0);
    try std.testing.expectEqual(before, try countOpenFds());
}

test "TRM-PTY-001.E1 maps openpty and fork failures without leaking fds" {
    // @test(TRM-PTY-001.E1#f52d77de)
    const allocator = std.testing.allocator;
    const before = try countOpenFds();
    try std.testing.expectError(
        error.OpenPtyFailed,
        PtyHandle.spawnWithFaults(allocator, .{ .argv = &.{"/bin/true"} }, .{ .fail_openpty = true }),
    );
    try std.testing.expectError(
        error.ForkFailed,
        PtyHandle.spawnWithFaults(allocator, .{ .argv = &.{"/bin/true"} }, .{ .fail_fork = true }),
    );
    try std.testing.expectError(
        error.InvalidArgument,
        PtyHandle.spawn(allocator, .{ .argv = &.{} }),
    );
    try std.testing.expectEqual(before, try countOpenFds());
}
