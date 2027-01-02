const std = @import("std");
const builtin = @import("builtin");
const vt = @import("vt.zig");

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

const Platform = switch (builtin.os.tag) {
    .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => struct {
        const Request = c_ulong;
        extern "c" fn ioctl(fd: c_int, request: c_ulong, ...) c_int;

        fn tiocsctty() Request {
            return 0x20007461;
        }

        fn tiocswinsz() Request {
            return 0x80087467;
        }

        fn tiocgwinsz() Request {
            return 0x40087468;
        }
    },
    else => struct {
        const Request = c_int;
        const ioctl = std.c.ioctl;

        fn tiocsctty() Request {
            return @intCast(std.c.T.IOCSCTTY);
        }

        fn tiocswinsz() Request {
            return @intCast(std.c.T.IOCSWINSZ);
        }

        fn tiocgwinsz() Request {
            return @intCast(std.c.T.IOCGWINSZ);
        }
    },
};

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
const shutdown_drain_cap: usize = 64 * 1024;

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

    fn snapshotTail(self: *VtEmulator, dest: []u8) []const u8 {
        self.lock.acquire();
        defer self.lock.release();
        const n = @min(dest.len, self.len);
        if (n == 0) return dest[0..0];
        const start = self.len - n;
        @memcpy(dest[0..n], self.buf[start..self.len]);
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
    legacy_vt: VtEmulator = .{},
    vt_state: *vt.VtState,
    output: OutputQueue = .{},
    closed: bool = false,
    reply_lock: SpinLock = .{},
    reply_buf: std.ArrayList(u8) = .empty,
    vt_error: ?vt.Error = null,

    pub fn spawn(allocator: std.mem.Allocator, options: SpawnOptions) Error!*PtyHandle {
        return spawnWithFaults(allocator, options, .{});
    }

    fn spawnWithFaults(allocator: std.mem.Allocator, options: SpawnOptions, faults: SpawnFaults) Error!*PtyHandle {
        if (options.argv.len == 0) return error.InvalidArgument;
        for (options.argv) |arg| {
            if (std.mem.indexOfScalar(u8, arg, 0) != null) return error.InvalidArgument;
        }

        const argv_strings = try allocator.alloc([:0]u8, options.argv.len);
        var duped: usize = 0;
        defer {
            for (argv_strings[0..duped]) |item| allocator.free(item);
            allocator.free(argv_strings);
        }
        for (options.argv, 0..) |arg, index| {
            argv_strings[index] = try allocator.dupeSentinel(u8, arg, 0);
            duped += 1;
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
        if (!setCloexec(master) or !setCloexec(slave)) return error.OpenPtyFailed;

        if (faults.fail_fork) return error.ForkFailed;

        const fork_result = std.c.fork();
        if (fork_result < 0) return error.ForkFailed;
        if (fork_result == 0) {
            _ = std.c.close(master);
            _ = std.c.setsid();
            _ = Platform.ioctl(slave, Platform.tiocsctty(), @as(c_int, 0));
            if (std.c.dup2(slave, std.posix.STDIN_FILENO) < 0) std.c._exit(126);
            if (std.c.dup2(slave, std.posix.STDOUT_FILENO) < 0) std.c._exit(126);
            if (std.c.dup2(slave, std.posix.STDERR_FILENO) < 0) std.c._exit(126);
            // dup2(fd, fd) does not clear FD_CLOEXEC; clear it explicitly on
            // every standard descriptor when openpty returned slave as 0/1/2.
            _ = std.c.fcntl(std.posix.STDIN_FILENO, std.c.F.SETFD, @as(c_int, 0));
            _ = std.c.fcntl(std.posix.STDOUT_FILENO, std.c.F.SETFD, @as(c_int, 0));
            _ = std.c.fcntl(std.posix.STDERR_FILENO, std.c.F.SETFD, @as(c_int, 0));
            if (slave > std.posix.STDERR_FILENO) _ = std.c.close(slave);
            resetChildSignals();
            _ = execvp(argv_strings[0].ptr, argv_z.ptr);
            std.c._exit(127);
        }

        _ = std.c.close(slave);
        slave_open = false;
        const child_pid: std.posix.pid_t = @intCast(fork_result);
        var child_alive = true;
        errdefer if (child_alive) killAndReapChild(child_pid);
        if (!setNonblock(master)) return error.OpenPtyFailed;

        var wake_pipe: [2]c_int = .{ -1, -1 };
        try createWakePipe(&wake_pipe);
        var wake_open = true;
        errdefer if (wake_open) {
            if (wake_pipe[0] >= 0) _ = std.c.close(wake_pipe[0]);
            if (wake_pipe[1] >= 0) _ = std.c.close(wake_pipe[1]);
        };

        const vt_state = vt.VtState.init(allocator, options.cols, options.rows) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidArgument,
        };
        const handle = allocator.create(PtyHandle) catch |err| {
            vt_state.deinit();
            return if (err == error.OutOfMemory) error.OutOfMemory else error.OutOfMemory;
        };
        handle.* = .{
            .allocator = allocator,
            .impl = .{ .posix = .{
                .master_fd = master,
                .child_pid = child_pid,
                .wake_pipe = wake_pipe,
                .rows = options.rows,
                .cols = options.cols,
            } },
            .vt_state = vt_state,
        };
        vt_state.setReplySink(handle, replySink);
        master_open = false;

        const thread = std.Thread.spawn(.{}, readerLoop, .{handle}) catch |err| {
            vt_state.deinit();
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
        return initFakeWithSize(allocator, exit_on_reap, 24, 80);
    }

    pub fn initFakeWithSize(allocator: std.mem.Allocator, exit_on_reap: ?ExitInfo, rows: u16, cols: u16) Error!*PtyHandle {
        const vt_state = vt.VtState.init(allocator, cols, rows) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidArgument,
        };
        const handle = allocator.create(PtyHandle) catch |err| {
            vt_state.deinit();
            return if (err == error.OutOfMemory) error.OutOfMemory else error.OutOfMemory;
        };
        handle.* = .{
            .allocator = allocator,
            .impl = .{ .fake = .{ .exit_on_reap = exit_on_reap, .rows = rows, .cols = cols } },
            .vt_state = vt_state,
        };
        vt_state.setReplySink(handle, replySink);
        return handle;
    }

    pub fn deinit(self: *PtyHandle) void {
        if (!self.closed) _ = self.terminate();
        self.vt_state.deinit();
        self.reply_buf.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    pub fn write(self: *PtyHandle, bytes: []const u8) Error!void {
        if (self.closed) return error.NotRunning;
        if (bytes.len == 0) return;
        switch (self.impl) {
            .posix => |*real| {
                if (real.master_fd < 0) return error.NotRunning;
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
        if (rows == 0 or cols == 0) return error.InvalidArgument;
        if (self.closed) return error.NotRunning;
        switch (self.impl) {
            .posix => |*real| {
                if (real.master_fd < 0) return error.NotRunning;
                var winsize = std.posix.winsize{
                    .row = rows,
                    .col = cols,
                    .xpixel = 0,
                    .ypixel = 0,
                };
                if (Platform.ioctl(real.master_fd, Platform.tiocswinsz(), &winsize) != 0) return error.ResizeFailed;
                real.rows = rows;
                real.cols = cols;
            },
            .fake => |*state| {
                state.rows = rows;
                state.cols = cols;
            },
        }
        self.vt_state.resize(cols, rows) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidArgument,
        };
    }

    pub fn size(self: *const PtyHandle) Size {
        return switch (self.impl) {
            .posix => |real| blk: {
                if (!self.closed and real.master_fd >= 0) {
                    var winsize: std.posix.winsize = undefined;
                    if (Platform.ioctl(real.master_fd, Platform.tiocgwinsz(), &winsize) == 0) {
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
                while (true) {
                    const rc = std.c.write(real.wake_pipe[1], &byte, byte.len);
                    if (rc > 0) return;
                    if (rc < 0) {
                        switch (std.posix.errno(rc)) {
                            .INTR => continue,
                            .AGAIN => return,
                            else => return,
                        }
                    }
                    return;
                }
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
        real.stop_requested.store(true, .release);
        self.wakeReader();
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
        self.legacy_vt.reset();
        self.vt_state.reset();
        self.reply_lock.acquire();
        defer self.reply_lock.release();
        self.reply_buf.clearRetainingCapacity();
        self.vt_error = null;
    }

    pub fn pushOutput(self: *PtyHandle, bytes: []const u8) void {
        self.legacy_vt.feed(bytes);
        self.vt_state.feed(bytes) catch |err| {
            self.reply_lock.acquire();
            defer self.reply_lock.release();
            self.vt_error = err;
        };
        self.output.pushSlice(bytes);
    }

    pub fn pointer(self: *PtyHandle) *vt.VtState {
        return self.vt_state;
    }

    /// Copy buffered VT replies into `dest` under the reply lock.
    pub fn copyReplies(self: *const PtyHandle, dest: []u8) []const u8 {
        const lock = @constCast(&self.reply_lock);
        lock.acquire();
        defer lock.release();
        const n = @min(dest.len, self.reply_buf.items.len);
        @memcpy(dest[0..n], self.reply_buf.items[0..n]);
        return dest[0..n];
    }

    pub fn clearReplies(self: *PtyHandle) void {
        self.reply_lock.acquire();
        defer self.reply_lock.release();
        self.reply_buf.clearRetainingCapacity();
    }

    pub fn lastVtError(self: *const PtyHandle) ?vt.Error {
        const lock = @constCast(&self.reply_lock);
        lock.acquire();
        defer lock.release();
        return self.vt_error;
    }

    /// Encode and write pasted text to the PTY honoring DEC mode 2004.
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn writePaste(self: *PtyHandle, text: []const u8) Error!void {
        const encoded = self.vt_state.encodePaste(self.allocator, text) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidArgument,
        };
        defer self.allocator.free(encoded);
        try self.write(encoded);
    }

    /// Snap the local scrollback viewport back to the active area on input.
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn snapScrollOnInput(self: *PtyHandle) void {
        self.vt_state.snapScrollOnInput();
    }

    pub fn screen(self: *PtyHandle, dest: []u8) []const u8 {
        return self.legacy_vt.snapshot(dest);
    }

    /// Copies the most recent VT bytes into dest and returns the written slice.
    pub fn screenTail(self: *PtyHandle, dest: []u8) []const u8 {
        return self.legacy_vt.snapshotTail(dest);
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

/// @implements(TRM-RND-001.I6#04709488)
fn replySink(ctx: ?*anyopaque, bytes: []const u8) void {
    const handle: *PtyHandle = @ptrCast(@alignCast(ctx.?));
    handle.reply_lock.acquire();
    handle.reply_buf.appendSlice(handle.allocator, bytes) catch {
        handle.vt_error = error.OutOfMemory;
    };
    handle.reply_lock.release();
    switch (handle.impl) {
        .posix => |*real| {
            if (handle.closed or real.master_fd < 0) return;
            writeReplyFdCancelable(real.master_fd, bytes, &real.stop_requested);
        },
        .fake => {},
    }
}

fn writeReplyFd(fd: c_int, bytes: []const u8) void {
    writeReplyFdCancelable(fd, bytes, null);
}

fn writeReplyFdCancelable(fd: c_int, bytes: []const u8, stop_requested: ?*const std.atomic.Value(bool)) void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const rc = std.c.write(fd, bytes[offset..].ptr, bytes.len - offset);
        if (rc > 0) {
            offset += @intCast(rc);
            continue;
        }
        if (rc < 0) {
            switch (std.posix.errno(rc)) {
                .INTR => continue,
                .AGAIN => {
                    if (stop_requested) |stop| {
                        if (stop.load(.acquire)) return;
                    }
                    if (comptime builtin.os.tag == .linux) {
                        const pipe_size = std.c.fcntl(fd, std.c.F.GETPIPE_SZ);
                        if (pipe_size > 0 and pipe_size < 1024 * 1024 / 2) {
                            const grown = std.c.fcntl(fd, std.c.F.SETPIPE_SZ, @as(c_int, pipe_size * 2));
                            if (grown > pipe_size) continue;
                        }
                    }
                    var poll_fds = [_]std.posix.pollfd{.{
                        .fd = fd,
                        .events = std.posix.POLL.OUT,
                        .revents = 0,
                    }};
                    const timeout: i32 = if (stop_requested != null) 50 else -1;
                    _ = std.posix.poll(&poll_fds, timeout) catch return;
                    if ((poll_fds[0].revents & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0) return;
                    continue;
                },
                else => return,
            }
        }
        return;
    }
}

fn resetChildSignals() void {
    var empty = std.posix.sigemptyset();
    std.posix.sigprocmask(@intCast(std.posix.SIG.SETMASK), &empty, null);
    var act = std.mem.zeroes(std.posix.Sigaction);
    const reset_sigs = [_]std.posix.SIG{
        .INT,  .TERM, .HUP,  .QUIT, .PIPE, .ALRM, .USR1,
        .USR2, .CHLD, .TSTP, .TTIN, .TTOU, .CONT, .WINCH,
    };
    for (reset_sigs) |sig| {
        _ = std.c.sigaction(sig, &act, null);
    }
}

/// @implements(TRM-PTY-002#d71eab37)
/// @implements(TRM-PTY-002.I6#1d5fc6d7)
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
                        if (rc > 0) continue;
                        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
                        break;
                    }
                    if (real.stop_requested.load(.acquire)) {
                        drainMasterOnStop(handle, real);
                        break;
                    }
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
                if (real.stop_requested.load(.acquire)) {
                    drainMasterOnStop(handle, real);
                    break;
                }
            }
        },
        .fake => {},
    }
}

fn drainMasterOnStop(handle: *PtyHandle, real: *OsState) void {
    var remaining: usize = shutdown_drain_cap;
    var buf: [4096]u8 = undefined;
    while (remaining > 0) {
        const want = @min(buf.len, remaining);
        const rc = std.c.read(real.master_fd, &buf, want);
        if (rc > 0) {
            const n: usize = @intCast(rc);
            handle.pushOutput(buf[0..n]);
            remaining -= @min(remaining, n);
            continue;
        }
        if (rc == 0) return;
        if (rc < 0) {
            switch (std.posix.errno(rc)) {
                .INTR => continue,
                .AGAIN => return,
                else => return,
            }
        }
        return;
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
        if (!setNonblock(fd)) return error.PipeFailed;
        if (!setCloexec(fd)) return error.PipeFailed;
    }
}

fn setCloexec(fd: c_int) bool {
    return std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) == 0;
}

fn setNonblock(fd: c_int) bool {
    const flags_raw = std.c.fcntl(fd, std.c.F.GETFL);
    if (flags_raw < 0) return false;
    var flags: std.c.O = @bitCast(@as(u32, @intCast(flags_raw)));
    flags.NONBLOCK = true;
    return std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @bitCast(flags))) >= 0;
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
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const script =
        \\#!/usr/bin/perl
        \\use strict;
        \\use warnings;
        \\$| = 1;
        \\$SIG{TERM} = 'IGNORE';
        \\print "READY";
        \\sleep 30;
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "ignore_term.pl", .data = script });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        "ignore_term.pl",
        std.Io.File.Permissions.fromMode(0o755),
        .{ .follow_symlinks = true },
    );
    const script_path = try std.fmt.allocPrint(allocator, "{s}/{s}/ignore_term.pl", .{
        std.testing.TmpDir.parent_dir_path,
        tmp.sub_path[0..],
    });
    defer allocator.free(script_path);

    const before = try countOpenFds();
    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{script_path} });
    defer handle.deinit();
    const pid = handle.childPid().?;
    try waitForScreen(handle, "READY", 3000);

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

test "TRM-PTY-001.E1 spawn rejects embedded NUL argv before allocating or forking" {
    // @test(TRM-PTY-001.E1#f52d77de)
    const allocator = std.testing.allocator;
    const before = try countOpenFds();
    const bad_arg_argv = [_][]const u8{ "/bin/echo", "bad\x00arg" };
    if (PtyHandle.spawn(allocator, .{ .argv = &bad_arg_argv })) |handle| {
        handle.deinit();
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidArgument, err);
    }
    const bad_program_argv = [_][]const u8{"bad\x00program"};
    if (PtyHandle.spawn(allocator, .{ .argv = &bad_program_argv })) |handle| {
        handle.deinit();
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidArgument, err);
    }
    try std.testing.expectEqual(before, try countOpenFds());
}

test "TRM-PTY-001.E1 spawnWithFaults frees partial argv allocations on OOM" {
    // @test(TRM-PTY-001.E1#f52d77de)
    const Check = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const handle = PtyHandle.spawnWithFaults(
                allocator,
                .{ .argv = &.{ "/bin/true", "arg-one", "arg-two" } },
                .{ .fail_openpty = true },
            ) catch |err| switch (err) {
                error.OpenPtyFailed => return,
                else => return err,
            };
            handle.deinit();
            return error.TestUnexpectedResult;
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
}

test "TRM-PTY-001.I2 VtEmulator tail eviction retains newest bytes past vt_capacity" {
    // @test(TRM-PTY-001.I2#fbb0936a)
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.initFake(allocator, null);
    defer handle.deinit();
    const payload = try allocator.alloc(u8, vt_capacity + 128);
    defer allocator.free(payload);
    @memset(payload[0..vt_capacity], 'A');
    @memset(payload[vt_capacity..], 'B');
    handle.pushOutput(payload);
    var buf: [vt_capacity + 16]u8 = undefined;
    const snap = handle.screen(&buf);
    try std.testing.expectEqual(vt_capacity, snap.len);
    try std.testing.expectEqual(@as(u8, 'A'), snap[0]);
    for (snap[snap.len - 128 ..]) |byte| try std.testing.expectEqual(@as(u8, 'B'), byte);
}

test "TRM-PTY-001.I3 PTY master and wake fds are CLOEXEC/NONBLOCK and do not leak to later children" {
    // @test(TRM-PTY-001.I3#6581e22a)
    const allocator = std.testing.allocator;
    var handle1 = try PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/sleep", "30" } });
    defer handle1.deinit();
    const real1 = &handle1.impl.posix;
    const master_fd = handle1.masterFd().?;
    try expectFdCloexec(master_fd);
    const master_flags_raw = std.c.fcntl(master_fd, std.c.F.GETFL);
    try std.testing.expect(master_flags_raw >= 0);
    const master_flags: std.c.O = @bitCast(@as(u32, @intCast(master_flags_raw)));
    try std.testing.expect(master_flags.NONBLOCK);
    for (real1.wake_pipe) |fd| try expectFdCloexec(fd);

    if (builtin.os.tag != .linux) return error.SkipZigTest;

    const Helper = struct {
        fn readProcFdTarget(fd: c_int, buf: *[256]u8) ![]const u8 {
            var path_buf: [64]u8 = @splat(0);
            const path = try std.fmt.bufPrint(path_buf[0 .. path_buf.len - 1], "/proc/self/fd/{d}", .{fd});
            path_buf[path.len] = 0;
            const path_z: [:0]const u8 = path_buf[0..path.len :0];
            const rc = std.c.readlink(path_z.ptr, buf, buf.len);
            if (rc <= 0) return error.TestUnexpectedResult;
            return buf[0..@intCast(rc)];
        }
    };

    var wake0_buf: [256]u8 = undefined;
    const wake0_target = try Helper.readProcFdTarget(real1.wake_pipe[0], &wake0_buf);
    try std.testing.expect(std.mem.startsWith(u8, wake0_target, "pipe:["));

    var wake1_buf: [256]u8 = undefined;
    const wake1_target = try Helper.readProcFdTarget(real1.wake_pipe[1], &wake1_buf);
    try std.testing.expectEqualStrings(wake0_target, wake1_target);

    var master_buf: [256]u8 = undefined;
    const master_target = try Helper.readProcFdTarget(master_fd, &master_buf);
    try std.testing.expect(std.mem.indexOf(u8, master_target, "ptmx") != null);

    var handle2 = try PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/ls", "-l", "/proc/self/fd" } });
    defer handle2.deinit();
    const info = try waitForExit(handle2, 3000);
    try std.testing.expectEqual(@as(u8, 0), info.code);
    var output_buf: [8192]u8 = undefined;
    const n = handle2.drainOutput(&output_buf);
    const output = output_buf[0..n];
    try std.testing.expect(std.mem.indexOf(u8, output, " -> ") != null);
    try std.testing.expect(std.mem.indexOf(u8, output, "ptmx") == null);
    try std.testing.expect(std.mem.indexOf(u8, output, master_target) == null);
    try std.testing.expect(std.mem.indexOf(u8, output, wake0_target) == null);
    try std.testing.expect(std.mem.indexOf(u8, output, wake1_target) == null);
}

test "TRM-PTY-001.I3 pollExit does not deadlock when a grandchild keeps slave open" {
    // @test(TRM-PTY-001.I3#6581e22a)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const script =
        \\#!/usr/bin/perl
        \\use strict;
        \\use warnings;
        \\my $pid = fork();
        \\exit 1 if !defined $pid;
        \\if ($pid == 0) {
        \\    $SIG{HUP} = 'IGNORE';
        \\    $SIG{TERM} = 'IGNORE';
        \\    select undef, undef, undef, 2;
        \\    exit 0;
        \\}
        \\exit 0;
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "hold_slave.pl", .data = script });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        "hold_slave.pl",
        std.Io.File.Permissions.fromMode(0o755),
        .{ .follow_symlinks = true },
    );
    const script_path = try std.fmt.allocPrint(allocator, "{s}/{s}/hold_slave.pl", .{
        std.testing.TmpDir.parent_dir_path,
        tmp.sub_path[0..],
    });
    defer allocator.free(script_path);

    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{script_path} });
    defer handle.deinit();
    const start = monotonicMs();
    const info = try waitForExit(handle, 1000);
    const elapsed = monotonicMs() - start;
    try std.testing.expectEqual(@as(u8, 0), info.code);
    try std.testing.expect(elapsed < 1000);
    try std.testing.expect(handle.isClosed());
}

fn expectFdCloexec(fd: c_int) !void {
    const flags = std.c.fcntl(fd, std.c.F.GETFD);
    try std.testing.expect(flags >= 0);
    try std.testing.expect((flags & std.c.FD_CLOEXEC) != 0);
}

test "TRM-RND-001.I6 VT replies round-trip to a real child DSR query over PTY" {
    // @test(TRM-RND-001.I6#04709488)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const script =
        \\#!/usr/bin/perl
        \\use strict;
        \\use warnings;
        \\use POSIX ();
        \\$| = 1;
        \\my $t = POSIX::Termios->new();
        \\$t->getattr(0);
        \\$t->setlflag($t->getlflag() & ~(POSIX::ICANON() | POSIX::ECHO() | POSIX::ISIG() | POSIX::IEXTEN()));
        \\$t->setiflag($t->getiflag() & ~(POSIX::ICRNL() | POSIX::IXON()));
        \\$t->setoflag($t->getoflag() & ~POSIX::OPOST());
        \\$t->setcc(POSIX::VMIN(), 1);
        \\$t->setcc(POSIX::VTIME(), 0);
        \\$t->setattr(0, POSIX::TCSANOW());
        \\print "\x1b[6n";
        \\my $buf = "";
        \\while (length($buf) < 6) {
        \\    my $c = "";
        \\    my $n = sysread(STDIN, $c, 1);
        \\    exit 2 if !defined($n) || $n == 0;
        \\    $buf .= $c;
        \\}
        \\if ($buf eq "\x1b[1;1R") {
        \\    print "DSR-CONFIRMED";
        \\} else {
        \\    print "DSR-BAD:";
        \\    for my $b (split //, $buf) { printf "%02x", ord($b); }
        \\}
        \\exit 0;
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "dsr_child.pl", .data = script });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        "dsr_child.pl",
        std.Io.File.Permissions.fromMode(0o755),
        .{ .follow_symlinks = true },
    );
    const script_path = try std.fmt.allocPrint(allocator, "{s}/{s}/dsr_child.pl", .{
        std.testing.TmpDir.parent_dir_path,
        tmp.sub_path[0..],
    });
    defer allocator.free(script_path);

    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{script_path} });
    defer handle.deinit();

    try waitForScreen(handle, "DSR-CONFIRMED", 3000);
    var reply_buf: [128]u8 = undefined;
    const replies = handle.copyReplies(&reply_buf);
    try std.testing.expect(std.mem.indexOf(u8, replies, "\x1b[1;1R") != null);
    const info = try waitForExit(handle, 3000);
    try std.testing.expectEqual(@as(u8, 0), info.code);
}

test "TRM-RND-001.I6 concurrent reader and UI render query resize stress" {
    // @test(TRM-RND-001.I6#04709488)
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const script =
        \\#!/usr/bin/perl
        \\use strict;
        \\use warnings;
        \\use POSIX ();
        \\$| = 1;
        \\my $t = POSIX::Termios->new();
        \\$t->getattr(0);
        \\$t->setlflag($t->getlflag() & ~(POSIX::ICANON() | POSIX::ECHO() | POSIX::ISIG() | POSIX::IEXTEN()));
        \\$t->setiflag($t->getiflag() & ~(POSIX::ICRNL() | POSIX::IXON()));
        \\$t->setoflag($t->getoflag() & ~POSIX::OPOST());
        \\$t->setattr(0, POSIX::TCSANOW());
        \\for my $i (1..200) {
        \\    print "\x1b[38;2;1;2;3mS$i \x1b[6nX\r\n";
        \\    select(undef, undef, undef, 0.002);
        \\}
        \\exit 0;
        \\
    ;
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "stress_child.pl", .data = script });
    try tmp.dir.setFilePermissions(
        std.testing.io,
        "stress_child.pl",
        std.Io.File.Permissions.fromMode(0o755),
        .{ .follow_symlinks = true },
    );
    const script_path = try std.fmt.allocPrint(allocator, "{s}/{s}/stress_child.pl", .{
        std.testing.TmpDir.parent_dir_path,
        tmp.sub_path[0..],
    });
    defer allocator.free(script_path);

    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{script_path} });
    defer handle.deinit();
    const state = handle.pointer();

    var index: usize = 0;
    while (index < 120) : (index += 1) {
        state.lock();
        _ = state.synchronizedOutputHeldLocked();
        try state.updateRenderLocked();
        _ = state.renderStateLocked().cols;
        state.unlock();

        _ = state.cols();
        _ = state.rows();
        _ = state.bracketedPasteEnabled();
        _ = state.mouseReportingEnabled();
        _ = state.synchronizedOutputHeld();
        _ = state.isScrolledBack();

        var reply_buf: [256]u8 = undefined;
        const replies = handle.copyReplies(&reply_buf);
        if (replies.len > 0) handle.clearReplies();

        if (index % 3 == 0) {
            const text = try state.rowText(allocator, 0);
            allocator.free(text);
            const paste = try state.encodePaste(allocator, "abc\ndef");
            allocator.free(paste);
            const mouse = try state.encodeMouse(allocator, .{
                .col = 1,
                .row = 1,
                .button = .left,
                .action = .press,
            });
            allocator.free(mouse);
        }
        if (index % 5 == 0) {
            const wide = (index / 5) % 2 == 0;
            try handle.resize(if (wide) 30 else 24, if (wide) 100 else 80);
        }
        sleepMs(1);
    }

    var screen_buf: [2048]u8 = undefined;
    var elapsed: u64 = 0;
    var saw_output = false;
    while (elapsed < 2000) : (elapsed += 10) {
        if (std.mem.indexOf(u8, handle.screenTail(&screen_buf), "X") != null) {
            saw_output = true;
            break;
        }
        sleepMs(10);
    }
    try std.testing.expect(saw_output);
    const info = try waitForExit(handle, 3000);
    try std.testing.expectEqual(@as(u8, 0), info.code);
}

test "TRM-PTY-001.I4 resetVt clears ghostty state cleanly without leaks" {
    // @test(TRM-PTY-001.I4#60493f4d)
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.initFake(allocator, null);
    defer handle.deinit();

    handle.pushOutput("\x1b[38;2;1;2;3m\x1b[?1000h\x1b[?2004h\x1b[?2026hSTALE");
    try std.testing.expect(handle.pointer().mouseReportingEnabled());
    handle.resetVt();
    try std.testing.expect(!handle.pointer().mouseReportingEnabled());
    try std.testing.expect(!handle.pointer().bracketedPasteEnabled());
    try std.testing.expect(!handle.pointer().synchronizedOutputHeld());
    const text = try handle.pointer().rowText(allocator, 0);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("", text);
}

test "REVIEW-BUG terminal PtyHandle reply buffer truncates buffered replies mid-sequence" {
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.initFake(allocator, null);
    defer handle.deinit();
    for (0..171) |_| handle.pushOutput("\x1b[6n");
    var out: [4096]u8 = undefined;
    const replies = handle.copyReplies(&out);
    try std.testing.expectEqual(@as(usize, 171 * 6), replies.len);
    var i: usize = 0;
    while (i < replies.len) : (i += 6) {
        try std.testing.expectEqualStrings("\x1b[1;1R", replies[i..][0..6]);
    }
}

test "REVIEW-BUG terminal writeReplyFd gives up and drops reply under 100ms backpressure" {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    var fds: [2]c_int = .{ -1, -1 };
    try std.testing.expectEqual(@as(c_int, 0), std.c.pipe(&fds));
    defer {
        if (fds[0] >= 0) _ = std.c.close(fds[0]);
        if (fds[1] >= 0) _ = std.c.close(fds[1]);
    }
    try std.testing.expect(setNonblock(fds[1]));
    try std.testing.expect(setNonblock(fds[0]));
    var fill: [4096]u8 = @splat('x');
    var capacity: usize = 0;
    while (true) {
        const rc = std.c.write(fds[1], &fill, fill.len);
        if (rc > 0) {
            capacity += @intCast(rc);
            continue;
        }
        if (rc < 0 and std.posix.errno(rc) == .AGAIN) break;
        return error.TestUnexpectedResult;
    }
    try std.testing.expect(capacity > 128);
    const Reader = struct {
        fn run(fd: c_int) void {
            sleepMs(150);
            var buf: [64]u8 = undefined;
            _ = std.c.read(fd, &buf, buf.len);
        }
    };
    const reader = try std.Thread.spawn(.{}, Reader.run, .{fds[0]});
    writeReplyFd(fds[1], "\x1b[1;1R");
    reader.join();

    var discard: [8192]u8 = undefined;
    var remaining_old = capacity - 64;
    while (remaining_old > 0) {
        const want = @min(remaining_old, discard.len);
        const rc = std.c.read(fds[0], &discard, want);
        if (rc <= 0) break;
        remaining_old -= @intCast(rc);
    }
    var got_buf: [64]u8 = undefined;
    const got_rc = std.c.read(fds[0], &got_buf, got_buf.len);
    const got_len: usize = if (got_rc > 0) @intCast(got_rc) else 0;
    try std.testing.expectEqual(@as(usize, "\x1b[1;1R".len), got_len);
}

test "REVIEW-BUG terminal PtyHandle.write spins forever on EAGAIN" {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/sleep", "30" } });
    var terminated = false;
    var worker_thread: ?std.Thread = null;
    defer {
        if (!terminated) _ = handle.terminate();
        if (worker_thread) |thread| thread.join();
        handle.deinit();
    }
    const payload = try allocator.alloc(u8, 4 * 1024 * 1024);
    defer allocator.free(payload);
    @memset(payload, 'x');

    const Worker = struct {
        fn run(h: *PtyHandle, bytes: []const u8, done: *std.atomic.Value(bool)) void {
            h.write(bytes) catch |err| std.log.warn("test PTY write failed: {s}", .{@errorName(err)});
            done.store(true, .release);
        }
    };
    var done = std.atomic.Value(bool).init(false);
    worker_thread = std.Thread.spawn(.{}, Worker.run, .{ handle, payload, &done }) catch return error.TestUnexpectedResult;
    sleepMs(150);
    try std.testing.expect(done.load(.acquire));
    _ = handle.terminate();
    terminated = true;
    worker_thread.?.join();
    worker_thread = null;
}

test "REVIEW-BUG terminal fake PTY accepts write and resize after termination" {
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.initFake(allocator, null);
    defer handle.deinit();
    _ = handle.terminate();
    try std.testing.expectError(error.NotRunning, handle.write("x"));
    try std.testing.expectError(error.NotRunning, handle.resize(10, 10));
}

test "REVIEW-BUG terminal fake PTY counts empty writes" {
    const allocator = std.testing.allocator;
    var handle = try PtyHandle.initFake(allocator, null);
    defer handle.deinit();
    try handle.write("");
    try std.testing.expectEqual(@as(usize, 0), handle.writeCount());
}

test "REVIEW-BUG terminal PTY child loses std fd when openpty returns fd 0/1/2" {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    const pid = std.c.fork();
    if (pid < 0) return error.TestUnexpectedResult;
    if (pid == 0) {
        _ = std.c.close(0);
        _ = std.c.close(1);
        _ = std.c.close(2);
        const allocator = std.testing.allocator;
        var handle = PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/echo", "DUP2-MARKER" } }) catch std.c._exit(2);
        const info = waitForExit(handle, 3000) catch std.c._exit(3);
        var buf: [512]u8 = undefined;
        const screen = handle.screen(&buf);
        const ok = info.code == 0 and std.mem.indexOf(u8, screen, "DUP2-MARKER") != null;
        handle.deinit();
        std.c._exit(if (ok) 0 else 1);
    }
    var status: c_int = 0;
    while (true) {
        const rc = std.c.waitpid(pid, &status, 0);
        if (rc == pid) break;
        if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
        return error.TestUnexpectedResult;
    }
    const raw: u32 = @bitCast(status);
    try std.testing.expect(std.posix.W.IFEXITED(raw));
    try std.testing.expectEqual(@as(u8, 0), std.posix.W.EXITSTATUS(raw));
}

test "REVIEW-BUG terminal PTY child inherits blocked signal mask" {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var mask = std.posix.sigemptyset();
    std.posix.sigaddset(&mask, .TERM);
    var old: std.posix.sigset_t = undefined;
    std.posix.sigprocmask(@intCast(std.posix.SIG.BLOCK), &mask, &old);
    errdefer std.posix.sigprocmask(@intCast(std.posix.SIG.SETMASK), &old, null);
    var handle = try PtyHandle.spawn(allocator, .{ .argv = &.{ "/bin/cat", "/proc/self/status" } });
    std.posix.sigprocmask(@intCast(std.posix.SIG.SETMASK), &old, null);
    defer handle.deinit();
    _ = try waitForExit(handle, 3000);
    var out: [8192]u8 = undefined;
    const n = handle.drainOutput(&out);
    const text = out[0..n];
    const marker = "SigBlk:";
    const start = std.mem.indexOf(u8, text, marker) orelse return error.TestUnexpectedResult;
    const rest = text[start + marker.len ..];
    const line_end = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
    const value = std.mem.trim(u8, rest[0..line_end], " \t\r");
    const parsed = std.fmt.parseInt(u64, value, 16) catch return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 0), parsed);
}
