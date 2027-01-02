const std = @import("std");
const builtin = @import("builtin");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const vaxis = @import("vaxis");
const pty = @import("pty.zig");
const manager = @import("manager.zig");
const viewport = @import("viewport.zig");
const shell_init = @import("shell_init.zig");
const upgrade = @import("upgrade.zig");
const parse_mod = @import("cli_parse.zig");
const env_mod = @import("cli_env.zig");
const Shell = parse_mod.Shell;
const validateAgentName = parse_mod.validateAgentName;
const InitCommand = parse_mod.InitCommand;
const RunCommand = parse_mod.RunCommand;
const EditCommand = parse_mod.EditCommand;
const Command = parse_mod.Command;
const ParseError = parse_mod.ParseError;
const Parsed = parse_mod.Parsed;
const help_text = parse_mod.help_text;
const usage_text = parse_mod.usage_text;
const parse = parse_mod.parse;
const WorkspaceMount = parse_mod.WorkspaceMount;
const FolderSpec = parse_mod.FolderSpec;
const FolderError = parse_mod.FolderError;
const parseFolderSpec = parse_mod.parseFolderSpec;
const ResolvedMounts = parse_mod.ResolvedMounts;
const resolveFolderMounts = parse_mod.resolveFolderMounts;
const mountsIdentical = parse_mod.mountsIdentical;
const EnvSnapshot = env_mod.EnvSnapshot;
const WriteLocalRequest = env_mod.WriteLocalRequest;
const EnvStoreError = env_mod.EnvStoreError;
const EnvStore = env_mod.EnvStore;
const defaultEnvStore = env_mod.defaultEnvStore;
const defaultReadMerged = env_mod.defaultReadMerged;
const defaultWriteLocal = env_mod.defaultWriteLocal;
const default_env_store_vtable = env_mod.default_env_store_vtable;
const PrepareError = env_mod.PrepareError;
const PrepareOptions = env_mod.PrepareOptions;
const unlinkPath = env_mod.unlinkPath;
const overlay_counter = env_mod.overlay_counter;
const sanitizeTempDir = env_mod.sanitizeTempDir;
const resolveOverlayTempDir = env_mod.resolveOverlayTempDir;
const createOverlayFile = env_mod.createOverlayFile;
const LaunchPlan = env_mod.LaunchPlan;
const writeFdAll = env_mod.writeFdAll;
const writeFdBestEffort = env_mod.writeFdBestEffort;
const writeDiag = env_mod.writeDiag;
const isBareAgentFolderName = env_mod.isBareAgentFolderName;
const writeFolderResolutionDiag = env_mod.writeFolderResolutionDiag;
const readMergedOrDiag = env_mod.readMergedOrDiag;
const prepareEnvironment = env_mod.prepareEnvironment;
pub const Streams = env_mod.Streams;
pub const SessionError = env_mod.SessionError;

pub fn tcGetAttr(fd: c_int, term: *std.posix.termios) bool {
    if (builtin.os.tag == .linux) {
        while (true) {
            const rc = std.os.linux.tcgetattr(fd, term);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => return true,
                .INTR => continue,
                else => return false,
            }
        }
    }
    while (true) {
        const rc = std.c.tcgetattr(fd, term);
        switch (std.c.errno(rc)) {
            .SUCCESS => return true,
            .INTR => continue,
            else => return false,
        }
    }
}

pub fn tcSetAttr(fd: c_int, action: std.posix.TCSA, term: *const std.posix.termios) bool {
    if (builtin.os.tag == .linux) {
        while (true) {
            const rc = std.os.linux.tcsetattr(fd, action, term);
            switch (std.os.linux.errno(rc)) {
                .SUCCESS => return true,
                .INTR => continue,
                else => return false,
            }
        }
    }
    while (true) {
        const rc = std.c.tcsetattr(fd, action, term);
        switch (std.c.errno(rc)) {
            .SUCCESS => return true,
            .INTR => continue,
            else => return false,
        }
    }
}

/// Pure POSIX cfmakeraw-equivalent termios transformation for the host terminal.
/// @implements(TRM-CLI-001.I2#a1fe7bf3)
pub fn rawTermios(original: std.posix.termios) std.posix.termios {
    var raw = original;
    raw.iflag.IGNBRK = false;
    raw.iflag.BRKINT = false;
    raw.iflag.PARMRK = false;
    raw.iflag.ISTRIP = false;
    raw.iflag.INLCR = false;
    raw.iflag.IGNCR = false;
    raw.iflag.ICRNL = false;
    raw.iflag.IXON = false;
    raw.oflag.OPOST = false;
    raw.lflag.ECHO = false;
    raw.lflag.ECHONL = false;
    raw.lflag.ICANON = false;
    raw.lflag.ISIG = false;
    raw.lflag.IEXTEN = false;
    raw.cflag.PARENB = false;
    raw.cflag.CSIZE = .CS8;
    raw.cflag.CREAD = true;
    const vmin_idx: usize = @backingInt(std.posix.V.MIN);
    const vtime_idx: usize = @backingInt(std.posix.V.TIME);
    raw.cc[vmin_idx] = 1;
    raw.cc[vtime_idx] = 0;
    return raw;
}

/// Host terminal alternate-screen, window-title, and termios lifecycle.
/// Manages host alternate screen, window title, and saved/restored termios.
/// @implements(TUI-SEL-001.I6#1133e632)
pub const TerminalSession = struct {
    streams: Streams,
    original_termios: std.posix.termios = undefined,
    has_saved_termios: bool = false,
    active: bool = false,
    termios_restored: bool = true,
    title_restored: bool = true,

    pub const enter_sequence = "\x1b[?1049h\x1b[?2004h\x1b[?1000h\x1b[?1006h\x1b[?1002h\x1b[?1003h";
    pub const exit_sequence = "\x1b[?2004l\x1b[?1006l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?25h\x1b[?1049l";
    pub const title_clear_sequence = "\x1b]2;\x07";

    pub fn init(streams: Streams) TerminalSession {
        return .{ .streams = streams };
    }

    /// Enters the current host terminal alternate screen and raw mode after
    /// verifying both stdin and stdout are TTYs (E1: zero escape writes otherwise).
    /// @implements(TRM-CLI-001.I2#a1fe7bf3)
    /// @implements(TRM-CLI-001.E1#ec1c2f04)
    pub fn enter(self: *TerminalSession, allocator: std.mem.Allocator, title_label: []const u8) SessionError!void {
        if (std.c.isatty(self.streams.stdin_fd) != 1 or std.c.isatty(self.streams.stdout_fd) != 1) {
            return error.NotATty;
        }
        var saved: std.posix.termios = undefined;
        if (!tcGetAttr(self.streams.stdin_fd, &saved)) return error.TermiosGetFailed;

        const title_osc = security.display.buildOsc2Title(allocator, title_label) catch return error.OutOfMemory;
        defer allocator.free(title_osc);

        const raw = rawTermios(saved);
        if (!tcSetAttr(self.streams.stdin_fd, .NOW, &raw)) return error.TermiosSetFailed;
        errdefer _ = tcSetAttr(self.streams.stdin_fd, .NOW, &saved);

        try writeFdAll(self.streams.stdout_fd, enter_sequence);
        try writeFdAll(self.streams.stdout_fd, title_osc);

        self.original_termios = saved;
        self.has_saved_termios = true;
        self.active = true;
        self.termios_restored = false;
        self.title_restored = false;
    }

    /// Restores original termios and leaves alternate screen once.
    /// @implements(TRM-CLI-001.I2#a1fe7bf3)
    pub fn restoreTerminal(self: *TerminalSession) void {
        if (self.termios_restored) return;
        writeFdBestEffort(self.streams.stdout_fd, exit_sequence);
        if (self.has_saved_termios) {
            _ = tcSetAttr(self.streams.stdin_fd, .NOW, &self.original_termios);
        }
        self.termios_restored = true;
        self.active = false;
    }

    /// Clears/restores host window title via sanitized OSC 2 so no stale title persists.
    /// @implements(TRM-CLI-001.I2#a1fe7bf3)
    pub fn restoreTitle(self: *TerminalSession) void {
        if (self.title_restored) return;
        writeFdBestEffort(self.streams.stdout_fd, title_clear_sequence);
        self.title_restored = true;
    }

    pub fn restoreAll(self: *TerminalSession) void {
        self.restoreTerminal();
        self.restoreTitle();
    }

    pub fn hostTerminal(self: *TerminalSession) manager.HostTerminal {
        return .{ .ctx = self, .vtable = &host_terminal_vtable };
    }

    pub fn deinit(self: *TerminalSession) void {
        self.restoreAll();
        self.active = false;
    }
};

pub fn sessionHostRestore(ctx: ?*anyopaque) void {
    const self: *TerminalSession = @ptrCast(@alignCast(ctx.?));
    self.restoreTerminal();
}

pub fn sessionHostRestoreTitle(ctx: ?*anyopaque) void {
    const self: *TerminalSession = @ptrCast(@alignCast(ctx.?));
    self.restoreTitle();
}

pub const host_terminal_vtable = manager.HostTerminal.VTable{
    .restore = sessionHostRestore,
    .restoreTitle = sessionHostRestoreTitle,
};

/// Explicit error set for self-pipe signal setup.
pub const SignalError = error{
    SignalPipeFailed,
    SignalInstallFailed,
};

pub const signal_watched_sigs = [_]std.posix.SIG{ .INT, .TERM, .HUP, .WINCH };

var signal_pipe_write_fd: std.atomic.Value(c_int) = .init(-1);
var signal_pending_num: std.atomic.Value(u32) = .init(0);
var signal_resize_flag: std.atomic.Value(bool) = .init(false);

pub fn posixSignalHandler(sig: std.c.SIG) callconv(.c) void {
    const saved_errno = std.c._errno().*;
    defer std.c._errno().* = saved_errno;
    const number: u32 = @backingInt(sig);
    const winch_num: u32 = @backingInt(std.posix.SIG.WINCH);
    if (number == winch_num) {
        signal_resize_flag.store(true, .release);
    } else {
        signal_pending_num.store(number, .release);
    }
    const fd = signal_pipe_write_fd.load(.acquire);
    if (fd >= 0) {
        var byte: [1]u8 = .{@as(u8, @truncate(number))};
        _ = std.c.write(fd, &byte, 1);
    }
}

pub fn setNonblockFd(fd: c_int) bool {
    const flags_raw = std.c.fcntl(fd, std.c.F.GETFL);
    if (flags_raw < 0) return false;
    var flags: std.c.O = @bitCast(@as(u32, @intCast(flags_raw)));
    flags.NONBLOCK = true;
    return std.c.fcntl(fd, std.c.F.SETFL, @as(c_int, @bitCast(flags))) >= 0;
}

pub fn setCloexecFd(fd: c_int) bool {
    return std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) == 0;
}

pub fn createNonblockPipe(fds: *[2]c_int) bool {
    fds.* = .{ -1, -1 };
    if (comptime builtin.os.tag == .linux) {
        const flags = std.c.O{ .CLOEXEC = true, .NONBLOCK = true };
        if (std.c.pipe2(fds, flags) != 0) {
            fds.* = .{ -1, -1 };
            return false;
        }
        return true;
    }
    if (std.c.pipe(fds) != 0) {
        fds.* = .{ -1, -1 };
        return false;
    }
    for (fds) |fd| {
        if (!setNonblockFd(fd) or !setCloexecFd(fd)) {
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
            fds.* = .{ -1, -1 };
            return false;
        }
    }
    return true;
}

/// Self-pipe backed SIGINT/SIGTERM/SIGHUP (+ SIGWINCH) dispatcher.
/// Async signal handlers only update atomics and write one byte to a nonblocking self-pipe.
/// @implements(TRM-CLI-001.I2#a1fe7bf3)
pub const SignalGuard = struct {
    pipe_fds: [2]c_int = .{ -1, -1 },
    old_actions: [signal_watched_sigs.len]std.posix.Sigaction = undefined,
    installed_count: usize = 0,

    pub fn init() SignalError!SignalGuard {
        if (signal_pipe_write_fd.load(.seq_cst) != -1) return error.SignalPipeFailed;
        var fds: [2]c_int = undefined;
        if (!createNonblockPipe(&fds)) return error.SignalPipeFailed;

        signal_pending_num.store(0, .seq_cst);
        signal_resize_flag.store(false, .seq_cst);
        signal_pipe_write_fd.store(fds[1], .seq_cst);
        errdefer {
            signal_pipe_write_fd.store(-1, .seq_cst);
            signal_pending_num.store(0, .seq_cst);
            signal_resize_flag.store(false, .seq_cst);
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
        }

        var act = std.mem.zeroes(std.posix.Sigaction);
        act.handler = .{ .handler = posixSignalHandler };
        act.mask = std.posix.sigemptyset();
        act.flags = 0;

        var old_actions: [signal_watched_sigs.len]std.posix.Sigaction = undefined;
        var installed: usize = 0;
        errdefer {
            for (0..installed) |i| {
                _ = std.c.sigaction(signal_watched_sigs[i], &old_actions[i], null);
            }
        }
        for (signal_watched_sigs, 0..) |sig, i| {
            if (std.c.sigaction(sig, &act, &old_actions[i]) != 0) return error.SignalInstallFailed;
            installed = i + 1;
        }

        return .{
            .pipe_fds = fds,
            .old_actions = old_actions,
            .installed_count = installed,
        };
    }

    pub fn deinit(self: *SignalGuard) void {
        if (self.pipe_fds[0] < 0 and self.pipe_fds[1] < 0) return;
        for (0..self.installed_count) |i| {
            _ = std.c.sigaction(signal_watched_sigs[i], &self.old_actions[i], null);
        }
        signal_pipe_write_fd.store(-1, .seq_cst);
        signal_pending_num.store(0, .seq_cst);
        signal_resize_flag.store(false, .seq_cst);
        if (self.pipe_fds[0] >= 0) _ = std.c.close(self.pipe_fds[0]);
        if (self.pipe_fds[1] >= 0) _ = std.c.close(self.pipe_fds[1]);
        self.pipe_fds = .{ -1, -1 };
        self.installed_count = 0;
    }

    pub fn readFd(self: *const SignalGuard) c_int {
        return self.pipe_fds[0];
    }

    pub fn pendingSignal(self: *SignalGuard) ?std.posix.SIG {
        if (self.pipe_fds[0] >= 0) {
            var drain: [64]u8 = undefined;
            while (true) {
                const rc = std.c.read(self.pipe_fds[0], &drain, drain.len);
                if (rc > 0) continue;
                if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
                break;
            }
        }
        const num = signal_pending_num.swap(0, .seq_cst);
        if (num == 0) return null;
        const tag: std.meta.Tag(std.posix.SIG) = @intCast(num);
        return @fromBackingInt(@intCast(tag));
    }

    pub fn takeResizePending(self: *SignalGuard) bool {
        _ = self;
        return signal_resize_flag.swap(false, .seq_cst);
    }
};

/// Signature of the host config loader seam (defaults to `config.load`).
pub const ConfigLoader = *const fn (
    io: std.Io,
    allocator: std.mem.Allocator,
    env: config.config.Env,
) config.config.Error!config.HostConfig;

/// Request passed to an interactive session runner implementation (`tui.session`).
pub const SessionRequest = struct {
    io: std.Io,
    streams: Streams,
    command: RunCommand,
    plan: *const LaunchPlan,
    host_config: *const config.HostConfig,
    workdir_basename: []const u8,
    vm_shell: []const u8,
    backend: sandbox.backend.SbxBackend,
    spawner: manager.Spawner,
    env_map: ?*std.process.Environ.Map = null,
    loop_budget: ?usize = null,
    poll_timeout_ms: i32 = 20,
    policy_syncer: ?PolicySyncer = null,
    fresh_sandbox: bool = false,
    local_path: []const u8 = "",
};

/// Runtime vtable hook allowing the composition root to inject the full TUI session.
pub const SessionRunner = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    pub const VTable = struct {
        run: *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, request: SessionRequest) u8,
    };
};

/// Outcome returned by the interactive startup template selection dialog.
pub const TemplatePickerOutcome = enum {
    selected,
    cancelled,
};

/// Typed error set for the startup template picker port.
pub const TemplatePickerError = error{
    OutOfMemory,
    Failed,
};

/// Inputs passed to the startup template picker after CLI folders are validated.
pub const TemplatePickerRequest = struct {
    io: std.Io,
    streams: Streams,
    templates_dir: ?[]const u8 = null,
    home: []const u8 = "",
    agents: []const []const u8 = &.{},
    cli_agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8 = "",
    local_path: []const u8 = "./sbxenv.yaml",
    resolved_mounts: []const WorkspaceMount = &.{},
    env_map: ?*std.process.Environ.Map = null,
};

/// Runtime vtable seam allowing the composition root to inject the startup picker.
pub const TemplatePicker = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    /// Vtable entries implemented by the startup template picker adapter.
    pub const VTable = struct {
        pick: *const fn (
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            request: TemplatePickerRequest,
        ) TemplatePickerError!TemplatePickerOutcome,
    };

    /// Invoke the picker adapter with the given allocation scope and request.
    pub fn pick(
        self: TemplatePicker,
        allocator: std.mem.Allocator,
        request: TemplatePickerRequest,
    ) TemplatePickerError!TemplatePickerOutcome {
        return self.vtable.pick(self.ctx, allocator, request);
    }
};

/// Inputs passed to the standalone `perithek edit [path]` editor adapter.
pub const EditRequest = struct {
    io: std.Io,
    streams: Streams = .{},
    target_path: []const u8 = "./sbxenv.yaml",
    templates_dir: ?[]const u8 = null,
    home: []const u8 = "",
    agents: []const []const u8 = &.{},
    cli_agent: ?[]const u8 = null,
    cli_name: ?[]const u8 = null,
    workdir_basename: []const u8 = "",
    env_map: ?*std.process.Environ.Map = null,
    backend: ?sandbox.backend.SbxBackend = null,
};

/// Outcome of the standalone editor adapter (`exit` code or launch `run`).
pub const EditOutcome = union(enum) {
    exit: u8,
    run,
};

/// Runtime vtable seam injecting the WYSIWYG editor (`TRM-CLI-004`).
pub const EnvEditor = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable = &VTable{},

    pub const VTable = struct {
        run: *const fn (
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            request: EditRequest,
        ) EditOutcome = unavailable,
    };

    fn unavailable(_: ?*anyopaque, _: std.mem.Allocator, _: EditRequest) EditOutcome {
        return .{ .exit = 1 };
    }
};

/// Inputs passed to the fresh-sandbox declarative policy sync hook (`FLD-POL-001`).
pub const PolicySyncRequest = struct {
    io: std.Io,
    backend: sandbox.backend.SbxBackend,
    sandbox_name: []const u8,
    local_path: []const u8,
    templates_dir: ?[]const u8 = null,
};

/// Runtime vtable seam syncing `.perithek.yaml` policies on fresh sandbox creation.
pub const PolicySyncer = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable = &VTable{},

    pub const VTable = struct {
        sync: *const fn (
            ctx: ?*anyopaque,
            allocator: std.mem.Allocator,
            request: PolicySyncRequest,
        ) void = noop,
    };

    fn noop(_: ?*anyopaque, _: std.mem.Allocator, _: PolicySyncRequest) void {}
};

/// Runtime dependencies and I/O configuration for `runCli`.
pub const RunContext = struct {
    io: std.Io,
    streams: Streams = .{},
    env: config.config.Env = .{},
    version: []const u8 = "0.1.0-dev",
    base_dir: std.Io.Dir = .cwd(),
    local_path: []const u8 = "./sbxenv.yaml",
    temp_dir: ?[]const u8 = null,
    env_store: ?EnvStore = null,
    backend: ?sandbox.backend.SbxBackend = null,
    config_loader: ?ConfigLoader = null,
    spawner: manager.Spawner = .{},
    env_map: ?*std.process.Environ.Map = null,
    workdir_basename_override: ?[]const u8 = null,
    loop_budget: ?usize = null,
    poll_timeout_ms: i32 = 20,
    session_runner: ?SessionRunner = null,
    template_picker: ?TemplatePicker = null,
    env_editor: ?EnvEditor = null,
    policy_syncer: ?PolicySyncer = null,
    upgrade_fetcher: ?upgrade.Fetcher = null,
    upgrade_exe_path: ?[]const u8 = null,
    upgrade_hooks: upgrade.Hooks = .{},
};

pub const FdOutput = struct {
    stdout_fd: c_int = -1,
    stderr_fd: c_int = -1,

    fn output(self: *FdOutput) upgrade.Output {
        return .{
            .ctx = self,
            .write_out = writeOut,
            .write_err = writeErr,
        };
    }

    fn writeOut(ctx: *anyopaque, bytes: []const u8) void {
        const self: *FdOutput = @ptrCast(@alignCast(ctx));
        writeFdBestEffort(self.stdout_fd, bytes);
    }

    fn writeErr(ctx: *anyopaque, bytes: []const u8) void {
        const self: *FdOutput = @ptrCast(@alignCast(ctx));
        writeFdBestEffort(self.stderr_fd, bytes);
    }
};

pub const TermDims = struct { rows: u16, cols: u16 };

pub fn queryTermSize(fd: c_int, fallback_rows: u16, fallback_cols: u16) TermDims {
    var ws: std.posix.winsize = undefined;
    const ReqType = switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => c_ulong,
        else => c_int,
    };
    const req: ReqType = @intCast(std.c.T.IOCGWINSZ);
    if (std.c.ioctl(fd, req, &ws) == 0 and ws.row > 0 and ws.col > 0) {
        return .{ .rows = ws.row, .cols = ws.col };
    }
    return .{ .rows = fallback_rows, .cols = fallback_cols };
}

/// @implements(TRM-CLI-001.I2#a1fe7bf3)
/// @implements(TRM-CLI-001.I3#31d38aa2)
/// @implements(TRM-CLI-001.S1#38793af6)
pub fn runAgentSession(
    allocator: std.mem.Allocator,
    ctx: RunContext,
    command: RunCommand,
    plan: *LaunchPlan,
    workdir_basename: []const u8,
    vm_shell: []const u8,
    fresh_sandbox: bool,
    templates_dir: ?[]const u8,
) u8 {
    var session = TerminalSession.init(ctx.streams);
    const title_label = std.fmt.allocPrint(allocator, "perithek · {s}", .{plan.resolved_name.slice()}) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: out of memory preparing window title\n");
        return 1;
    };
    defer allocator.free(title_label);

    // Teardown order (LIFO execution): vx -> manager -> session -> sig_guard.
    var sig_guard = SignalGuard.init() catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to install signal handlers\n");
        return 1;
    };
    defer sig_guard.deinit();

    session.enter(allocator, title_label) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to enter host terminal session\n");
        return 1;
    };
    defer session.deinit();

    const dims = queryTermSize(ctx.streams.stdin_fd, 24, 80);
    var mgr = manager.Manager.init(allocator, .{
        .context = plan.managerContext(command, workdir_basename, vm_shell),
        .rows = dims.rows,
        .cols = dims.cols,
        .spawner = ctx.spawner,
        .hooks = .{ .host_terminal = session.hostTerminal() },
        .stderr_fd = ctx.streams.stderr_fd,
    });
    defer mgr.deinit();

    mgr.startup() catch {
        // Manager.startup already wrote a concise stderr error and invoked restore hook;
        // session.deinit + manager.deinit finish title and handle cleanup.
        return 1;
    };
    if (fresh_sandbox) {
        if (ctx.policy_syncer) |syncer| {
            var cli_sbx = sandbox.cli_adapter.CliSbxBackend.init(ctx.io, .{});
            const backend = ctx.backend orelse cli_sbx.asBackend();
            syncer.vtable.sync(syncer.ctx, allocator, .{
                .io = ctx.io,
                .backend = backend,
                .sandbox_name = plan.resolved_name.slice(),
                .local_path = ctx.local_path,
                .templates_dir = templates_dir,
            });
        }
    }

    var fallback_env_map = std.process.Environ.Map.init(allocator);
    defer fallback_env_map.deinit();
    const env_map_ptr = ctx.env_map orelse &fallback_env_map;

    var vx = vaxis.Vaxis.init(ctx.io, allocator, env_map_ptr, .{}) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to initialize terminal renderer\n");
        return 1;
    };
    vx.state.alt_screen = true;

    var vx_scratch = std.Io.Writer.Allocating.init(allocator);
    var frame_aw = std.Io.Writer.Allocating.init(allocator);
    defer {
        vx.deinit(allocator, &vx_scratch.writer);
        frame_aw.deinit();
        vx_scratch.deinit();
    }

    var vp = viewport.Viewport.init(allocator, dims.cols, dims.rows) catch {
        writeDiag(ctx.streams.stderr_fd, "perithek: failed to initialize viewport\n");
        return 1;
    };
    defer vp.deinit();

    vx.resize(allocator, &frame_aw.writer, .{
        .rows = dims.rows,
        .cols = dims.cols,
        .x_pixel = 0,
        .y_pixel = 0,
    }) catch return 1;
    writeFdBestEffort(ctx.streams.stdout_fd, frame_aw.written());
    frame_aw.writer.end = 0;

    var iterations: usize = 0;
    while (true) {
        if (ctx.loop_budget) |budget| {
            if (iterations >= budget) return 1;
        }
        iterations += 1;

        var fds = [_]std.posix.pollfd{
            .{ .fd = ctx.streams.stdin_fd, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = sig_guard.readFd(), .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = std.posix.poll(&fds, ctx.poll_timeout_ms) catch return 1;

        if (sig_guard.pendingSignal()) |sig| {
            const info = mgr.handleSignal(sig);
            return info.exitCode();
        }

        if (sig_guard.takeResizePending()) {
            const new_dims = queryTermSize(ctx.streams.stdin_fd, mgr.options.rows, mgr.options.cols);
            mgr.resize(new_dims.rows, new_dims.cols) catch return 1;
            vp.resize(new_dims.cols, new_dims.rows) catch return 1;
            vx.resize(allocator, &frame_aw.writer, .{
                .rows = new_dims.rows,
                .cols = new_dims.cols,
                .x_pixel = 0,
                .y_pixel = 0,
            }) catch return 1;
            writeFdBestEffort(ctx.streams.stdout_fd, frame_aw.written());
            frame_aw.writer.end = 0;
        }

        if ((fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR)) != 0) {
            var in_buf: [4096]u8 = undefined;
            const rc = std.c.read(ctx.streams.stdin_fd, &in_buf, in_buf.len);
            if (rc > 0) {
                mgr.sendInput(in_buf[0..@intCast(rc)]) catch |err| switch (err) {
                    error.NoActivePty, error.NotRunning, error.AlreadyClosed, error.WriteFailed => {},
                    else => return 1,
                };
            } else if (rc == 0) {
                return 0;
            } else {
                const e = std.posix.errno(rc);
                if (e != .INTR and e != .AGAIN) return 1;
            }
        }

        if (mgr.tick()) |ev| {
            switch (ev) {
                .agent_exited => |info| return info.exitCode(),
                .vm_exited, .vm_failed, .vm_fallback_started => {},
            }
        }

        if (mgr.activeVt()) |state| {
            const layout_rows = vp.layout.rows;
            const win = if (vp.layout.paused) vx.window() else vx.window().child(.{ .height = layout_rows });
            vp.drawIntoWindow(win, state) catch return 1;
            vx.render(&frame_aw.writer) catch return 1;
            const bytes = frame_aw.written();
            if (bytes.len > 0) {
                writeFdAll(ctx.streams.stdout_fd, bytes) catch return 1;
            }
            frame_aw.writer.end = 0;
        }
    }
}

/// Runs perithek CLI for full `argv` (including `argv[0]`) and returns the exit
/// code. Non-interactive subcommands dispatch before host config or local
/// sbxenv load; `init` with wrappers reads only host config agents. Never
/// terminates the process directly.
/// @implements(TRM-CLI-001#a74776e1)
/// @implements(TRM-CLI-001.I1#6a3c97dd)
/// @implements(TRM-CLI-001.I7#202fadd4)
/// @implements(TRM-CLI-001.E1#ec1c2f04)
/// @implements(TRM-CLI-001.E2#9cf8712b)
/// @implements(TRM-CLI-001.E3#933c7621)
/// @implements(TRM-CLI-001.E4#0cd5fed0)
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
pub fn runCli(allocator: std.mem.Allocator, ctx: RunContext, argv: []const []const u8) u8 {
    const args: []const []const u8 = if (argv.len > 0) argv[1..] else &.{};
    var parsed = parse(allocator, args) catch |err| {
        const text: []const u8 = switch (err) {
            error.MissingShell, error.InvalidShell, error.UnsupportedShellFlag, error.ExtraShellArg => shell_init.usage_text,
            error.UpgradeUsage => upgrade.usage_text,
            else => usage_text,
        };
        writeFdBestEffort(ctx.streams.stderr_fd, text);
        return 2;
    };
    defer parsed.deinit(allocator);

    switch (parsed.command) {
        .help => {
            writeFdBestEffort(ctx.streams.stdout_fd, help_text);
            return 0;
        },
        .version => {
            writeFdBestEffort(ctx.streams.stdout_fd, "perithek ");
            writeFdBestEffort(ctx.streams.stdout_fd, ctx.version);
            writeFdBestEffort(ctx.streams.stdout_fd, "\n");
            return 0;
        },
        .edit => |edit_cmd| {
            if (ctx.streams.stdin_fd < 0 or ctx.streams.stdout_fd < 0 or
                std.c.isatty(ctx.streams.stdin_fd) != 1 or std.c.isatty(ctx.streams.stdout_fd) != 1)
            {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: edit requires a TTY on both stdin and stdout\n");
                return 1;
            }
            var target_dir: ?std.Io.Dir = null;
            defer if (target_dir) |*d| d.close(ctx.io);
            var target_owned: ?[]u8 = null;
            defer if (target_owned) |owned| allocator.free(owned);
            var resolved_target: []const u8 = edit_cmd.path;
            if (ctx.base_dir.statFile(ctx.io, edit_cmd.path, .{})) |stat| {
                if (stat.kind == .directory) {
                    const trimmed = std.mem.trimEnd(u8, edit_cmd.path, "/");
                    const joined = if (trimmed.len == 0)
                        std.fmt.allocPrint(allocator, "/sbxenv.yaml", .{}) catch {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory resolving edit path\n");
                            return 1;
                        }
                    else
                        std.fmt.allocPrint(allocator, "{s}/sbxenv.yaml", .{trimmed}) catch {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory resolving edit path\n");
                            return 1;
                        };
                    target_owned = joined;
                    resolved_target = joined;
                }
            } else |_| {}

            const loader: ConfigLoader = ctx.config_loader orelse config.config.load;
            var cfg = loader(ctx.io, allocator, ctx.env) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to load host config: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer cfg.deinit(allocator);
            var target_parent_buf: [std.fs.max_path_bytes]u8 = undefined;
            var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
            const workdir_basename: []const u8 = if (ctx.workdir_basename_override) |override| override else blk: {
                if (std.fs.path.dirname(resolved_target)) |dir| {
                    if (dir.len > 0) {
                        const parent_len = if (std.fs.path.isAbsolute(dir))
                            std.Io.Dir.realPathFileAbsolute(ctx.io, dir, &target_parent_buf) catch 0
                        else
                            ctx.base_dir.realPathFile(ctx.io, dir, &target_parent_buf) catch 0;
                        if (parent_len > 0) {
                            break :blk std.fs.path.basename(target_parent_buf[0..parent_len]);
                        }
                    }
                }
                const cwd_n = ctx.base_dir.realPath(ctx.io, &cwd_buf) catch {
                    writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to resolve working directory\n");
                    return 1;
                };
                break :blk std.fs.path.basename(cwd_buf[0..cwd_n]);
            };
            const editor = ctx.env_editor orelse {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: editor is not available\n");
                return 1;
            };
            const outcome = editor.vtable.run(editor.ctx, allocator, .{
                .io = ctx.io,
                .streams = ctx.streams,
                .target_path = resolved_target,
                .templates_dir = cfg.templates_dir,
                .home = ctx.env.home,
                .agents = cfg.agents,
                .workdir_basename = workdir_basename,
                .env_map = ctx.env_map,
                .backend = ctx.backend,
            });
            switch (outcome) {
                .exit => |code| return code,
                .run => {
                    var run_ctx = ctx;
                    run_ctx.local_path = resolved_target;
                    run_ctx.workdir_basename_override = workdir_basename;
                    if (std.fs.path.dirname(resolved_target)) |dir| {
                        if (dir.len > 0) {
                            const opened: ?std.Io.Dir = if (std.fs.path.isAbsolute(dir))
                                std.Io.Dir.openDirAbsolute(ctx.io, dir, .{}) catch null
                            else
                                ctx.base_dir.openDir(ctx.io, dir, .{}) catch null;
                            if (opened) |d| {
                                target_dir = d;
                                run_ctx.base_dir = d;
                            }
                        }
                    }
                    const run_argv = [_][]const u8{ "perithek", "run" };
                    return runCli(allocator, run_ctx, &run_argv);
                },
            }
        },
        .init => |ic| {
            if (!ic.wrappers) {
                writeFdBestEffort(ctx.streams.stdout_fd, shell_init.completionScript(ic.shell));
                return 0;
            }
            const loader: ConfigLoader = ctx.config_loader orelse config.config.load;
            var cfg = loader(ctx.io, allocator, ctx.env) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to load host config: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer cfg.deinit(allocator);
            const script = shell_init.initScriptAlloc(allocator, ic.shell, true, cfg.agents) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to generate shell init script: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer allocator.free(script);
            writeFdBestEffort(ctx.streams.stdout_fd, script);
            return 0;
        },
        .completion => |shell| {
            writeFdBestEffort(ctx.streams.stdout_fd, shell_init.completionScript(shell));
            return 0;
        },
        .upgrade => |upgrade_options| {
            const exe_owned: ?[:0]u8 = if (ctx.upgrade_exe_path == null)
                std.process.executablePathAlloc(ctx.io, allocator) catch {
                    writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to determine current executable path\n");
                    return 1;
                }
            else
                null;
            defer if (exe_owned) |path| allocator.free(path);
            const exe_path: []const u8 = ctx.upgrade_exe_path orelse exe_owned.?;
            var local_http = upgrade.PureHttpFetcher.init(ctx.io);
            const fetcher = ctx.upgrade_fetcher orelse local_http.fetcher();
            var fd_output = FdOutput{
                .stdout_fd = ctx.streams.stdout_fd,
                .stderr_fd = ctx.streams.stderr_fd,
            };
            return upgrade.execute(.{
                .io = ctx.io,
                .allocator = allocator,
                .fetcher = fetcher,
                .options = upgrade_options,
                .current_version = ctx.version,
                .exe_path = exe_path,
                .hooks = ctx.upgrade_hooks,
                .output = fd_output.output(),
            });
        },
        .run => |command| {
            if (ctx.streams.stdin_fd < 0 or ctx.streams.stdout_fd < 0 or
                std.c.isatty(ctx.streams.stdin_fd) != 1 or std.c.isatty(ctx.streams.stdout_fd) != 1)
            {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: interactive agent launch requires a TTY on both stdin and stdout\n");
                return 1;
            }

            const loader: ConfigLoader = ctx.config_loader orelse config.config.load;
            var cfg = loader(ctx.io, allocator, ctx.env) catch |err| {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to load host config: ");
                writeFdBestEffort(ctx.streams.stderr_fd, @errorName(err));
                writeFdBestEffort(ctx.streams.stderr_fd, "\n");
                return 1;
            };
            defer cfg.deinit(allocator);

            var cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
            const cwd_n = ctx.base_dir.realPath(ctx.io, &cwd_buf) catch {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to resolve working directory\n");
                return 1;
            };
            const cwd_real = cwd_buf[0..cwd_n];
            const workdir_basename = ctx.workdir_basename_override orelse std.fs.path.basename(cwd_real);

            var cli_sbx = sandbox.cli_adapter.CliSbxBackend.init(ctx.io, .{});
            const backend = ctx.backend orelse cli_sbx.asBackend();
            const store = ctx.env_store orelse defaultEnvStore();

            const temp_dir = resolveOverlayTempDir(ctx.temp_dir, ctx.env_map);

            // Startup template selection: skipped whenever local sbxenv.yaml exists.
            var preflight_snapshot = store.readMerged(ctx.io, allocator, ctx.local_path, cfg.templates_dir) catch {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to read local/merged sbxenv.yaml configuration\n");
                return 1;
            };
            defer preflight_snapshot.deinit(allocator);
            if (!preflight_snapshot.local_exists) {
                if (ctx.template_picker) |picker| {
                    const specs_buf = allocator.alloc(FolderSpec, command.folders.len) catch {
                        writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory preparing folder arguments\n");
                        return 1;
                    };
                    defer if (specs_buf.len > 0) allocator.free(specs_buf);
                    for (command.folders, 0..) |raw_folder, i| {
                        specs_buf[i] = parseFolderSpec(raw_folder) catch {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: invalid folder mount syntax or SEC-INP-001 validation failed\n");
                            return 1;
                        };
                    }
                    var preflight_mounts = resolveFolderMounts(
                        allocator,
                        ctx.io,
                        ctx.base_dir,
                        specs_buf,
                        cwd_real,
                        preflight_snapshot.primary_workspace,
                    ) catch |err| switch (err) {
                        error.OutOfMemory => {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory resolving folders\n");
                            return 1;
                        },
                        else => {
                            writeFolderResolutionDiag(ctx.streams.stderr_fd, ctx.io, ctx.base_dir, specs_buf);
                            return 1;
                        },
                    };
                    defer preflight_mounts.deinit(allocator);
                    const outcome = picker.vtable.pick(picker.ctx, allocator, .{
                        .io = ctx.io,
                        .streams = ctx.streams,
                        .templates_dir = cfg.templates_dir,
                        .home = ctx.env.home,
                        .agents = cfg.agents,
                        .cli_agent = command.agent,
                        .cli_name = command.cli_name,
                        .workdir_basename = workdir_basename,
                        .local_path = ctx.local_path,
                        .resolved_mounts = preflight_mounts.mounts,
                        .env_map = ctx.env_map,
                    }) catch |err| switch (err) {
                        error.OutOfMemory => {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: out of memory during template selection\n");
                            return 1;
                        },
                        error.Failed => {
                            writeFdBestEffort(ctx.streams.stderr_fd, "perithek: startup template selection failed\n");
                            return 1;
                        },
                    };
                    if (outcome == .cancelled) return 0;
                    var reloaded = store.readMerged(ctx.io, allocator, ctx.local_path, cfg.templates_dir) catch {
                        writeFdBestEffort(ctx.streams.stderr_fd, "perithek: failed to read selected local/merged sbxenv.yaml configuration\n");
                        return 1;
                    };
                    defer reloaded.deinit(allocator);
                    if (!reloaded.local_exists) {
                        writeFdBestEffort(ctx.streams.stderr_fd, "perithek: template selection did not create local sbxenv.yaml\n");
                        return 1;
                    }
                }
            }

            var plan = prepareEnvironment(allocator, .{
                .io = ctx.io,
                .base_dir = ctx.base_dir,
                .local_path = ctx.local_path,
                .command = command,
                .workdir_basename = workdir_basename,
                .templates_dir = cfg.templates_dir,
                .temp_dir = temp_dir,
                .store = store,
                .backend = backend,
                .stderr_fd = ctx.streams.stderr_fd,
            }) catch {
                writeFdBestEffort(ctx.streams.stderr_fd, "perithek: environment preparation aborted\n");
                return 1;
            };
            defer plan.deinit(allocator);

            var fresh_sandbox = false;
            if (ctx.policy_syncer != null) {
                switch (backend.listSandboxes(allocator)) {
                    .ok => |items| {
                        defer sandbox.backend.freeItems(sandbox.backend.SandboxInfo, allocator, items);
                        var present = false;
                        for (items) |info| {
                            if (std.mem.eql(u8, info.name, plan.resolved_name.slice())) {
                                present = true;
                                break;
                            }
                        }
                        fresh_sandbox = !present;
                    },
                    .err => |be_val| {
                        var be = be_val;
                        be.deinit(allocator);
                    },
                }
            }

            if (ctx.session_runner) |runner| {
                return runner.vtable.run(runner.ctx, allocator, .{
                    .io = ctx.io,
                    .streams = ctx.streams,
                    .command = command,
                    .plan = &plan,
                    .host_config = &cfg,
                    .workdir_basename = workdir_basename,
                    .vm_shell = cfg.vm_shell,
                    .backend = backend,
                    .spawner = ctx.spawner,
                    .env_map = ctx.env_map,
                    .loop_budget = ctx.loop_budget,
                    .poll_timeout_ms = ctx.poll_timeout_ms,
                    .policy_syncer = ctx.policy_syncer,
                    .fresh_sandbox = fresh_sandbox,
                    .local_path = ctx.local_path,
                });
            }
            return runAgentSession(allocator, ctx, command, &plan, workdir_basename, cfg.vm_shell, fresh_sandbox, cfg.templates_dir);
        },
    }
}

/// Optional production adapters injected by the composition root at process entry.
pub const InitHooks = struct {
    env_store: ?EnvStore = null,
    template_picker: ?TemplatePicker = null,
    session_runner: ?SessionRunner = null,
    env_editor: ?EnvEditor = null,
    policy_syncer: ?PolicySyncer = null,
};

/// Process entry adapter used by `src/main.zig` with full runtime hooks.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
/// @implements(FLD-TPL-001.I1#80896148)
pub fn runFromInitWithHooks(init: std.process.Init, version: []const u8, hooks: InitHooks) u8 {
    const arena = init.arena.allocator();
    const raw_args = std.process.Args.toSlice(init.minimal.args, arena) catch return 1;
    const args = arena.alloc([]const u8, raw_args.len) catch return 1;
    for (raw_args, 0..) |arg, i| args[i] = arg;
    return runCli(init.gpa, .{
        .io = init.io,
        .env = .{
            .xdg_config_home = init.environ_map.get("XDG_CONFIG_HOME") orelse "",
            .home = init.environ_map.get("HOME") orelse "",
        },
        .version = version,
        .env_map = init.environ_map,
        .env_store = hooks.env_store,
        .template_picker = hooks.template_picker,
        .session_runner = hooks.session_runner,
        .env_editor = hooks.env_editor,
        .policy_syncer = hooks.policy_syncer,
    }, args);
}

/// Process entry adapter used by `src/main.zig` with an optional TUI session runner hook.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
pub fn runFromInitWithRunner(init: std.process.Init, version: []const u8, session_runner: ?SessionRunner) u8 {
    return runFromInitWithHooks(init, version, .{ .session_runner = session_runner });
}

/// Process entry adapter used by `src/main.zig`.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
pub fn runFromInit(init: std.process.Init, version: []const u8) u8 {
    return runFromInitWithHooks(init, version, .{});
}
