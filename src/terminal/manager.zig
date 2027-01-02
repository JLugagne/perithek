const std = @import("std");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const pty = @import("pty.zig");
const vt = @import("vt.zig");
const viewport = @import("viewport.zig");

pub const wheel_scroll_lines: isize = 3;

pub const MouseResult = enum { ignored, forwarded, scrolled };
pub const ScrollKey = enum { page_up, page_down };

pub const PtyKind = enum { agent, vm, split_vm };
pub const Focus = enum { agent, vm, split, menu, dialog };
pub const NotificationLevel = enum { info, warning, @"error" };

pub const max_notifications = 16;
pub const max_notification_len = 512;

pub const Error = pty.Error || error{
    AgentNotRunning,
    VmNotRunning,
    NoActivePty,
    AgentAlreadyRunning,
    InvalidSandboxName,
    InvalidEnvPath,
    InvalidVmShell,
    InvalidArgument,
    InvalidOverlayFocus,
};

pub const Notification = struct {
    level: NotificationLevel = .info,
    len: usize = 0,
    buf: [max_notification_len]u8 = @splat(0),

    pub fn message(self: *const Notification) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const Context = struct {
    env_paths: []const []const u8,
    cli_name: ?[]const u8 = null,
    sbxenv_name: ?[]const u8 = null,
    agent: []const u8 = "claude",
    workdir_basename: []const u8 = "project",
    agent_args: []const []const u8 = &.{},
    vm_shell: []const u8 = "bash",
    sbx_program: []const u8 = "sbx",
};

pub const OwnedArgv = struct {
    allocator: std.mem.Allocator,
    items: [][]const u8 = &.{},

    pub fn deinit(self: *OwnedArgv) void {
        for (self.items) |item| self.allocator.free(item);
        if (self.items.len > 0) self.allocator.free(self.items);
        self.* = undefined;
    }

    pub fn slice(self: *const OwnedArgv) []const []const u8 {
        return self.items;
    }
};

pub const SpawnRequest = struct {
    kind: PtyKind,
    argv: []const []const u8,
    rows: u16,
    cols: u16,
    agent_generation: u64 = 0,
};

pub const Spawner = struct {
    ctx: ?*anyopaque = null,
    spawnFn: ?*const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, request: SpawnRequest) Error!*pty.PtyHandle = null,
};

pub const HostTerminal = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    pub const VTable = struct {
        restore: *const fn (ctx: ?*anyopaque) void,
        restoreTitle: *const fn (ctx: ?*anyopaque) void,
    };
};

pub const Hooks = struct {
    event_worker_ctx: ?*anyopaque = null,
    stop_event_worker: ?*const fn (ctx: ?*anyopaque) void = null,
    host_terminal: ?HostTerminal = null,
};

pub const Options = struct {
    context: Context,
    rows: u16 = 24,
    cols: u16 = 80,
    spawner: Spawner = .{},
    hooks: Hooks = .{},
    stderr_fd: ?c_int = 2,
    split_position: config.SplitPosition = .bottom,
    split_size_percent: u8 = 35,
};

pub const Event = union(enum) {
    agent_exited: pty.ExitInfo,
    vm_exited: pty.ExitInfo,
    vm_fallback_started,
    vm_failed: pty.ExitInfo,
};

/// Lifecycle result for the docked split console PTY, kept separate from the
/// floating VM `Event` union so downstream TUI switches remain exhaustive.
pub const SplitEvent = union(enum) {
    split_vm_exited: pty.ExitInfo,
    split_vm_fallback_started,
    split_vm_failed: pty.ExitInfo,
};

/// Owns the primary agent PTY and lazy VM console PTY for one environment.
/// @implements(TRM-PTY-001#176970bc)
/// @implements(TRM-PTY-002#d71eab37)
/// @implements(TRM-RND-002#8d12918f)
pub const Manager = struct {
    allocator: std.mem.Allocator,
    options: Options,
    agent: ?*pty.PtyHandle = null,
    vm: ?*pty.PtyHandle = null,
    split_vm: ?*pty.PtyHandle = null,
    split_visible: bool = false,
    pending_split_events: std.ArrayList(SplitEvent) = .empty,
    focus: Focus = .agent,
    overlay_return: Focus = .agent,
    vm_return_to: Focus = .agent,
    agent_generation: u64 = 0,
    agent_has_output: bool = false,
    vm_has_output: bool = false,
    vm_fallback_active: bool = false,
    vm_input_received: bool = false,
    split_vm_has_output: bool = false,
    split_vm_fallback_active: bool = false,
    split_vm_input_received: bool = false,
    notifications: [max_notifications]Notification = @splat(Notification{}),
    notification_count: usize = 0,
    event_worker_stopped: bool = false,
    host_terminal_restored: bool = false,

    pub fn init(allocator: std.mem.Allocator, options: Options) Manager {
        return .{ .allocator = allocator, .options = options };
    }

    pub fn deinit(self: *Manager) void {
        if (self.agent) |handle| {
            handle.deinit();
            self.agent = null;
        }
        if (self.vm) |handle| {
            handle.deinit();
            self.vm = null;
        }
        if (self.split_vm) |handle| {
            handle.deinit();
            self.split_vm = null;
        }
        self.pending_split_events.deinit(self.allocator);
    }

    /// @implements(TRM-PTY-001.E1#f52d77de)
    pub fn startup(self: *Manager) Error!void {
        self.startAgent() catch |err| {
            self.restoreHostTerminal(false);
            self.pushNotification(.@"error", startupErrorMessage(err));
            self.writeStderr(startupErrorMessage(err));
            return err;
        };
    }

    /// @implements(TRM-PTY-001.I1#b33c773e)
    pub fn startAgent(self: *Manager) Error!void {
        if (self.agent != null) return error.AgentAlreadyRunning;
        try self.spawnAgentHandle();
    }

    /// @implements(TRM-PTY-001.S1#1b4efa8d)
    /// @implements(TRM-PTY-001.I4#60493f4d)
    pub fn replaceAgent(self: *Manager) Error!void {
        if (self.agent) |old| {
            _ = old.terminate();
            old.resetVt();
            old.deinit();
            self.agent = null;
        }
        self.agent_has_output = false;
        try self.spawnAgentHandle();
    }

    fn spawnAgentHandle(self: *Manager) Error!void {
        var argv = try buildAgentArgv(self.allocator, self.options.context);
        defer argv.deinit();
        const handle = try self.spawnPty(.agent, argv.slice());
        self.agent = handle;
        self.agent_has_output = false;
        self.focus = .agent;
        self.resizeAll() catch |err| {
            _ = handle.terminate();
            handle.deinit();
            self.agent = null;
            self.agent_has_output = false;
            return err;
        };
        self.agent_generation += 1;
    }

    /// Step 1 of hot recreation: close any open VM console PTY using the
    /// `ADR-0003` teardown order (self-pipe wake, SIGTERM/1500ms/SIGKILL,
    /// waitpid, thread join, close master fd).
    /// @implements(FLD-REC-001.I5#f6e28d80)
    /// @implements(TRM-PTY-002.I5#a76cc70d)
    pub fn closeVmForRecreation(self: *Manager) void {
        self.closeSplitVm();
        if (self.vm) |handle| {
            _ = handle.terminate();
            handle.resetVt();
            handle.deinit();
            self.vm = null;
        }
        self.vm_has_output = false;
        self.vm_fallback_active = false;
        self.vm_input_received = false;
        if (self.focus == .vm or self.focus == .split) self.focus = .agent;
        if (self.overlay_return == .vm or self.overlay_return == .split) self.overlay_return = .agent;
    }

    /// Close and reap the independent docked split console PTY, resetting its
    /// output/fallback state and returning focus to AGENT if needed.
    /// @implements(TRM-PTY-002.I5#a76cc70d)
    pub fn closeSplitVm(self: *Manager) void {
        if (self.split_vm) |handle| {
            _ = handle.terminate();
            handle.resetVt();
            handle.deinit();
            self.split_vm = null;
        }
        self.split_visible = false;
        self.split_vm_has_output = false;
        self.split_vm_fallback_active = false;
        self.split_vm_input_received = false;
        if (self.focus == .split) self.focus = .agent;
        if (self.overlay_return == .split) self.overlay_return = .agent;
        if (self.vm_return_to == .split) self.vm_return_to = .agent;
        self.pending_split_events.clearRetainingCapacity();
        self.resizeAll() catch |log_err| security.log.warn("failed to resize PTYs after closing split", log_err);
    }

    /// Step 2 of hot recreation: detach and reap the agent PTY in the same
    /// `ADR-0003` teardown order.
    /// @implements(FLD-REC-001.I5#f6e28d80)
    pub fn detachAndReapAgentForRecreation(self: *Manager) void {
        if (self.agent) |handle| {
            _ = handle.terminate();
            handle.resetVt();
            handle.deinit();
            self.agent = null;
        }
        self.agent_has_output = false;
    }

    /// Step 5 of hot recreation: launch a fresh agent PTY via `sbx env run`
    /// omitting `--force` and omitting initial CLI agent args (`-- <args...>`).
    /// @implements(FLD-REC-001.I6#38d831ed)
    /// @implements(FLD-REC-001.I7#d51cac22)
    pub fn relaunchAgentForRecreation(self: *Manager) Error!void {
        if (self.agent != null) return error.AgentAlreadyRunning;
        var argv = try buildRecreationAgentArgv(self.allocator, self.options.context);
        defer argv.deinit();
        self.closeVmForRecreation();
        const handle = try self.spawnPty(.agent, argv.slice());
        self.agent = handle;
        self.agent_has_output = false;
        self.vm_has_output = false;
        self.focus = .agent;
        self.overlay_return = .agent;
        self.vm_return_to = .agent;
        self.vm_fallback_active = false;
        self.vm_input_received = false;
        self.split_visible = false;
        self.pending_split_events.clearRetainingCapacity();
        self.split_vm_has_output = false;
        self.split_vm_fallback_active = false;
        self.split_vm_input_received = false;
        self.resizeAll() catch |err| {
            _ = handle.terminate();
            handle.deinit();
            self.agent = null;
            self.agent_has_output = false;
            return err;
        };
        self.agent_generation += 1;
    }

    /// @implements(TRM-PTY-002.I1#63da2e1e)
    /// @implements(TRM-PTY-002.S1#2b577b82)
    pub fn guestShortcut(self: *Manager) Error!void {
        if (self.vm == null) {
            self.vm_fallback_active = false;
            self.vm_input_received = false;
            try self.spawnVmHandle(self.options.context.vm_shell);
            if (self.focus == .menu or self.focus == .dialog) {
                self.overlay_return = .agent;
                return;
            }
            self.vm_return_to = if (self.focus == .split) .split else .agent;
            self.focus = .vm;
            return;
        }
        if (self.focus == .vm) {
            const target: Focus = if (self.vm_return_to == .split and self.isSplitVisible()) .split else .agent;
            self.focus = target;
        } else if (self.focus == .agent or self.focus == .split) {
            self.vm_return_to = self.focus;
            self.focus = .vm;
        } else {
            self.overlay_return = .agent;
        }
    }

    /// @implements(TRM-RND-002.I1#54c8d61e)
    fn spawnVmHandle(self: *Manager, shell: []const u8) Error!void {
        var argv = try buildVmArgv(self.allocator, self.options.context, shell);
        defer argv.deinit();
        const handle = try self.spawnPty(.vm, argv.slice());
        self.vm = handle;
        self.vm_has_output = false;
        self.resizeAll() catch |err| {
            _ = handle.terminate();
            handle.deinit();
            self.vm = null;
            self.vm_has_output = false;
            return err;
        };
    }

    /// Lazily spawn and focus the independent docked split console PTY.
    /// @implements(TRM-PTY-002.I1#63da2e1e)
    /// @implements(TRM-PTY-002.S1#2b577b82)
    pub fn openSplitVm(self: *Manager) Error!void {
        if (self.split_vm == null) {
            self.split_vm_fallback_active = false;
            self.split_vm_input_received = false;
            try self.spawnSplitVmHandle(self.options.context.vm_shell);
        } else if (!self.split_visible) {
            self.split_visible = true;
            self.resizeAll() catch |err| {
                self.split_visible = false;
                self.resizeAll() catch |log_err| security.log.warn("failed to restore PTY layout after split open failure", log_err);
                return err;
            };
        }
        if (self.focus == .menu or self.focus == .dialog) {
            self.overlay_return = .agent;
            return;
        }
        if (self.isSplitVisible()) self.focus = .split;
    }

    /// Toggle the docked split console between visible/focused SPLIT and hidden
    /// (focus returns to AGENT and agent resizes to full viewport) without
    /// killing its independent shell.
    /// @implements(TRM-PTY-002.I1#63da2e1e)
    /// @implements(TRM-PTY-002.S1#2b577b82)
    /// @implements(TRM-RND-001.I2#992eb584)
    pub fn toggleSplitVm(self: *Manager) Error!void {
        if (self.split_vm == null) {
            try self.openSplitVm();
            return;
        }
        if (self.focus == .menu or self.focus == .dialog) {
            self.overlay_return = .agent;
            return;
        }
        if (self.split_visible) {
            if (self.focus == .vm) {
                self.focus = .split;
                return;
            }
            self.split_visible = false;
            if (self.focus == .split) self.focus = .agent;
            if (self.vm_return_to == .split) self.vm_return_to = .agent;
            try self.resizeAll();
        } else {
            self.split_visible = true;
            self.focus = .split;
            self.resizeAll() catch |err| {
                self.split_visible = false;
                self.focus = .agent;
                self.resizeAll() catch |log_err| security.log.warn("failed to restore PTY layout after split toggle failure", log_err);
                return err;
            };
        }
    }

    /// @implements(TRM-RND-002.I2#fe9becee)
    fn spawnSplitVmHandle(self: *Manager, shell: []const u8) Error!void {
        var argv = try buildVmArgv(self.allocator, self.options.context, shell);
        defer argv.deinit();
        const handle = try self.spawnPty(.split_vm, argv.slice());
        self.split_vm = handle;
        self.split_visible = true;
        self.split_vm_has_output = false;
        self.resizeAll() catch |err| {
            _ = handle.terminate();
            handle.deinit();
            self.split_vm = null;
            self.split_visible = false;
            self.resizeAll() catch |log_err| security.log.warn("failed to restore PTY layout after split spawn failure", log_err);
            return err;
        };
    }

    pub fn sendInput(self: *Manager, bytes: []const u8) Error!void {
        switch (self.focus) {
            .agent => {
                const handle = self.agent orelse return error.NoActivePty;
                handle.snapScrollOnInput();
                try handle.write(bytes);
            },
            .vm => {
                const handle = self.vm orelse return error.NoActivePty;
                handle.snapScrollOnInput();
                try handle.write(bytes);
                self.vm_input_received = true;
            },
            .split => {
                const handle = self.split_vm orelse return error.NoActivePty;
                handle.snapScrollOnInput();
                try handle.write(bytes);
                self.split_vm_input_received = true;
            },
            .menu, .dialog => return error.NoActivePty,
        }
    }

    /// Forward a bracketed paste to the active AGENT, VM, or SPLIT PTY.
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn sendPaste(self: *Manager, bytes: []const u8) Error!void {
        const handle = self.activeHandle() orelse return error.NoActivePty;
        handle.snapScrollOnInput();
        try handle.writePaste(bytes);
        if (self.focus == .vm) self.vm_input_received = true;
        if (self.focus == .split) self.split_vm_input_received = true;
    }

    /// Route a viewport mouse event: VT mouse mode forwards to the active
    /// PTY, otherwise wheel events scroll local scrollback. The status bar
    /// row H - 1 is never forwarded; split-view clicks translate to the active
    /// pane's inner coordinates.
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn handleMouse(self: *Manager, event: vt.MouseEvent) Error!MouseResult {
        const handle = self.activeHandle() orelse return .ignored;
        if (self.options.rows == 0) return .ignored;
        const status_row = self.options.rows - 1;
        if (event.row >= status_row) return .ignored;

        var effective_event = event;
        switch (self.focus) {
            .vm => {
                effective_event = viewport.translateVmMouse(self.options.cols, self.options.rows, event) orelse return .ignored;
            },
            .split => {
                if (!self.isSplitVisible()) return .ignored;
                const hit = viewport.hitTestSplit(
                    self.options.cols,
                    self.options.rows,
                    self.options.split_position,
                    self.options.split_size_percent,
                    event,
                ) orelse return .ignored;
                if (hit.pane != .split) return .ignored;
                effective_event = hit.event;
            },
            .agent => {
                if (self.isSplitVisible()) {
                    const hit = viewport.hitTestSplit(
                        self.options.cols,
                        self.options.rows,
                        self.options.split_position,
                        self.options.split_size_percent,
                        event,
                    ) orelse return .ignored;
                    if (hit.pane != .agent) return .ignored;
                    effective_event = hit.event;
                }
            },
            .menu, .dialog => return .ignored,
        }

        if (handle.pointer().mouseReportingEnabled()) {
            const encoded = handle.pointer().encodeMouse(self.allocator, effective_event) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidArgument,
            };
            defer self.allocator.free(encoded);
            if (encoded.len == 0) return .ignored;
            try handle.write(encoded);
            return .forwarded;
        }

        switch (effective_event.button) {
            .wheel_up => {
                handle.pointer().scrollViewport(-wheel_scroll_lines);
                return .scrolled;
            },
            .wheel_down => {
                handle.pointer().scrollViewport(wheel_scroll_lines);
                return .scrolled;
            },
            else => return .ignored,
        }
    }

    /// Consume Shift+PageUp/PageDown for local scrollback when VT mouse mode
    /// is off in AGENT or VM focus.
    /// @implements(TRM-RND-001.I4#d56173be)
    pub fn handleScrollShortcut(self: *Manager, key: ScrollKey, shift: bool) bool {
        if (!shift) return false;
        const handle = self.activeHandle() orelse return false;
        if (handle.pointer().mouseReportingEnabled()) return false;
        handle.pointer().scrollPage(key == .page_up);
        return true;
    }

    /// Resize host terminal dimensions, propagating exact pane sizes to the
    /// agent, docked split, and floating VM PTYs/VT emulators.
    /// @implements(TRM-RND-001.I1#0ad05101)
    /// @implements(TRM-RND-001.I2#992eb584)
    pub fn resize(self: *Manager, rows: u16, cols: u16) Error!void {
        self.options.rows = rows;
        self.options.cols = cols;
        try self.resizeAll();
    }

    /// Recompute pane geometry and apply exact `TIOCSWINSZ` dimensions to the
    /// agent PTY, any open split console PTY, and any open floating VM PTY on
    /// `SIGWINCH`, split toggle, or live split setting changes.
    /// @implements(TRM-RND-001.I1#0ad05101)
    /// @implements(TRM-RND-001.I2#992eb584)
    pub fn resizeAll(self: *Manager) Error!void {
        const rows = self.options.rows;
        const cols = self.options.cols;
        const layout = viewport.computeLayout(cols, rows);
        const split_layout = if (self.split_vm != null)
            viewport.computeSplitLayout(
                cols,
                rows,
                self.options.split_position,
                self.options.split_size_percent,
            )
        else
            null;
        const split_shown = self.split_visible and self.split_vm != null and split_layout != null and split_layout.?.active;
        if (!split_shown) {
            if (self.focus == .split) self.focus = .agent;
            if (self.overlay_return == .split) self.overlay_return = .agent;
            if (self.vm_return_to == .split) self.vm_return_to = .agent;
        }
        if (layout.paused) return;
        if (self.split_vm != null) {
            const sl = split_layout.?;
            if (self.split_visible and sl.active) {
                if (self.agent) |handle| try handle.resize(sl.agent.height, sl.agent.width);
                if (self.split_vm) |handle| try handle.resize(sl.split.height, sl.split.width);
            } else {
                if (self.agent) |handle| try handle.resize(layout.rows, layout.cols);
                if (sl.active) {
                    if (self.split_vm) |handle| try handle.resize(sl.split.height, sl.split.width);
                }
            }
        } else {
            if (self.agent) |handle| try handle.resize(layout.rows, layout.cols);
        }
        if (self.vm) |handle| {
            const vm_dims = vmViewportSize(rows, cols);
            try handle.resize(vm_dims.rows, vm_dims.cols);
        }
    }

    /// Apply live split position/size settings and immediately resize every
    /// open PTY to the new exact inner dimensions.
    /// @implements(TRM-RND-001.I2#992eb584)
    pub fn setSplitSettings(self: *Manager, position: config.SplitPosition, size_percent: u8) Error!void {
        if (size_percent < config.config.min_split_size_percent or
            size_percent > config.config.max_split_size_percent)
        {
            return error.InvalidArgument;
        }
        self.options.split_position = position;
        self.options.split_size_percent = size_percent;
        try self.resizeAll();
    }

    pub fn setSplitPosition(self: *Manager, position: config.SplitPosition) Error!void {
        self.options.split_position = position;
        try self.resizeAll();
    }

    pub fn setSplitSizePercent(self: *Manager, size_percent: u8) Error!void {
        return self.setSplitSettings(self.options.split_position, size_percent);
    }

    fn activeHandle(self: *Manager) ?*pty.PtyHandle {
        return switch (self.focus) {
            .agent => self.agent,
            .vm => self.vm,
            .split => self.split_vm,
            .menu, .dialog => null,
        };
    }

    pub fn agentVt(self: *Manager) ?*vt.VtState {
        if (self.agent) |handle| return handle.pointer();
        return null;
    }

    pub fn vmVt(self: *Manager) ?*vt.VtState {
        if (self.vm) |handle| return handle.pointer();
        return null;
    }

    pub fn splitVt(self: *Manager) ?*vt.VtState {
        if (self.split_vm) |handle| return handle.pointer();
        return null;
    }

    pub fn activeVt(self: *Manager) ?*vt.VtState {
        const handle = self.activeHandle() orelse return null;
        return handle.pointer();
    }

    pub fn tick(self: *Manager) ?Event {
        if (self.pollSplitInternal()) |ev| {
            self.pending_split_events.append(self.allocator, ev) catch |log_err| security.log.warn("failed to queue split exit event", log_err);
        }
        if (self.vm) |vm_handle| {
            if (!self.vm_has_output) {
                var probe: [1]u8 = undefined;
                if (vm_handle.screen(&probe).len > 0) self.vm_has_output = true;
            }
            if (vm_handle.pollExit()) |info| {
                var output_buf: [256]u8 = undefined;
                const snapshot = vm_handle.screenTail(&output_buf);
                vm_handle.deinit();
                self.vm = null;
                self.vm_has_output = false;
                return self.handleVmExit(info, snapshot);
            }
        }
        if (self.agent) |agent_handle| {
            if (!self.agent_has_output) {
                var probe: [1]u8 = undefined;
                if (agent_handle.screen(&probe).len > 0) self.agent_has_output = true;
            }
            if (agent_handle.pollExit()) |info| {
                agent_handle.deinit();
                self.agent = null;
                self.agent_has_output = false;
                self.cleanupOnAgentExit();
                return .{ .agent_exited = info };
            }
        }
        return null;
    }

    /// Poll the docked split console PTY independently of the floating VM and
    /// agent PTYs, applying the same exit-127 `/bin/sh` fallback contract.
    /// @implements(TRM-PTY-002.I4#821cacf0)
    /// @implements(TRM-PTY-002.I5#a76cc70d)
    pub fn tickSplit(self: *Manager) ?SplitEvent {
        if (self.pending_split_events.items.len > 0) {
            return self.pending_split_events.orderedRemove(0);
        }
        return self.pollSplitInternal();
    }

    fn pollSplitInternal(self: *Manager) ?SplitEvent {
        if (self.split_vm) |split_handle| {
            if (!self.split_vm_has_output) {
                var probe: [1]u8 = undefined;
                if (split_handle.screen(&probe).len > 0) self.split_vm_has_output = true;
            }
            if (split_handle.pollExit()) |info| {
                var output_buf: [256]u8 = undefined;
                const snapshot = split_handle.screenTail(&output_buf);
                split_handle.deinit();
                self.split_vm = null;
                self.split_vm_has_output = false;
                return self.handleSplitVmExit(info, snapshot);
            }
        }
        return null;
    }

    fn handleVmExit(self: *Manager, info: pty.ExitInfo, output_snippet: []const u8) Event {
        if (info.code == 127 and
            !self.vm_fallback_active and
            !self.vm_input_received and
            !std.mem.eql(u8, self.options.context.vm_shell, "/bin/sh"))
        {
            self.vm_fallback_active = true;
            self.spawnVmHandle("/bin/sh") catch |err| {
                self.pushVmFailure(info, output_snippet, err);
                self.returnFocusAfterVmExit();
                return .{ .vm_failed = info };
            };
            self.vm_input_received = false;
            return .vm_fallback_started;
        }
        if (info.code == 125 or
            info.code == 127 or
            (self.vm_fallback_active and !self.vm_input_received and info.code != 0))
        {
            self.pushVmFailure(info, output_snippet, null);
            self.returnFocusAfterVmExit();
            return .{ .vm_failed = info };
        }
        self.returnFocusAfterVmExit();
        return .{ .vm_exited = info };
    }

    fn returnFocusAfterVmExit(self: *Manager) void {
        if (self.focus == .vm) {
            self.focus = .agent;
        } else if (self.focus == .menu or self.focus == .dialog) {
            if (self.overlay_return == .vm) self.overlay_return = .agent;
        }
        self.vm_return_to = .agent;
        self.vm_has_output = false;
        self.vm_fallback_active = false;
        self.vm_input_received = false;
    }

    fn handleSplitVmExit(self: *Manager, info: pty.ExitInfo, output_snippet: []const u8) SplitEvent {
        if (info.code == 127 and
            !self.split_vm_fallback_active and
            !self.split_vm_input_received and
            !std.mem.eql(u8, self.options.context.vm_shell, "/bin/sh"))
        {
            self.split_vm_fallback_active = true;
            self.spawnSplitVmHandle("/bin/sh") catch |err| {
                self.pushSplitFailure(info, output_snippet, err);
                self.returnFocusAfterSplitExit();
                return .{ .split_vm_failed = info };
            };
            self.split_vm_input_received = false;
            return .split_vm_fallback_started;
        }
        if (info.code == 125 or
            info.code == 127 or
            (self.split_vm_fallback_active and !self.split_vm_input_received and info.code != 0))
        {
            self.pushSplitFailure(info, output_snippet, null);
            self.returnFocusAfterSplitExit();
            return .{ .split_vm_failed = info };
        }
        self.returnFocusAfterSplitExit();
        return .{ .split_vm_exited = info };
    }

    fn returnFocusAfterSplitExit(self: *Manager) void {
        self.split_visible = false;
        if (self.focus == .split) {
            self.focus = .agent;
        } else if (self.focus == .menu or self.focus == .dialog) {
            if (self.overlay_return == .split) self.overlay_return = .agent;
        }
        if (self.vm_return_to == .split) self.vm_return_to = .agent;
        self.split_vm_has_output = false;
        self.split_vm_fallback_active = false;
        self.split_vm_input_received = false;
        self.resizeAll() catch |log_err| security.log.warn("failed to resize PTYs after split exit", log_err);
    }

    /// @implements(TRM-PTY-001.I5#d0e4be71)
    /// @implements(TRM-PTY-001.S2#3dc89ccc)
    pub fn handleSignal(self: *Manager, signal: std.posix.SIG) pty.ExitInfo {
        if (self.split_vm) |split_handle| {
            _ = split_handle.terminate();
            split_handle.deinit();
            self.split_vm = null;
        }
        if (self.vm) |vm_handle| {
            _ = vm_handle.terminate();
            vm_handle.deinit();
            self.vm = null;
        }
        self.vm_has_output = false;
        self.vm_fallback_active = false;
        self.vm_input_received = false;
        self.focus = .agent;
        self.overlay_return = .agent;
        self.vm_return_to = .agent;
        self.agent_has_output = false;
        self.split_visible = false;
        self.pending_split_events.clearRetainingCapacity();
        self.split_vm_has_output = false;
        self.split_vm_fallback_active = false;
        self.split_vm_input_received = false;
        self.stopEventWorkerOnce();
        if (self.agent) |agent_handle| {
            _ = agent_handle.terminate();
            agent_handle.deinit();
            self.agent = null;
        }
        self.restoreHostTerminal(true);
        const number: u32 = @backingInt(signal);
        return .{
            .code = @intCast(@min(@as(u32, 255), 128 + number)),
            .signal = number,
        };
    }

    fn cleanupOnAgentExit(self: *Manager) void {
        if (self.split_vm) |split_handle| {
            _ = split_handle.terminate();
            split_handle.deinit();
            self.split_vm = null;
        }
        if (self.vm) |vm_handle| {
            _ = vm_handle.terminate();
            vm_handle.deinit();
            self.vm = null;
        }
        self.stopEventWorkerOnce();
        self.restoreHostTerminal(true);
        self.agent_has_output = false;
        self.vm_has_output = false;
        self.vm_fallback_active = false;
        self.vm_input_received = false;
        self.focus = .agent;
        self.overlay_return = .agent;
        self.vm_return_to = .agent;
        self.split_visible = false;
        self.pending_split_events.clearRetainingCapacity();
        self.split_vm_has_output = false;
        self.split_vm_fallback_active = false;
        self.split_vm_input_received = false;
    }

    /// Immediate teardown for the recreation recovery `Exit (q)` path
    /// (`FLD-REC-001.E2`): stop the event worker, reap PTYs, and restore the
    /// host terminal and window title before the process exits non-zero.
    /// @implements(FLD-REC-001.E2#67917890)
    /// @implements(TRM-PTY-002.I5#a76cc70d)
    pub fn shutdownForExit(self: *Manager) void {
        if (self.split_vm) |split_handle| {
            _ = split_handle.terminate();
            split_handle.deinit();
            self.split_vm = null;
        }
        if (self.vm) |vm_handle| {
            _ = vm_handle.terminate();
            vm_handle.deinit();
            self.vm = null;
        }
        self.vm_has_output = false;
        self.vm_fallback_active = false;
        self.vm_input_received = false;
        self.focus = .agent;
        self.overlay_return = .agent;
        self.vm_return_to = .agent;
        self.agent_has_output = false;
        self.split_visible = false;
        self.pending_split_events.clearRetainingCapacity();
        self.split_vm_has_output = false;
        self.split_vm_fallback_active = false;
        self.split_vm_input_received = false;
        self.stopEventWorkerOnce();
        if (self.agent) |agent_handle| {
            _ = agent_handle.terminate();
            agent_handle.deinit();
            self.agent = null;
        }
        self.restoreHostTerminal(true);
    }

    fn stopEventWorkerOnce(self: *Manager) void {
        if (self.event_worker_stopped) return;
        self.event_worker_stopped = true;
        if (self.options.hooks.stop_event_worker) |callback| {
            callback(self.options.hooks.event_worker_ctx);
        }
    }

    fn restoreHostTerminal(self: *Manager, include_title: bool) void {
        if (self.host_terminal_restored) return;
        if (self.options.hooks.host_terminal) |host| {
            host.vtable.restore(host.ctx);
            if (include_title) host.vtable.restoreTitle(host.ctx);
            self.host_terminal_restored = true;
        }
    }

    pub fn currentFocus(self: *const Manager) Focus {
        return self.focus;
    }

    pub fn enterOverlay(self: *Manager, mode: Focus) Error!void {
        if (mode != .menu and mode != .dialog) return error.InvalidOverlayFocus;
        self.overlay_return = switch (self.focus) {
            .vm => .vm,
            .split => .split,
            else => .agent,
        };
        self.focus = mode;
    }

    pub fn exitOverlay(self: *Manager) void {
        if (self.focus != .menu and self.focus != .dialog) return;
        self.focus = switch (self.overlay_return) {
            .vm => if (self.vm != null) .vm else .agent,
            .split => if (self.isSplitVisible()) .split else .agent,
            else => .agent,
        };
        self.overlay_return = .agent;
    }

    pub fn overlayReturnTarget(self: *const Manager) Focus {
        return self.overlay_return;
    }

    pub fn hasAgent(self: *const Manager) bool {
        return self.agent != null;
    }

    pub fn hasVm(self: *const Manager) bool {
        return self.vm != null;
    }

    pub fn hasSplitVm(self: *const Manager) bool {
        return self.split_vm != null;
    }

    pub fn hasSplit(self: *const Manager) bool {
        return self.split_vm != null;
    }

    pub fn isSplitVisible(self: *const Manager) bool {
        if (!self.split_visible or self.split_vm == null) return false;
        const layout = viewport.computeSplitLayout(
            self.options.cols,
            self.options.rows,
            self.options.split_position,
            self.options.split_size_percent,
        );
        return layout.active;
    }

    pub fn agentHandle(self: *const Manager) ?*pty.PtyHandle {
        return self.agent;
    }

    pub fn vmHandle(self: *const Manager) ?*pty.PtyHandle {
        return self.vm;
    }

    pub fn splitHandle(self: *const Manager) ?*pty.PtyHandle {
        return self.split_vm;
    }

    pub fn agentScreen(self: *const Manager, dest: []u8) []const u8 {
        if (self.agent) |handle| return handle.screen(dest);
        return dest[0..0];
    }

    pub fn vmScreen(self: *const Manager, dest: []u8) []const u8 {
        if (self.vm) |handle| return handle.screen(dest);
        return dest[0..0];
    }

    pub fn splitScreen(self: *const Manager, dest: []u8) []const u8 {
        if (self.split_vm) |handle| return handle.screen(dest);
        return dest[0..0];
    }

    pub fn agentGeneration(self: *const Manager) u64 {
        return self.agent_generation;
    }

    /// Whether the current agent PTY generation has emitted at least one
    /// output byte (false at startup and after agent replacement/relaunch).
    /// @implements(TRM-RND-001.I7#45d2e166)
    pub fn agentHasOutput(self: *const Manager) bool {
        const handle = self.agent orelse return false;
        if (self.agent_has_output) return true;
        var probe: [1]u8 = undefined;
        return handle.screen(&probe).len > 0;
    }

    /// Whether the current VM console PTY has emitted at least one output byte
    /// (false before lazy spawn and after close, fallback, relaunch or exit).
    /// @implements(TRM-RND-001.I7#45d2e166)
    pub fn vmHasOutput(self: *const Manager) bool {
        const handle = self.vm orelse return false;
        if (self.vm_has_output) return true;
        var probe: [1]u8 = undefined;
        return handle.screen(&probe).len > 0;
    }

    /// Whether the docked split console PTY has emitted at least one output
    /// byte (false before lazy spawn and after close, fallback or exit).
    /// @implements(TRM-RND-001.I7#45d2e166)
    pub fn splitHasOutput(self: *const Manager) bool {
        const handle = self.split_vm orelse return false;
        if (self.split_vm_has_output) return true;
        var probe: [1]u8 = undefined;
        return handle.screen(&probe).len > 0;
    }

    pub fn notificationCount(self: *const Manager) usize {
        return self.notification_count;
    }

    pub fn notificationAt(self: *const Manager, index: usize) ?*const Notification {
        if (index >= self.notification_count) return null;
        return &self.notifications[index];
    }

    pub fn latestNotification(self: *const Manager) ?*const Notification {
        if (self.notification_count == 0) return null;
        return &self.notifications[self.notification_count - 1];
    }

    pub fn startupErrorMessage(err: Error) []const u8 {
        return switch (err) {
            error.OpenPtyFailed => "failed to allocate PTY (openpty)",
            error.ForkFailed => "failed to fork PTY child",
            else => "failed to start agent PTY",
        };
    }

    pub fn startupExitCode(_: Error) u8 {
        return 1;
    }

    fn spawnPty(self: *Manager, kind: PtyKind, argv: []const []const u8) Error!*pty.PtyHandle {
        const dims: pty.Size = switch (kind) {
            .vm => vmViewportSize(self.options.rows, self.options.cols),
            .split_vm => splitViewportSize(
                self.options.rows,
                self.options.cols,
                self.options.split_position,
                self.options.split_size_percent,
            ),
            .agent => blk: {
                if (self.split_vm != null and self.split_visible) {
                    const split_layout = viewport.computeSplitLayout(
                        self.options.cols,
                        self.options.rows,
                        self.options.split_position,
                        self.options.split_size_percent,
                    );
                    if (split_layout.active) {
                        break :blk pty.Size{ .rows = split_layout.agent.height, .cols = split_layout.agent.width };
                    }
                }
                break :blk hostViewportSize(self.options.rows, self.options.cols);
            },
        };
        const request = SpawnRequest{
            .kind = kind,
            .argv = argv,
            .rows = dims.rows,
            .cols = dims.cols,
            .agent_generation = self.agent_generation,
        };
        if (self.options.spawner.spawnFn) |spawn_fn| {
            return spawn_fn(self.options.spawner.ctx, self.allocator, request);
        }
        return pty.PtyHandle.spawn(self.allocator, .{
            .argv = argv,
            .rows = dims.rows,
            .cols = dims.cols,
        });
    }

    fn pushNotification(self: *Manager, level: NotificationLevel, raw: []const u8) void {
        const sanitized = security.display.sanitizeUiText(self.allocator, raw) catch return;
        defer self.allocator.free(sanitized);
        if (self.notification_count == max_notifications) {
            std.mem.copyForwards(
                Notification,
                self.notifications[0 .. max_notifications - 1],
                self.notifications[1..max_notifications],
            );
            self.notification_count = max_notifications - 1;
        }
        var entry = Notification{ .level = level };
        const n = @min(sanitized.len, max_notification_len);
        @memcpy(entry.buf[0..n], sanitized[0..n]);
        entry.len = n;
        self.notifications[self.notification_count] = entry;
        self.notification_count += 1;
    }

    fn pushFormattedNotification(
        self: *Manager,
        level: NotificationLevel,
        comptime fmt: []const u8,
        args: anytype,
    ) void {
        const message = std.fmt.allocPrint(self.allocator, fmt, args) catch return;
        defer self.allocator.free(message);
        self.pushNotification(level, message);
    }

    fn pushVmFailure(self: *Manager, info: pty.ExitInfo, output_snippet: []const u8, spawn_error: ?Error) void {
        self.pushVmFailureLabel("VM console failed", info, output_snippet, spawn_error);
    }

    fn pushSplitFailure(self: *Manager, info: pty.ExitInfo, output_snippet: []const u8, spawn_error: ?Error) void {
        self.pushVmFailureLabel("split console failed", info, output_snippet, spawn_error);
    }

    fn pushVmFailureLabel(
        self: *Manager,
        label: []const u8,
        info: pty.ExitInfo,
        output_snippet: []const u8,
        spawn_error: ?Error,
    ) void {
        if (spawn_error) |err| {
            self.pushFormattedNotification(
                .@"error",
                "{s} (exit {d}): {s}",
                .{ label, info.code, @errorName(err) },
            );
            return;
        }
        const sanitized = security.display.sanitizeUiText(self.allocator, output_snippet) catch null;
        defer if (sanitized) |value| self.allocator.free(value);
        const sanitized_slice: []const u8 = if (sanitized) |value| value else output_snippet;
        var snippet = std.mem.trim(u8, sanitized_slice, " \t\r\n");
        if (snippet.len > 200) snippet = snippet[snippet.len - 200 ..];
        if (snippet.len == 0) {
            self.pushFormattedNotification(.@"error", "{s} (exit {d})", .{ label, info.code });
        } else {
            self.pushFormattedNotification(
                .@"error",
                "{s} (exit {d}): {s}",
                .{ label, info.code, snippet },
            );
        }
    }

    fn writeStderr(self: *Manager, message: []const u8) void {
        const fd = self.options.stderr_fd orelse return;
        if (fd < 0) return;
        var offset: usize = 0;
        while (offset < message.len) {
            const rc = std.c.write(fd, message[offset..].ptr, message.len - offset);
            if (rc > 0) {
                offset += @intCast(rc);
                continue;
            }
            if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
            break;
        }
        _ = std.c.write(fd, "\n", 1);
    }
};

/// Effective PTY viewport size for a host terminal, reserving the status bar.
/// @implements(TRM-RND-001.I1#0ad05101)
fn hostViewportSize(rows: u16, cols: u16) pty.Size {
    const layout = viewport.computeLayout(cols, rows);
    if (!layout.paused) return .{ .rows = layout.rows, .cols = layout.cols };
    return .{
        .rows = @max(@as(u16, 1), layout.rows),
        .cols = @max(@as(u16, 1), layout.cols),
    };
}

/// Effective PTY size for the VM console PTY inside the floating VM window.
/// @implements(TRM-RND-001.I1#0ad05101)
fn vmViewportSize(rows: u16, cols: u16) pty.Size {
    const rect = viewport.floatingVmRect(cols, rows);
    return .{
        .rows = @max(@as(u16, 1), rect.inner_h),
        .cols = @max(@as(u16, 1), rect.inner_w),
    };
}

/// Effective PTY size for the docked split console PTY pane.
/// @implements(TRM-RND-001.I1#0ad05101)
fn splitViewportSize(rows: u16, cols: u16, position: config.SplitPosition, size_percent: u8) pty.Size {
    const layout = viewport.computeSplitLayout(cols, rows, position, size_percent);
    return .{
        .rows = @max(@as(u16, 1), layout.split.height),
        .cols = @max(@as(u16, 1), layout.split.width),
    };
}

const CommandMode = enum { run, exec_it };

fn appendOwnedArg(allocator: std.mem.Allocator, list: *std.ArrayList([]const u8), value: []const u8) Error!void {
    const copy = try allocator.dupe(u8, value);
    errdefer allocator.free(copy);
    try list.append(allocator, copy);
}

fn buildArgvInternal(
    allocator: std.mem.Allocator,
    context: Context,
    mode: CommandMode,
    shell: ?[]const u8,
) Error!OwnedArgv {
    security.input.validateDirectArgv(context.sbx_program, &.{}) catch return error.InvalidArgument;
    for (context.env_paths) |path| {
        security.input.validateHostPath(path) catch return error.InvalidEnvPath;
    }
    if (context.agent_args.len > 0) {
        security.input.validateDirectArgv(context.sbx_program, context.agent_args) catch return error.InvalidArgument;
    }
    if (shell) |value| {
        if (value.len == 0) return error.InvalidVmShell;
        for (value) |c| {
            if (std.ascii.isWhitespace(c)) return error.InvalidVmShell;
        }
        security.input.validateHostPath(value) catch return error.InvalidVmShell;
    }

    const resolved = sandbox.naming.resolve(.{
        .cli_name = context.cli_name,
        .sbxenv_name = context.sbxenv_name,
        .agent = context.agent,
        .workdir_basename = context.workdir_basename,
    }) catch return error.InvalidSandboxName;
    const include_name = context.cli_name != null or context.sbxenv_name == null;

    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |item| allocator.free(item);
        list.deinit(allocator);
    }

    try appendOwnedArg(allocator, &list, context.sbx_program);
    try appendOwnedArg(allocator, &list, "env");
    switch (mode) {
        .run => try appendOwnedArg(allocator, &list, "run"),
        .exec_it => {
            try appendOwnedArg(allocator, &list, "exec");
            try appendOwnedArg(allocator, &list, "-it");
        },
    }
    if (include_name) {
        try appendOwnedArg(allocator, &list, "--name");
        try appendOwnedArg(allocator, &list, resolved.slice());
    }
    for (context.env_paths) |path| {
        try appendOwnedArg(allocator, &list, path);
    }
    switch (mode) {
        .run => {
            if (context.agent_args.len > 0) {
                try appendOwnedArg(allocator, &list, "--");
                for (context.agent_args) |arg| try appendOwnedArg(allocator, &list, arg);
            }
        },
        .exec_it => {
            try appendOwnedArg(allocator, &list, "--");
            try appendOwnedArg(allocator, &list, shell.?);
        },
    }
    return .{
        .allocator = allocator,
        .items = try list.toOwnedSlice(allocator),
    };
}

/// @implements(TRM-PTY-001.I1#b33c773e)
pub fn buildAgentArgv(allocator: std.mem.Allocator, context: Context) Error!OwnedArgv {
    return buildArgvInternal(allocator, context, .run, null);
}

/// Build the hot-recreation relaunch argv (`sbx env run`), omitting initial
/// CLI `-- <agent_args...>` and never adding `--force` (`FLD-REC-001.I6`).
/// @implements(FLD-REC-001.I6#38d831ed)
pub fn buildRecreationAgentArgv(allocator: std.mem.Allocator, context: Context) Error!OwnedArgv {
    var recreation_context = context;
    recreation_context.agent_args = &.{};
    return buildAgentArgv(allocator, recreation_context);
}

/// @implements(TRM-PTY-002.I2#ba9028d7)
pub fn buildVmArgv(allocator: std.mem.Allocator, context: Context, shell: []const u8) Error!OwnedArgv {
    return buildArgvInternal(allocator, context, .exec_it, shell);
}

const test_context = Context{
    .env_paths = &.{ "first.yaml", "second.yaml" },
    .sbxenv_name = "demo-env",
    .agent = "claude",
    .workdir_basename = "Demo",
    .agent_args = &.{ "--resume", "--model", "x" },
    .vm_shell = "bash",
};

const RecordedSpawn = struct {
    kind: PtyKind = .agent,
    argc: usize = 0,
    argv: [20][96]u8 = @splat(@splat(0)),
    argv_len: [20]usize = @splat(0),
    handle: ?*pty.PtyHandle = null,

    fn arg(self: *const RecordedSpawn, index: usize) []const u8 {
        return self.argv[index][0..self.argv_len[index]];
    }
};

const FakeSpawner = struct {
    spawns: [16]RecordedSpawn = @splat(RecordedSpawn{}),
    spawn_count: usize = 0,
    fail_openpty: bool = false,
    fail_fork: bool = false,
    next_agent_exit: ?pty.ExitInfo = null,
    vm_exits: [4]?pty.ExitInfo = .{ null, null, null, null },
    vm_exit_count: usize = 0,
    split_exits: [4]?pty.ExitInfo = .{ null, null, null, null },
    split_exit_count: usize = 0,

    fn spawn(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: SpawnRequest) Error!*pty.PtyHandle {
        const self: *FakeSpawner = @ptrCast(@alignCast(ctx.?));
        if (self.fail_openpty) return error.OpenPtyFailed;
        if (self.fail_fork) return error.ForkFailed;
        if (self.spawn_count >= self.spawns.len) return error.InvalidArgument;
        const rec = &self.spawns[self.spawn_count];
        rec.* = .{ .kind = request.kind };
        rec.argc = @min(request.argv.len, rec.argv.len);
        for (request.argv[0..rec.argc], 0..) |arg, index| {
            const n = @min(arg.len, rec.argv[index].len);
            @memcpy(rec.argv[index][0..n], arg[0..n]);
            rec.argv_len[index] = n;
        }
        const exit_to_use: ?pty.ExitInfo = switch (request.kind) {
            .agent => self.next_agent_exit,
            .split_vm => blk: {
                const index = self.split_exit_count;
                self.split_exit_count += 1;
                break :blk if (index < self.split_exits.len) self.split_exits[index] else null;
            },
            .vm => blk: {
                const index = self.vm_exit_count;
                self.vm_exit_count += 1;
                break :blk if (index < self.vm_exits.len) self.vm_exits[index] else null;
            },
        };
        const handle = try pty.PtyHandle.initFakeWithSize(
            allocator,
            exit_to_use,
            request.rows,
            request.cols,
        );
        rec.handle = handle;
        self.spawn_count += 1;
        return handle;
    }

    fn countKind(self: *const FakeSpawner, kind: PtyKind) usize {
        var count: usize = 0;
        for (self.spawns[0..self.spawn_count]) |item| {
            if (item.kind == kind) count += 1;
        }
        return count;
    }

    fn lastOf(self: *const FakeSpawner, kind: PtyKind) *const RecordedSpawn {
        var index = self.spawn_count;
        while (index > 0) {
            index -= 1;
            if (self.spawns[index].kind == kind) return &self.spawns[index];
        }
        unreachable;
    }
};

const HookEvent = enum { stop_worker, restore, restore_title };

const HookLog = struct {
    order: [16]HookEvent = undefined,
    order_len: usize = 0,
    stop_count: usize = 0,
    restore_count: usize = 0,
    title_count: usize = 0,
    vm_was_null_at_stop: bool = false,
    split_was_null_at_stop: bool = false,
    agent_was_null_at_restore: bool = false,
    manager_ptr: ?*Manager = null,

    fn record(self: *HookLog, event: HookEvent) void {
        if (self.order_len < self.order.len) {
            self.order[self.order_len] = event;
            self.order_len += 1;
        }
    }

    fn stopWorker(ctx: ?*anyopaque) void {
        const self: *HookLog = @ptrCast(@alignCast(ctx.?));
        self.stop_count += 1;
        self.record(.stop_worker);
        if (self.manager_ptr) |manager| {
            self.vm_was_null_at_stop = !manager.hasVm();
            self.split_was_null_at_stop = !manager.hasSplit();
        }
    }

    fn restore(ctx: ?*anyopaque) void {
        const self: *HookLog = @ptrCast(@alignCast(ctx.?));
        self.restore_count += 1;
        self.record(.restore);
        if (self.manager_ptr) |manager| {
            self.agent_was_null_at_restore = !manager.hasAgent() and !manager.hasVm() and !manager.hasSplit();
        }
    }

    fn restoreTitle(ctx: ?*anyopaque) void {
        const self: *HookLog = @ptrCast(@alignCast(ctx.?));
        self.title_count += 1;
        self.record(.restore_title);
    }

    fn hostTerminal(self: *HookLog) HostTerminal {
        return .{
            .ctx = self,
            .vtable = &struct {
                const vtable = HostTerminal.VTable{
                    .restore = HookLog.restore,
                    .restoreTitle = HookLog.restoreTitle,
                };
            }.vtable,
        };
    }
};

fn testSleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
}

fn expectArgv(recorded: *const RecordedSpawn, expected: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, recorded.argc);
    for (expected, 0..) |item, index| {
        try std.testing.expectEqualStrings(item, recorded.arg(index));
    }
}

fn expectArgvItems(actual: []const []const u8, expected: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, 0..) |item, index| {
        try std.testing.expectEqualStrings(item, actual[index]);
    }
}

test "TRM-PTY-001.I1 agent argv uses sbx env run, ordered paths, optional name and agent args" {
    // @test(TRM-PTY-001.I1#b33c773e)
    const allocator = std.testing.allocator;

    var cli_named = try buildAgentArgv(allocator, .{
        .env_paths = &.{ "first.yaml", "second.yaml" },
        .cli_name = "custom-name",
        .sbxenv_name = "ignored-yaml",
        .agent = "claude",
        .workdir_basename = "Demo",
        .agent_args = &.{ "--resume", "--model", "x" },
    });
    defer cli_named.deinit();
    const expected_cli = [_][]const u8{
        "sbx", "env", "run", "--name", "custom-name", "first.yaml", "second.yaml", "--", "--resume", "--model", "x",
    };
    try expectArgvItems(cli_named.slice(), &expected_cli);
    for (cli_named.slice()) |item| {
        try std.testing.expect(!std.mem.eql(u8, item, "--force"));
    }

    var derived = try buildAgentArgv(allocator, .{
        .env_paths = &.{"only.yaml"},
        .agent = "opencode",
        .workdir_basename = "My_App",
    });
    defer derived.deinit();
    const expected_derived = [_][]const u8{
        "sbx", "env", "run", "--name", "opencode-my-app", "only.yaml",
    };
    try expectArgvItems(derived.slice(), &expected_derived);

    var merged = try buildAgentArgv(allocator, .{
        .env_paths = &.{"only.yaml"},
        .sbxenv_name = "from-yaml",
        .agent = "claude",
        .workdir_basename = "demo",
    });
    defer merged.deinit();
    const expected_merged = [_][]const u8{ "sbx", "env", "run", "only.yaml" };
    try expectArgvItems(merged.slice(), &expected_merged);
}

test "TRM-PTY-001.I1 startAgent spawns agent PTY with deterministic backend argv" {
    // @test(TRM-PTY-001.I1#b33c773e)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.agent));
    try std.testing.expectEqual(@as(usize, 0), spawner.countKind(.vm));
    try expectArgv(spawner.lastOf(.agent), &.{
        "sbx", "env", "run", "first.yaml", "second.yaml", "--", "--resume", "--model", "x",
    });
}

test "FLD-REC-001.I5 I6 I7 manager recreation helpers reap PTYs and relaunch without --force or initial agent args" {
    // @test(FLD-REC-001.I5#f6e28d80)
    // @test(FLD-REC-001.I6#38d831ed)
    // @test(FLD-REC-001.I7#d51cac22)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = .{
            .env_paths = &.{ "template.yaml", "./sbxenv.yaml" },
            .cli_name = "custom-name",
            .sbxenv_name = "ignored-yaml",
            .agent = "claude",
            .workdir_basename = "Demo",
            .agent_args = &.{ "--resume", "--model", "x" },
        },
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try std.testing.expect(manager.hasAgent());
    try std.testing.expect(manager.hasVm());

    manager.closeVmForRecreation();
    try std.testing.expect(!manager.hasVm());
    try std.testing.expect(manager.hasAgent());
    manager.detachAndReapAgentForRecreation();
    try std.testing.expect(!manager.hasAgent());

    try manager.relaunchAgentForRecreation();
    try std.testing.expect(manager.hasAgent());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expectEqual(@as(usize, 2), spawner.countKind(.agent));
    const recorded = spawner.lastOf(.agent);
    try expectArgv(recorded, &.{
        "sbx", "env", "run", "--name", "custom-name", "template.yaml", "./sbxenv.yaml",
    });
    for (0..recorded.argc) |i| {
        try std.testing.expect(!std.mem.eql(u8, recorded.arg(i), "--force"));
        try std.testing.expect(!std.mem.eql(u8, recorded.arg(i), "--resume"));
    }

    var merged_spawner = FakeSpawner{};
    var merged = Manager.init(allocator, .{
        .context = .{
            .env_paths = &.{ "template.yaml", "./sbxenv.yaml" },
            .sbxenv_name = "from-yaml",
            .agent = "claude",
            .workdir_basename = "demo",
            .agent_args = &.{"--resume"},
        },
        .spawner = .{ .ctx = &merged_spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer merged.deinit();
    try merged.startup();
    merged.closeVmForRecreation();
    merged.detachAndReapAgentForRecreation();
    try merged.relaunchAgentForRecreation();
    try expectArgv(merged_spawner.lastOf(.agent), &.{
        "sbx", "env", "run", "template.yaml", "./sbxenv.yaml",
    });
}

test "FLD-REC-001.I5 I6 manager shutdownForExit stops worker once and restores terminal and title" {
    // @test(FLD-REC-001.I5#f6e28d80)
    // @test(FLD-REC-001.I6#38d831ed)
    const allocator = std.testing.allocator;
    var log = HookLog{};
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        .hooks = .{
            .event_worker_ctx = &log,
            .stop_event_worker = HookLog.stopWorker,
            .host_terminal = log.hostTerminal(),
        },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    manager.shutdownForExit();
    manager.shutdownForExit();
    try std.testing.expect(!manager.hasAgent());
    try std.testing.expect(!manager.hasVm());
    try std.testing.expectEqual(@as(usize, 1), log.stop_count);
    try std.testing.expectEqual(@as(usize, 1), log.restore_count);
    try std.testing.expectEqual(@as(usize, 1), log.title_count);
}

test "TRM-PTY-001.S1 replaceAgent terminates old handle and starts fresh VT state" {
    // @integration(TRM-PTY-001.S1#1b4efa8d)
    // @test(TRM-PTY-001.I4#60493f4d)
    const allocator = std.testing.allocator;
    const RealCatSpawner = struct {
        pids: [4]std.posix.pid_t = .{ 0, 0, 0, 0 },
        count: usize = 0,

        fn spawn(ctx: ?*anyopaque, alloc: std.mem.Allocator, request: SpawnRequest) Error!*pty.PtyHandle {
            _ = request;
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const handle = try pty.PtyHandle.spawn(alloc, .{ .argv = &.{"/bin/cat"} });
            self.pids[self.count] = handle.childPid() orelse 0;
            self.count += 1;
            return handle;
        }
    };

    var spawner = RealCatSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = RealCatSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expectEqual(@as(usize, 1), spawner.count);

    const old_handle = manager.agentHandle().?;
    try old_handle.write("old-agent-screen\n");
    var screen_buf: [1024]u8 = undefined;
    var elapsed: u64 = 0;
    while (elapsed < 3000) : (elapsed += 10) {
        if (std.mem.indexOf(u8, manager.agentScreen(&screen_buf), "old-agent-screen") != null) break;
        testSleepMs(10);
    }
    try std.testing.expect(std.mem.indexOf(u8, manager.agentScreen(&screen_buf), "old-agent-screen") != null);

    try manager.replaceAgent();
    try std.testing.expectEqual(@as(usize, 2), spawner.count);
    try std.testing.expect(spawner.pids[0] != spawner.pids[1]);
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expect(!manager.hasVm());
    try std.testing.expect(manager.hasAgent());

    const fresh_screen = manager.agentScreen(&screen_buf);
    try std.testing.expect(std.mem.indexOf(u8, fresh_screen, "old-agent-screen") == null);

    try manager.agentHandle().?.write("new-agent-screen\n");
    elapsed = 0;
    while (elapsed < 3000) : (elapsed += 10) {
        if (std.mem.indexOf(u8, manager.agentScreen(&screen_buf), "new-agent-screen") != null) break;
        testSleepMs(10);
    }
    try std.testing.expect(std.mem.indexOf(u8, manager.agentScreen(&screen_buf), "new-agent-screen") != null);
}

test "TRM-PTY-001.S2 normal agent exit cleans VM, stops worker, restores terminal and exits 0" {
    // @integration(TRM-PTY-001.S2#3dc89ccc)
    // @test(TRM-PTY-001.I5#d0e4be71)
    const allocator = std.testing.allocator;
    var log = HookLog{};
    var spawner = FakeSpawner{ .next_agent_exit = .{ .code = 0 } };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        .hooks = .{
            .event_worker_ctx = &log,
            .stop_event_worker = HookLog.stopWorker,
            .host_terminal = log.hostTerminal(),
        },
    });
    defer manager.deinit();
    log.manager_ptr = &manager;

    try manager.startup();
    try manager.guestShortcut();
    try std.testing.expect(manager.hasVm());

    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .agent_exited => |info| try std.testing.expectEqual(@as(u8, 0), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!manager.hasAgent());
    try std.testing.expect(!manager.hasVm());
    try std.testing.expectEqual(@as(usize, 1), log.stop_count);
    try std.testing.expectEqual(@as(usize, 1), log.restore_count);
    try std.testing.expectEqual(@as(usize, 1), log.title_count);
    try std.testing.expect(log.vm_was_null_at_stop);
    try std.testing.expect(log.agent_was_null_at_restore);
}

test "TRM-PTY-001.I5 signals terminate VM then worker then agent, restore terminal and exit 128+signal" {
    // @test(TRM-PTY-001.I5#d0e4be71)
    const allocator = std.testing.allocator;
    const cases = [_]struct { signal: std.posix.SIG, code: u8 }{
        .{ .signal = .INT, .code = 130 },
        .{ .signal = .TERM, .code = 143 },
        .{ .signal = .HUP, .code = 129 },
    };
    for (cases) |case| {
        var log = HookLog{};
        var spawner = FakeSpawner{};
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
            .hooks = .{
                .event_worker_ctx = &log,
                .stop_event_worker = HookLog.stopWorker,
                .host_terminal = log.hostTerminal(),
            },
        });
        defer manager.deinit();
        log.manager_ptr = &manager;

        try manager.startAgent();
        try manager.guestShortcut();
        const info = manager.handleSignal(case.signal);
        try std.testing.expectEqual(case.code, info.code);
        try std.testing.expect(!manager.hasAgent());
        try std.testing.expect(!manager.hasVm());
        try std.testing.expectEqual(@as(usize, 1), log.stop_count);
        try std.testing.expectEqual(@as(usize, 1), log.restore_count);
        try std.testing.expectEqual(@as(usize, 1), log.title_count);
        try std.testing.expect(log.vm_was_null_at_stop);
        try std.testing.expect(log.agent_was_null_at_restore);
    }
}

test "TRM-PTY-001.E1 startup failure restores host terminal, prints concise stderr and exits non-zero" {
    // @test(TRM-PTY-001.E1#f52d77de)
    const allocator = std.testing.allocator;

    const Capture = struct {
        fn run(
            alloc: std.mem.Allocator,
            spawner: *FakeSpawner,
            expect_err: Error,
            expect_stderr: bool,
        ) !void {
            var log = HookLog{};
            var pipe_fds: [2]c_int = .{ -1, -1 };
            if (expect_stderr) {
                try std.testing.expectEqual(@as(c_int, 0), std.c.pipe(&pipe_fds));
            }
            defer {
                if (pipe_fds[0] >= 0) _ = std.c.close(pipe_fds[0]);
                if (pipe_fds[1] >= 0) _ = std.c.close(pipe_fds[1]);
            }
            var manager = Manager.init(alloc, .{
                .context = test_context,
                .spawner = .{ .ctx = spawner, .spawnFn = FakeSpawner.spawn },
                .hooks = .{
                    .event_worker_ctx = &log,
                    .stop_event_worker = HookLog.stopWorker,
                    .host_terminal = log.hostTerminal(),
                },
                .stderr_fd = if (expect_stderr) pipe_fds[1] else null,
            });
            defer manager.deinit();

            try std.testing.expectError(expect_err, manager.startup());
            try std.testing.expectEqual(@as(usize, 1), log.restore_count);
            try std.testing.expectEqual(@as(usize, 1), manager.notificationCount());
            try std.testing.expect(manager.latestNotification() != null);
            try std.testing.expect(Manager.startupExitCode(expect_err) != 0);
            try std.testing.expect(Manager.startupErrorMessage(expect_err).len > 0);

            if (expect_stderr) {
                _ = std.c.close(pipe_fds[1]);
                pipe_fds[1] = -1;
                var buf: [256]u8 = undefined;
                const n = std.c.read(pipe_fds[0], &buf, buf.len);
                try std.testing.expect(n > 0);
                const text = buf[0..@intCast(n)];
                try std.testing.expect(std.mem.indexOf(u8, text, "PTY") != null);
            }
        }
    };

    var openpty_spawner = FakeSpawner{ .fail_openpty = true };
    try Capture.run(allocator, &openpty_spawner, error.OpenPtyFailed, true);

    var fork_spawner = FakeSpawner{ .fail_fork = true };
    try Capture.run(allocator, &fork_spawner, error.ForkFailed, false);
}

test "TRM-PTY-002.I1 no VM console PTY spawns before guest shortcut" {
    // @test(TRM-PTY-002.I1#63da2e1e)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expectEqual(@as(usize, 0), spawner.countKind(.vm));
    try std.testing.expect(!manager.hasVm());
    try std.testing.expect(manager.tick() == null);
    try std.testing.expectEqual(@as(usize, 0), spawner.countKind(.vm));
    try manager.guestShortcut();
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));
}

test "TRM-PTY-002.S1 guest shortcut lazily spawns VM console PTY and focuses VM" {
    // @integration(TRM-PTY-002.S1#2b577b82)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = .{
            .env_paths = &.{ "first.yaml", "second.yaml" },
            .sbxenv_name = "demo-env",
            .agent = "claude",
            .workdir_basename = "Demo",
            .vm_shell = "bash",
        },
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try manager.guestShortcut();
    try std.testing.expectEqual(Focus.vm, manager.currentFocus());
    try std.testing.expect(manager.hasVm());
    try expectArgv(spawner.lastOf(.vm), &.{
        "sbx", "env", "exec", "-it", "first.yaml", "second.yaml", "--", "bash",
    });
}

test "TRM-PTY-002.I2 VM argv passes --name only when overridden or omitted" {
    // @test(TRM-PTY-002.I2#ba9028d7)
    const allocator = std.testing.allocator;

    var overridden = try buildVmArgv(allocator, .{
        .env_paths = &.{ "a.yaml", "b.yaml" },
        .cli_name = "cli-name",
        .sbxenv_name = "yaml-name",
        .vm_shell = "bash",
    }, "zsh");
    defer overridden.deinit();
    const expected_override = [_][]const u8{
        "sbx", "env", "exec", "-it", "--name", "cli-name", "a.yaml", "b.yaml", "--", "zsh",
    };
    try expectArgvItems(overridden.slice(), &expected_override);

    var omitted = try buildVmArgv(allocator, .{
        .env_paths = &.{"./proj"},
        .agent = "claude",
        .workdir_basename = "My_App",
    }, "bash");
    defer omitted.deinit();
    const expected_omitted = [_][]const u8{
        "sbx", "env", "exec", "-it", "--name", "claude-my-app", "./proj", "--", "bash",
    };
    try expectArgvItems(omitted.slice(), &expected_omitted);

    var merged = try buildVmArgv(allocator, .{
        .env_paths = &.{"./proj"},
        .sbxenv_name = "from-yaml",
    }, "bash");
    defer merged.deinit();
    const expected_merged = [_][]const u8{
        "sbx", "env", "exec", "-it", "./proj", "--", "bash",
    };
    try expectArgvItems(merged.slice(), &expected_merged);
}

test "TRM-PTY-002.S2 toggling or exiting VM restores agent focus with both screens intact" {
    // @integration(TRM-PTY-002.S2#27b8ed7d)
    // @test(TRM-PTY-002.I3#3ffd6efd)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    const agent_handle = manager.agentHandle().?;
    agent_handle.pushOutput("AGENT-SCREEN");
    try manager.guestShortcut();
    const vm_handle = manager.vmHandle().?;
    vm_handle.pushOutput("VM-SCREEN");

    try manager.guestShortcut();
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));

    var agent_buf: [256]u8 = undefined;
    var vm_buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("AGENT-SCREEN", manager.agentScreen(&agent_buf));
    try std.testing.expectEqualStrings("VM-SCREEN", manager.vmScreen(&vm_buf));

    try manager.guestShortcut();
    try std.testing.expectEqual(Focus.vm, manager.currentFocus());
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));

    vm_handle.simulateExit(.{ .code = 0 });
    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .vm_exited => |info| try std.testing.expectEqual(@as(u8, 0), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!manager.hasVm());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expectEqualStrings("AGENT-SCREEN", manager.agentScreen(&agent_buf));
}

test "TRM-PTY-002.S3 exit 127 before input retries once with /bin/sh and reports failure on second 127" {
    // @integration(TRM-PTY-002.S3#d847a841)
    // @test(TRM-PTY-002.I4#821cacf0)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    spawner.vm_exits[0] = .{ .code = 127 };
    spawner.vm_exits[1] = null;
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));
    try expectArgv(spawner.lastOf(.vm), &.{
        "sbx", "env", "exec", "-it", "first.yaml", "second.yaml", "--", "bash",
    });

    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .vm_fallback_started => {},
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 2), spawner.countKind(.vm));
    try std.testing.expectEqual(Focus.vm, manager.currentFocus());
    try expectArgv(spawner.lastOf(.vm), &.{
        "sbx", "env", "exec", "-it", "first.yaml", "second.yaml", "--", "/bin/sh",
    });

    const fallback_handle = manager.vmHandle().?;
    fallback_handle.simulateExit(.{ .code = 127 });
    const second_event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (second_event) {
        .vm_failed => |info| try std.testing.expectEqual(@as(u8, 127), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 2), spawner.countKind(.vm));
    try std.testing.expect(!manager.hasVm());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expectEqual(@as(usize, 1), manager.notificationCount());
}

test "TRM-PTY-002.I4 exit 127 after host input does not retry /bin/sh" {
    // @test(TRM-PTY-002.I4#821cacf0)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    spawner.vm_exits[0] = .{ .code = 127 };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    const vm_handle = manager.vmHandle().?;
    try manager.sendInput("ls\n");
    try std.testing.expectEqual(@as(usize, 1), vm_handle.writeCount());
    var written_buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("ls\n", vm_handle.lastWritten(&written_buf));

    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .vm_failed => |info| try std.testing.expectEqual(@as(u8, 127), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
}

test "TRM-PTY-002.E1 exit 125 skips /bin/sh retry and records sanitized diagnostic" {
    // @test(TRM-PTY-002.E1#6e26e5d4)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    spawner.vm_exits[0] = .{ .code = 125 };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    const vm_handle = manager.vmHandle().?;
    vm_handle.pushOutput("\x1b[31mcould not start shell\x07");

    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .vm_failed => |info| try std.testing.expectEqual(@as(u8, 125), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));
    try std.testing.expect(!manager.hasVm());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expectEqual(@as(usize, 1), manager.notificationCount());
    const notification = manager.latestNotification() orelse return error.TestUnexpectedResult;
    const message = notification.message();
    try std.testing.expect(std.mem.indexOf(u8, message, "125") != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "could not start shell") != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, message, 0x1B) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, message, 0x07) == null);
}

test "TRM-PTY-002.I5 VM exit returns focus to AGENT and preserves overlay return target" {
    // @test(TRM-PTY-002.I5#a76cc70d)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();

    try manager.guestShortcut();
    manager.vmHandle().?.simulateExit(.{ .code = 0 });
    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .vm_exited => {},
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());

    try manager.guestShortcut();
    try manager.enterOverlay(.menu);
    try std.testing.expectEqual(Focus.menu, manager.currentFocus());
    manager.vmHandle().?.simulateExit(.{ .code = 0 });
    _ = manager.tick() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Focus.menu, manager.currentFocus());
    try std.testing.expectEqual(Focus.agent, manager.overlayReturnTarget());
    try std.testing.expect(!manager.hasVm());
    manager.exitOverlay();
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());

    try manager.guestShortcut();
    try manager.enterOverlay(.dialog);
    manager.vmHandle().?.simulateExit(.{ .code = 0 });
    _ = manager.tick() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Focus.dialog, manager.currentFocus());
    try std.testing.expectEqual(Focus.agent, manager.overlayReturnTarget());
}

test "TRM-PTY-002.I6 agent reader continues reading into its VT while VM is active" {
    // @test(TRM-PTY-002.I6#1d5fc6d7)
    const allocator = std.testing.allocator;
    const RealCatSpawner = struct {
        fn spawn(_: ?*anyopaque, alloc: std.mem.Allocator, _: SpawnRequest) Error!*pty.PtyHandle {
            return try pty.PtyHandle.spawn(alloc, .{ .argv = &.{"/bin/cat"} });
        }
    };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = null, .spawnFn = RealCatSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    const agent_handle = manager.agentHandle().?;
    try manager.guestShortcut();
    try std.testing.expectEqual(Focus.vm, manager.currentFocus());

    try agent_handle.write("agent-while-vm\n");
    var buf: [1024]u8 = undefined;
    var elapsed: u64 = 0;
    while (elapsed < 3000) : (elapsed += 10) {
        if (std.mem.indexOf(u8, manager.agentScreen(&buf), "agent-while-vm") != null) break;
        testSleepMs(10);
    }
    try std.testing.expect(std.mem.indexOf(u8, manager.agentScreen(&buf), "agent-while-vm") != null);

    try manager.sendInput("vm-echo\n");
    elapsed = 0;
    while (elapsed < 3000) : (elapsed += 10) {
        if (std.mem.indexOf(u8, manager.vmScreen(&buf), "vm-echo") != null) break;
        testSleepMs(10);
    }
    try std.testing.expect(std.mem.indexOf(u8, manager.vmScreen(&buf), "vm-echo") != null);
}

test "TRM-PTY-002.I4 configured /bin/sh exiting 127 does not retry /bin/sh" {
    // @test(TRM-PTY-002.I4#821cacf0)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    spawner.vm_exits[0] = .{ .code = 127 };
    var context = test_context;
    context.vm_shell = "/bin/sh";
    var manager = Manager.init(allocator, .{
        .context = context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .vm_failed => |info| try std.testing.expectEqual(@as(u8, 127), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));
    try std.testing.expect(!manager.hasVm());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expectEqual(@as(usize, 1), manager.notificationCount());
}

test "TRM-PTY-002.E1 /bin/sh fallback nonzero exit before input is vm_failed with sanitized notification" {
    // @test(TRM-PTY-002.E1#6e26e5d4)
    // @test(TRM-PTY-002.I4#821cacf0)
    const allocator = std.testing.allocator;
    const fallback_codes = [_]u8{ 126, 1 };
    for (fallback_codes) |code| {
        var spawner = FakeSpawner{};
        spawner.vm_exits[0] = .{ .code = 127 };
        spawner.vm_exits[1] = .{ .code = code };
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.guestShortcut();

        const first = manager.tick() orelse return error.TestUnexpectedResult;
        switch (first) {
            .vm_fallback_started => {},
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 2), spawner.countKind(.vm));

        const second = manager.tick() orelse return error.TestUnexpectedResult;
        switch (second) {
            .vm_failed => |info| try std.testing.expectEqual(code, info.code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(!manager.hasVm());
        try std.testing.expectEqual(Focus.agent, manager.currentFocus());
        try std.testing.expectEqual(@as(usize, 1), manager.notificationCount());
        const notification = manager.latestNotification() orelse return error.TestUnexpectedResult;
        const message = notification.message();
        try std.testing.expect(std.mem.indexOf(u8, message, "VM console failed") != null);
        try std.testing.expect(std.mem.indexOfScalar(u8, message, 0x1B) == null);
        try std.testing.expect(std.mem.indexOfScalar(u8, message, 0x07) == null);
    }
}

test "TRM-PTY-002.E1 notification captures tail of >256 output and strips OSC CSI C1 sentinels" {
    // @test(TRM-PTY-002.E1#6e26e5d4)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    spawner.vm_exits[0] = .{ .code = 125 };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    const vm_handle = manager.vmHandle().?;
    const tail_sequence = "\x1b]0;SECRET_OSC\x07\xC2\x9B31mTAIL_DIAG";
    var payload: [400]u8 = @splat('P');
    @memcpy(payload[300 .. 300 + tail_sequence.len], tail_sequence);
    vm_handle.pushOutput(payload[0 .. 300 + tail_sequence.len]);

    const event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (event) {
        .vm_failed => |info| try std.testing.expectEqual(@as(u8, 125), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 1), manager.notificationCount());
    const notification = manager.latestNotification() orelse return error.TestUnexpectedResult;
    const message = notification.message();
    try std.testing.expect(std.mem.indexOf(u8, message, "TAIL_DIAG") != null);
    try std.testing.expect(std.mem.indexOf(u8, message, "SECRET_OSC") == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, message, 0x1B) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, message, 0x07) == null);
    try std.testing.expect(std.mem.indexOf(u8, message, "\xC2\x9B") == null);
}

test "TRM-PTY-001.I1 and TRM-PTY-002.I2 argv builders free partial allocations on OOM" {
    // @test(TRM-PTY-001.I1#b33c773e)
    // @test(TRM-PTY-002.I2#ba9028d7)
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var agent = try buildAgentArgv(allocator, test_context);
            defer agent.deinit();
            var vm = try buildVmArgv(allocator, test_context, test_context.vm_shell);
            defer vm.deinit();
            try std.testing.expect(agent.slice().len > 0);
            try std.testing.expect(vm.slice().len > 0);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

test "TRM-PTY-002.S1 guest shortcut preserves active overlay focus when spawning VM" {
    // @test(TRM-PTY-002.S1#2b577b82)
    // @test(TRM-PTY-002.I5#a76cc70d)
    const allocator = std.testing.allocator;
    const modes = [_]Focus{ .menu, .dialog };
    for (modes) |mode| {
        var spawner = FakeSpawner{};
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.enterOverlay(mode);
        try std.testing.expectEqual(mode, manager.currentFocus());
        try manager.guestShortcut();
        try std.testing.expect(manager.hasVm());
        try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.vm));
        try std.testing.expectEqual(mode, manager.currentFocus());
        try std.testing.expectEqual(Focus.agent, manager.overlayReturnTarget());
        manager.exitOverlay();
        try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    }
}

test "TRM-RND-001.S1 host 120x40 spawns agent 120x39 and VM 98x31 then resizes via TIOCSWINSZ" {
    // @integration(TRM-RND-001.S1#b9f2dbaa)
    // @test(TRM-RND-001.I1#0ad05101)
    // @test(TRM-RND-001.I2#992eb584)
    const allocator = std.testing.allocator;
    const RealPtySpawner = struct {
        fn spawn(_: ?*anyopaque, alloc: std.mem.Allocator, request: SpawnRequest) Error!*pty.PtyHandle {
            return pty.PtyHandle.spawn(alloc, .{
                .argv = &.{"/bin/cat"},
                .rows = request.rows,
                .cols = request.cols,
            });
        }
    };

    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = null, .spawnFn = RealPtySpawner.spawn },
    });
    defer manager.deinit();

    try manager.startAgent();
    const agent_handle = manager.agentHandle().?;
    try std.testing.expectEqual(pty.Size{ .rows = 39, .cols = 120 }, agent_handle.size());
    try std.testing.expectEqual(@as(u16, 120), manager.agentVt().?.cols());
    try std.testing.expectEqual(@as(u16, 39), manager.agentVt().?.rows());

    try manager.guestShortcut();
    const vm_handle = manager.vmHandle().?;
    try std.testing.expectEqual(pty.Size{ .rows = 31, .cols = 98 }, vm_handle.size());

    try manager.resize(30, 100);
    try std.testing.expectEqual(pty.Size{ .rows = 29, .cols = 100 }, agent_handle.size());
    try std.testing.expectEqual(pty.Size{ .rows = 23, .cols = 82 }, vm_handle.size());
    try std.testing.expectEqual(@as(u16, 100), manager.agentVt().?.cols());
    try std.testing.expectEqual(@as(u16, 29), manager.agentVt().?.rows());
    try std.testing.expectEqual(@as(u16, 82), manager.vmVt().?.cols());
    try std.testing.expectEqual(@as(u16, 23), manager.vmVt().?.rows());
    try std.testing.expectEqual(@as(u16, 29), viewport.computeLayout(100, 30).statusRow());
}

test "TRM-RND-001.I4 paste, mouse forwarding, local scrollback, status-row isolation and snap-back" {
    // @test(TRM-RND-001.I4#d56173be)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 24,
        .cols = 80,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();

    for (0..2) |focus_index| {
        if (focus_index == 1) try manager.guestShortcut();
        const handle = if (focus_index == 0) manager.agentHandle().? else manager.vmHandle().?;
        var buf: [256]u8 = undefined;

        handle.pushOutput("\x1b[?2004h");
        try manager.sendPaste("paste-me\nline2");
        try std.testing.expectEqualStrings(
            "\x1b[200~paste-me\nline2\x1b[201~",
            handle.lastWritten(&buf),
        );
        if (focus_index == 1) {
            try std.testing.expect(manager.vm_input_received);
        } else {
            try std.testing.expect(!manager.vm_input_received);
        }

        handle.pushOutput("\x1b[?1000h\x1b[?1006h");
        const before_mouse = handle.writeCount();
        if (focus_index == 1) {
            const margin = try manager.handleMouse(.{
                .col = 1,
                .row = 1,
                .button = .left,
                .action = .press,
            });
            try std.testing.expectEqual(MouseResult.ignored, margin);
            const border = try manager.handleMouse(.{
                .col = 6,
                .row = 2,
                .button = .left,
                .action = .press,
            });
            try std.testing.expectEqual(MouseResult.ignored, border);
            const status = try manager.handleMouse(.{
                .col = 10,
                .row = 23,
                .button = .left,
                .action = .press,
            });
            try std.testing.expectEqual(MouseResult.ignored, status);
            try std.testing.expectEqual(before_mouse, handle.writeCount());
        }
        const click_col: u16 = if (focus_index == 1) 12 else 4;
        const click_row: u16 = if (focus_index == 1) 7 else 3;
        const forwarded = try manager.handleMouse(.{
            .col = click_col,
            .row = click_row,
            .button = .left,
            .action = .press,
        });
        try std.testing.expectEqual(MouseResult.forwarded, forwarded);
        try std.testing.expectEqual(before_mouse + 1, handle.writeCount());
        try std.testing.expectEqualStrings(
            if (focus_index == 1) "\x1b[<0;6;5M" else "\x1b[<0;5;4M",
            handle.lastWritten(&buf),
        );

        const status_bar = try manager.handleMouse(.{
            .col = 4,
            .row = 23,
            .button = .left,
            .action = .press,
        });
        try std.testing.expectEqual(MouseResult.ignored, status_bar);
        try std.testing.expectEqual(before_mouse + 1, handle.writeCount());

        handle.pushOutput("\x1b[?1000l");
        var scroll_payload: std.ArrayList(u8) = .empty;
        defer scroll_payload.deinit(allocator);
        for (0..60) |i| {
            try scroll_payload.print(allocator, "line-{d}\r\n", .{i});
        }
        handle.pushOutput(scroll_payload.items);

        const wheel_col: u16 = if (focus_index == 1) 7 else 1;
        const wheel_row: u16 = if (focus_index == 1) 3 else 1;
        const wheel = try manager.handleMouse(.{
            .col = wheel_col,
            .row = wheel_row,
            .button = .wheel_up,
            .action = .press,
        });
        try std.testing.expectEqual(MouseResult.scrolled, wheel);
        try std.testing.expect(handle.pointer().isScrolledBack());
        try std.testing.expect(manager.handleScrollShortcut(.page_down, true));

        handle.pushOutput("\x1b[?1000h");
        try std.testing.expect(!manager.handleScrollShortcut(.page_up, true));
        handle.pushOutput("\x1b[?1000l");

        try std.testing.expect(manager.handleScrollShortcut(.page_up, true));
        try std.testing.expect(handle.pointer().isScrolledBack());
        const before_key = handle.writeCount();
        try manager.sendInput("k");
        try std.testing.expectEqual(before_key + 1, handle.writeCount());
        try std.testing.expect(!handle.pointer().isScrolledBack());
        try std.testing.expect(manager.handleScrollShortcut(.page_up, true));
        try std.testing.expect(handle.pointer().isScrolledBack());
        try manager.sendPaste("p");
        try std.testing.expect(!handle.pointer().isScrolledBack());
        handle.pushOutput("\x1b[?2004l");
    }

    try manager.enterOverlay(.menu);
    try std.testing.expectError(error.NoActivePty, manager.sendPaste("overlay"));
    try std.testing.expectEqual(MouseResult.ignored, try manager.handleMouse(.{
        .col = 1,
        .row = 1,
        .button = .left,
        .action = .press,
    }));
    try std.testing.expect(!manager.handleScrollShortcut(.page_up, true));
    manager.exitOverlay();
}

test "TRM-RND-001.I7 agentHasOutput tracks first agent byte and resets on replace/relaunch" {
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expect(!manager.agentHasOutput());

    manager.agentHandle().?.pushOutput("x");
    _ = manager.tick();
    try std.testing.expect(manager.agentHasOutput());

    try manager.replaceAgent();
    try std.testing.expect(!manager.agentHasOutput());
    manager.agentHandle().?.pushOutput("y");
    _ = manager.tick();
    try std.testing.expect(manager.agentHasOutput());

    manager.detachAndReapAgentForRecreation();
    try manager.relaunchAgentForRecreation();
    try std.testing.expect(!manager.agentHasOutput());
    manager.agentHandle().?.pushOutput("z");
    _ = manager.tick();
    try std.testing.expect(manager.agentHasOutput());
}

test "TRM-RND-002 lazy VM and split spawns apply exact initial geometry resize" {
    // @test(TRM-RND-002.I1#54c8d61e)
    // @test(TRM-RND-002.I2#fe9becee)
    const allocator = std.testing.allocator;
    const MismatchedSpawner = struct {
        fn spawn(_: ?*anyopaque, a: std.mem.Allocator, _: SpawnRequest) Error!*pty.PtyHandle {
            return pty.PtyHandle.initFakeWithSize(a, null, 3, 5);
        }
    };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = null, .spawnFn = MismatchedSpawner.spawn },
        .split_position = .bottom,
        .split_size_percent = 35,
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try std.testing.expectEqual(pty.Size{ .rows = 31, .cols = 98 }, manager.vmHandle().?.size());
    try manager.toggleSplitVm();
    const layout = viewport.computeSplitLayout(120, 40, .bottom, 35);
    try std.testing.expectEqual(pty.Size{ .rows = layout.split.height, .cols = layout.split.width }, manager.splitHandle().?.size());
}

test "TRM-RND-001.I7 vmHasOutput tracks first VM byte, fallback reset and close/exit/relaunch resets" {
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expect(!manager.vmHasOutput());

    try manager.guestShortcut();
    try std.testing.expect(!manager.vmHasOutput());
    // The thread-safe probe sees output even before tick() runs.
    manager.vmHandle().?.pushOutput("x");
    try std.testing.expect(manager.vmHasOutput());
    _ = manager.tick();
    try std.testing.expect(manager.vmHasOutput());

    // Exit 127 before input spawns the /bin/sh fallback and resets the flag.
    manager.vmHandle().?.simulateExit(.{ .code = 127 });
    const fallback_event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (fallback_event) {
        .vm_fallback_started => {},
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!manager.vmHasOutput());
    manager.vmHandle().?.pushOutput("y");
    _ = manager.tick();
    try std.testing.expect(manager.vmHasOutput());

    manager.closeVmForRecreation();
    try std.testing.expect(!manager.vmHasOutput());

    // Guest shortcut re-spawns; VM exit resets to false.
    try manager.guestShortcut();
    try std.testing.expect(!manager.vmHasOutput());
    manager.vmHandle().?.pushOutput("z");
    _ = manager.tick();
    try std.testing.expect(manager.vmHasOutput());
    manager.vmHandle().?.simulateExit(.{ .code = 0 });
    const exit_event = manager.tick() orelse return error.TestUnexpectedResult;
    switch (exit_event) {
        .vm_exited => {},
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!manager.vmHasOutput());

    // Relaunching the agent also clears any stale VM output state.
    manager.vm_has_output = true;
    manager.detachAndReapAgentForRecreation();
    try manager.relaunchAgentForRecreation();
    try std.testing.expect(!manager.vmHasOutput());
}

test "TRM-RND-001.S4 splash frame precedes live agent viewport after first agent byte" {
    // @integration(TRM-RND-001.S4#68f4281d)
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    const vaxis = @import("vaxis");
    const splash = @import("splash.zig");
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expect(!manager.agentHasOutput());

    var vp = try viewport.Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    var splash_renderer = splash.SplashRenderer.init(allocator);
    defer splash_renderer.deinit();
    const win = vp.window().?;
    try splash_renderer.draw(win, "claude", "claude-demo");

    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    var saw_coral = false;
    var saw_status = false;
    var row: u16 = 0;
    while (row < vp.screen.?.height) : (row += 1) {
        var line: [1024]u8 = undefined;
        var line_len: usize = 0;
        var col: u16 = 0;
        while (col < vp.screen.?.width) : (col += 1) {
            const cell = vp.screen.?.readCell(col, row).?;
            if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) saw_coral = true;
            if (cell.char.grapheme.len > 0 and line_len + cell.char.grapheme.len <= line.len) {
                @memcpy(line[line_len..][0..cell.char.grapheme.len], cell.char.grapheme);
                line_len += cell.char.grapheme.len;
            }
        }
        if (std.mem.indexOf(u8, line[0..line_len], "Starting claude in claude-demo...") != null) saw_status = true;
    }
    try std.testing.expect(saw_coral);
    try std.testing.expect(saw_status);

    manager.agentHandle().?.pushOutput("LIVE-AGENT-BYTES");
    _ = manager.tick();
    try std.testing.expect(manager.agentHasOutput());
    try vp.draw(manager.agentVt().?);
    const first = vp.screen.?.readCell(0, 0).?;
    try std.testing.expectEqualStrings("L", first.char.grapheme);
}

test "TRM-RND-001.S4 VM splash frame precedes live VM viewport after first VM byte" {
    // @integration(TRM-RND-001.S4#68f4281d)
    // @test(TRM-RND-001.I7#45d2e166)
    const allocator = std.testing.allocator;
    const vaxis = @import("vaxis");
    const splash = @import("splash.zig");
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try std.testing.expect(!manager.vmHasOutput());

    var vp = try viewport.Viewport.init(allocator, 120, 40);
    defer vp.deinit();
    var splash_renderer = splash.SplashRenderer.init(allocator);
    defer splash_renderer.deinit();
    const win = vp.window().?;
    try vp.drawFloatingVmFrameWithSplash(
        win,
        manager.agentVt(),
        manager.vmVt(),
        "claude-demo",
        "Alt+G",
        &splash_renderer,
    );

    const rect = viewport.floatingVmRect(120, 40);
    const coral = vaxis.Color{ .rgb = .{ 0xFA, 0x5D, 0x34 } };
    var saw_coral = false;
    var saw_status = false;
    var row: u16 = rect.inner_y;
    while (row < rect.inner_y + rect.inner_h and row < vp.screen.?.height) : (row += 1) {
        var line: [1024]u8 = undefined;
        var line_len: usize = 0;
        var col: u16 = rect.inner_x;
        while (col < rect.inner_x + rect.inner_w and col < vp.screen.?.width) : (col += 1) {
            const cell = vp.screen.?.readCell(col, row).?;
            if (cell.style.fg.eql(coral) or cell.style.bg.eql(coral)) saw_coral = true;
            if (cell.char.grapheme.len > 0 and line_len + cell.char.grapheme.len <= line.len) {
                @memcpy(line[line_len..][0..cell.char.grapheme.len], cell.char.grapheme);
                line_len += cell.char.grapheme.len;
            }
        }
        if (std.mem.indexOf(u8, line[0..line_len], "Starting VM shell in claude-demo...") != null) saw_status = true;
    }
    try std.testing.expect(saw_coral);
    try std.testing.expect(saw_status);
    try std.testing.expect(!vp.screen.?.cursor_vis);

    manager.vmHandle().?.pushOutput("LIVE-VM-BYTES");
    _ = manager.tick();
    try std.testing.expect(manager.vmHasOutput());
    try vp.drawFloatingVmFrameWithSplash(
        win,
        manager.agentVt(),
        manager.vmVt(),
        "claude-demo",
        "Alt+G",
        null,
    );
    const first = vp.screen.?.readCell(rect.inner_x, rect.inner_y).?;
    try std.testing.expectEqualStrings("L", first.char.grapheme);
}

test "TRM-PTY-002.I1 S1 I3 split shortcut lazily spawns independent split_vm PTY with own VT and argv" {
    // @test(TRM-PTY-002.I1#63da2e1e)
    // @integration(TRM-PTY-002.S1#2b577b82)
    // @test(TRM-PTY-002.I3#3ffd6efd)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        .split_position = .bottom,
        .split_size_percent = 35,
    });
    defer manager.deinit();
    try manager.startAgent();
    try std.testing.expectEqual(@as(usize, 0), spawner.countKind(.split_vm));
    try std.testing.expect(!manager.hasSplit());
    try std.testing.expect(!manager.hasSplitVm());
    try std.testing.expect(manager.splitHandle() == null);
    try std.testing.expect(manager.tick() == null);
    try std.testing.expect(manager.tickSplit() == null);
    try std.testing.expectEqual(@as(usize, 0), spawner.countKind(.split_vm));

    try manager.toggleSplitVm();
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.split_vm));
    try std.testing.expect(manager.hasSplit());
    try std.testing.expectEqual(Focus.split, manager.currentFocus());
    try expectArgv(spawner.lastOf(.split_vm), &.{
        "sbx", "env", "exec", "-it", "first.yaml", "second.yaml", "--", "bash",
    });
    try std.testing.expect(manager.splitHandle().? != manager.agentHandle().?);
    try std.testing.expect(manager.splitVt().? != manager.agentVt().?);

    const layout = viewport.computeSplitLayout(120, 40, .bottom, 35);
    try std.testing.expectEqual(pty.Size{ .rows = layout.agent.height, .cols = layout.agent.width }, manager.agentHandle().?.size());
    try std.testing.expectEqual(pty.Size{ .rows = layout.split.height, .cols = layout.split.width }, manager.splitHandle().?.size());
    try std.testing.expectEqual(layout.agent.width, manager.agentVt().?.cols());
    try std.testing.expectEqual(layout.agent.height, manager.agentVt().?.rows());
    try std.testing.expectEqual(layout.split.width, manager.splitVt().?.cols());
    try std.testing.expectEqual(layout.split.height, manager.splitVt().?.rows());
    try std.testing.expectEqual(@as(u16, 120), manager.agentVt().?.cols());

    try manager.guestShortcut();
    try std.testing.expect(manager.hasVm());
    try std.testing.expectEqual(Focus.vm, manager.currentFocus());
    try std.testing.expect(manager.vmHandle().? != manager.splitHandle().?);
    try std.testing.expect(manager.vmVt().? != manager.splitVt().?);

    manager.agentHandle().?.pushOutput("AGENT-SCREEN");
    manager.vmHandle().?.pushOutput("VM-SCREEN");
    manager.splitHandle().?.pushOutput("SPLIT-SCREEN");
    var agent_buf: [256]u8 = undefined;
    var vm_buf: [256]u8 = undefined;
    var split_buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("AGENT-SCREEN", manager.agentScreen(&agent_buf));
    try std.testing.expectEqualStrings("VM-SCREEN", manager.vmScreen(&vm_buf));
    try std.testing.expectEqualStrings("SPLIT-SCREEN", manager.splitScreen(&split_buf));

    // Independent input routing: SPLIT writes only to the split PTY.
    manager.focus = .split;
    const agent_writes = manager.agentHandle().?.writeCount();
    const vm_writes = manager.vmHandle().?.writeCount();
    const split_writes = manager.splitHandle().?.writeCount();
    try manager.sendInput("split-key");
    try std.testing.expectEqual(agent_writes, manager.agentHandle().?.writeCount());
    try std.testing.expectEqual(vm_writes, manager.vmHandle().?.writeCount());
    try std.testing.expectEqual(split_writes + 1, manager.splitHandle().?.writeCount());
    try std.testing.expect(manager.split_vm_input_received);
    try std.testing.expect(!manager.vm_input_received);

    // Toggling split off hides the split pane and resizes agent back to W x (H - 1)
    // without closing the independent split console PTY.
    try manager.toggleSplitVm();
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expect(manager.hasSplit());
    try std.testing.expect(!manager.isSplitVisible());
    try std.testing.expectEqual(pty.Size{ .rows = 39, .cols = 120 }, manager.agentHandle().?.size());
    try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.split_vm));
    try manager.toggleSplitVm();
    try std.testing.expectEqual(Focus.split, manager.currentFocus());
    try std.testing.expect(manager.isSplitVisible());
    try std.testing.expectEqual(pty.Size{ .rows = layout.agent.height, .cols = layout.agent.width }, manager.agentHandle().?.size());
}

test "TRM-RND-001.I1 I2 resizeAll applies exact split geometry to agent, split_vm and floating vm" {
    // @test(TRM-RND-001.I1#0ad05101)
    // @test(TRM-RND-001.I2#992eb584)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        .split_position = .bottom,
        .split_size_percent = 35,
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try manager.toggleSplitVm();

    try std.testing.expectEqual(pty.Size{ .rows = 31, .cols = 98 }, manager.vmHandle().?.size());

    for ([_]config.SplitPosition{ .bottom, .top, .left, .right }) |position| {
        for ([_]u8{ 20, 35, 50, 70 }) |percent| {
            try manager.setSplitSettings(position, percent);
            const layout = viewport.computeSplitLayout(120, 40, position, percent);
            try std.testing.expect(layout.active);
            try std.testing.expectEqual(pty.Size{ .rows = layout.agent.height, .cols = layout.agent.width }, manager.agentHandle().?.size());
            try std.testing.expectEqual(pty.Size{ .rows = layout.split.height, .cols = layout.split.width }, manager.splitHandle().?.size());
            try std.testing.expectEqual(layout.agent.width, manager.agentVt().?.cols());
            try std.testing.expectEqual(layout.agent.height, manager.agentVt().?.rows());
            try std.testing.expectEqual(layout.split.width, manager.splitVt().?.cols());
            try std.testing.expectEqual(layout.split.height, manager.splitVt().?.rows());
            try std.testing.expectEqual(pty.Size{ .rows = 31, .cols = 98 }, manager.vmHandle().?.size());
            try std.testing.expectEqual(@as(u16, 98), manager.vmVt().?.cols());
            try std.testing.expectEqual(@as(u16, 31), manager.vmVt().?.rows());
        }
    }

    // Live setting change through public options + explicit resizeAll.
    manager.options.split_position = .right;
    manager.options.split_size_percent = 60;
    try manager.resizeAll();
    const right_layout = viewport.computeSplitLayout(120, 40, .right, 60);
    try std.testing.expectEqual(pty.Size{ .rows = right_layout.split.height, .cols = right_layout.split.width }, manager.splitHandle().?.size());
    try std.testing.expectEqual(pty.Size{ .rows = right_layout.agent.height, .cols = right_layout.agent.width }, manager.agentHandle().?.size());

    // SIGWINCH resize recomputes every PTY size and VT emulator.
    try manager.setSplitSettings(.bottom, 35);
    try manager.resize(30, 100);
    const resized = viewport.computeSplitLayout(100, 30, .bottom, 35);
    try std.testing.expectEqual(pty.Size{ .rows = resized.agent.height, .cols = resized.agent.width }, manager.agentHandle().?.size());
    try std.testing.expectEqual(pty.Size{ .rows = resized.split.height, .cols = resized.split.width }, manager.splitHandle().?.size());
    try std.testing.expectEqual(pty.Size{ .rows = 23, .cols = 82 }, manager.vmHandle().?.size());
    try std.testing.expectEqual(@as(u16, 82), manager.vmVt().?.cols());
    try std.testing.expectEqual(@as(u16, 23), manager.vmVt().?.rows());
    try std.testing.expectEqual(resized.split.width, manager.splitVt().?.cols());
    try std.testing.expectEqual(resized.split.height, manager.splitVt().?.rows());

    // Min-pane fallback keeps the agent on the full single-pane viewport.
    try manager.resize(12, 40);
    const fallback = viewport.computeSplitLayout(40, 12, .bottom, 35);
    try std.testing.expect(!fallback.active);
    try std.testing.expect(fallback.fallback);
    try std.testing.expectEqual(pty.Size{ .rows = 11, .cols = 40 }, manager.agentHandle().?.size());
    try std.testing.expectEqual(@as(u16, 40), manager.agentVt().?.cols());
    try std.testing.expectEqual(@as(u16, 11), manager.agentVt().?.rows());
    const vm_small = viewport.floatingVmRect(40, 12);
    try std.testing.expectEqual(pty.Size{ .rows = vm_small.inner_h, .cols = vm_small.inner_w }, manager.vmHandle().?.size());

    // Growing back restores active split sizing.
    try manager.resize(40, 120);
    const restored = viewport.computeSplitLayout(120, 40, .bottom, 35);
    try std.testing.expectEqual(pty.Size{ .rows = restored.split.height, .cols = restored.split.width }, manager.splitHandle().?.size());
    try std.testing.expectEqual(pty.Size{ .rows = restored.agent.height, .cols = restored.agent.width }, manager.agentHandle().?.size());
    try std.testing.expectError(error.InvalidArgument, manager.setSplitSettings(.bottom, 19));
    try std.testing.expectError(error.InvalidArgument, manager.setSplitSettings(.bottom, 71));
}

test "TRM-PTY-002.I4 S3 E1 split_vm retries /bin/sh on exit 127 and skips retry on 125" {
    // @integration(TRM-PTY-002.S3#d847a841)
    // @test(TRM-PTY-002.I4#821cacf0)
    // @test(TRM-PTY-002.E1#6e26e5d4)
    const allocator = std.testing.allocator;

    {
        var spawner = FakeSpawner{};
        spawner.split_exits[0] = .{ .code = 127 };
        spawner.split_exits[1] = .{ .code = 125 };
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .rows = 40,
            .cols = 120,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.toggleSplitVm();
        try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.split_vm));
        try expectArgv(spawner.lastOf(.split_vm), &.{
            "sbx", "env", "exec", "-it", "first.yaml", "second.yaml", "--", "bash",
        });
        const first_split = manager.splitHandle().?;
        try std.testing.expect(!manager.splitHasOutput());
        first_split.pushOutput("x");
        try std.testing.expect(manager.splitHasOutput());

        const first_event = manager.tickSplit() orelse return error.TestUnexpectedResult;
        switch (first_event) {
            .split_vm_fallback_started => {},
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 2), spawner.countKind(.split_vm));
        try std.testing.expectEqual(Focus.split, manager.currentFocus());
        try std.testing.expect(!manager.splitHasOutput());
        try expectArgv(spawner.lastOf(.split_vm), &.{
            "sbx", "env", "exec", "-it", "first.yaml", "second.yaml", "--", "/bin/sh",
        });

        manager.splitHandle().?.pushOutput("\x1b[31msplit down\x07");
        const second_event = manager.tickSplit() orelse return error.TestUnexpectedResult;
        switch (second_event) {
            .split_vm_failed => |info| try std.testing.expectEqual(@as(u8, 125), info.code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 2), spawner.countKind(.split_vm));
        try std.testing.expect(!manager.hasSplit());
        try std.testing.expectEqual(Focus.agent, manager.currentFocus());
        try std.testing.expectEqual(@as(usize, 1), manager.notificationCount());
        const note = manager.latestNotification().?.message();
        try std.testing.expect(std.mem.indexOf(u8, note, "125") != null);
        try std.testing.expect(std.mem.indexOf(u8, note, "split down") != null);
        try std.testing.expect(std.mem.indexOfScalar(u8, note, 0x1B) == null);
        try std.testing.expect(std.mem.indexOfScalar(u8, note, 0x07) == null);
    }

    // Exit 127 after host input does not retry.
    {
        var spawner = FakeSpawner{};
        spawner.split_exits[0] = .{ .code = 127 };
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.toggleSplitVm();
        manager.focus = .split;
        try manager.sendInput("ls\n");
        const event = manager.tickSplit() orelse return error.TestUnexpectedResult;
        switch (event) {
            .split_vm_failed => |info| try std.testing.expectEqual(@as(u8, 127), info.code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.split_vm));
        try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    }

    // Configured /bin/sh exiting 127 does not retry itself.
    {
        var spawner = FakeSpawner{};
        spawner.split_exits[0] = .{ .code = 127 };
        var context = test_context;
        context.vm_shell = "/bin/sh";
        var manager = Manager.init(allocator, .{
            .context = context,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.toggleSplitVm();
        const event = manager.tickSplit() orelse return error.TestUnexpectedResult;
        switch (event) {
            .split_vm_failed => |info| try std.testing.expectEqual(@as(u8, 127), info.code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.split_vm));
        try std.testing.expect(!manager.hasSplit());
    }

    // Direct first-attempt exit 125 skips /bin/sh retry and records sanitized diagnostic.
    {
        var spawner = FakeSpawner{};
        spawner.split_exits[0] = .{ .code = 125 };
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .rows = 40,
            .cols = 120,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.toggleSplitVm();
        manager.splitHandle().?.pushOutput("\x1b]0;BAD\x07daemon refused");
        const event = manager.tickSplit() orelse return error.TestUnexpectedResult;
        switch (event) {
            .split_vm_failed => |info| try std.testing.expectEqual(@as(u8, 125), info.code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 1), spawner.countKind(.split_vm));
        try std.testing.expect(!manager.hasSplit());
        try std.testing.expect(!manager.isSplitVisible());
        try std.testing.expectEqual(Focus.agent, manager.currentFocus());
        try std.testing.expectEqual(pty.Size{ .rows = 39, .cols = 120 }, manager.agentHandle().?.size());
        const note = manager.latestNotification().?.message();
        try std.testing.expect(std.mem.indexOf(u8, note, "daemon refused") != null);
        try std.testing.expect(std.mem.indexOf(u8, note, "BAD") == null);
    }

    // tick() reaps an exited split console without swallowing SplitEvent for tickSplit().
    {
        var spawner = FakeSpawner{};
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .rows = 40,
            .cols = 120,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.toggleSplitVm();
        manager.splitHandle().?.simulateExit(.{ .code = 0 });
        try std.testing.expect(manager.tick() == null);
        try std.testing.expect(!manager.hasSplit());
        try std.testing.expect(!manager.isSplitVisible());
        try std.testing.expectEqual(Focus.agent, manager.currentFocus());
        try std.testing.expectEqual(pty.Size{ .rows = 39, .cols = 120 }, manager.agentHandle().?.size());
        const pending = manager.tickSplit() orelse return error.TestUnexpectedResult;
        switch (pending) {
            .split_vm_exited => |info| try std.testing.expectEqual(@as(u8, 0), info.code),
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(manager.tickSplit() == null);
    }
}

test "TRM-PTY-002.I5 split exit returns focus to AGENT and updates overlay return target" {
    // @test(TRM-PTY-002.I5#a76cc70d)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try manager.toggleSplitVm();
    const vm_handle = manager.vmHandle().?;
    vm_handle.pushOutput("VM-KEEP");
    const agent_handle = manager.agentHandle().?;
    agent_handle.pushOutput("AGENT-KEEP");

    // Exiting while focus is SPLIT returns focus to AGENT and leaves VM/AGENT untouched.
    manager.splitHandle().?.simulateExit(.{ .code = 0 });
    const event = manager.tickSplit() orelse return error.TestUnexpectedResult;
    switch (event) {
        .split_vm_exited => |info| try std.testing.expectEqual(@as(u8, 0), info.code),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!manager.hasSplit());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expect(manager.hasVm());
    try std.testing.expect(manager.hasAgent());
    var buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings("VM-KEEP", manager.vmScreen(&buf));
    try std.testing.expectEqualStrings("AGENT-KEEP", manager.agentScreen(&buf));

    // Exiting while focus is VM keeps VM focus and handle alive.
    try manager.toggleSplitVm();
    try std.testing.expectEqual(Focus.split, manager.currentFocus());
    manager.focus = .vm;
    manager.splitHandle().?.simulateExit(.{ .code = 0 });
    _ = manager.tickSplit() orelse return error.TestUnexpectedResult;
    try std.testing.expect(!manager.hasSplit());
    try std.testing.expectEqual(Focus.vm, manager.currentFocus());
    try std.testing.expect(manager.hasVm());

    // In MENU/DIALOG the overlay stays open and return target resets to AGENT.
    try manager.toggleSplitVm();
    try std.testing.expectEqual(Focus.split, manager.currentFocus());
    try manager.enterOverlay(.menu);
    try std.testing.expectEqual(Focus.menu, manager.currentFocus());
    try std.testing.expectEqual(Focus.split, manager.overlayReturnTarget());
    manager.splitHandle().?.simulateExit(.{ .code = 0 });
    _ = manager.tickSplit() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(Focus.menu, manager.currentFocus());
    try std.testing.expectEqual(Focus.agent, manager.overlayReturnTarget());
    manager.exitOverlay();
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    try std.testing.expectEqual(pty.Size{ .rows = 39, .cols = 120 }, manager.agentHandle().?.size());

    // Background floating VM exit while MENU was opened from SPLIT must keep SPLIT return target.
    try manager.toggleSplitVm();
    try std.testing.expectEqual(Focus.split, manager.currentFocus());
    try manager.enterOverlay(.menu);
    try std.testing.expectEqual(Focus.split, manager.overlayReturnTarget());
    manager.vmHandle().?.simulateExit(.{ .code = 0 });
    _ = manager.tick() orelse return error.TestUnexpectedResult;
    try std.testing.expect(!manager.hasVm());
    try std.testing.expectEqual(Focus.menu, manager.currentFocus());
    try std.testing.expectEqual(Focus.split, manager.overlayReturnTarget());
    manager.exitOverlay();
    try std.testing.expectEqual(Focus.split, manager.currentFocus());
}

test "TRM-PTY-002.I5 FLD-REC-001 closeVmForRecreation closes both VMs and shutdownForExit reaps all three PTYs" {
    // @test(TRM-PTY-002.I5#a76cc70d)
    // @test(TRM-PTY-001.I5#d0e4be71)
    const allocator = std.testing.allocator;
    {
        var spawner = FakeSpawner{};
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        });
        defer manager.deinit();
        try manager.startAgent();
        try manager.guestShortcut();
        try manager.toggleSplitVm();
        try std.testing.expect(manager.hasVm());
        try std.testing.expect(manager.hasSplit());
        manager.closeVmForRecreation();
        try std.testing.expect(!manager.hasVm());
        try std.testing.expect(!manager.hasSplit());
        try std.testing.expect(!manager.hasSplitVm());
        try std.testing.expect(manager.hasAgent());
        try std.testing.expectEqual(Focus.agent, manager.currentFocus());
        try std.testing.expect(!manager.splitHasOutput());
        try std.testing.expect(!manager.vmHasOutput());
    }
    {
        var log = HookLog{};
        var spawner = FakeSpawner{};
        var manager = Manager.init(allocator, .{
            .context = test_context,
            .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
            .hooks = .{
                .event_worker_ctx = &log,
                .stop_event_worker = HookLog.stopWorker,
                .host_terminal = log.hostTerminal(),
            },
        });
        defer manager.deinit();
        log.manager_ptr = &manager;
        try manager.startAgent();
        try manager.guestShortcut();
        try manager.toggleSplitVm();
        manager.shutdownForExit();
        try std.testing.expect(!manager.hasAgent());
        try std.testing.expect(!manager.hasVm());
        try std.testing.expect(!manager.hasSplit());
        try std.testing.expect(log.vm_was_null_at_stop);
        try std.testing.expect(log.split_was_null_at_stop);
        try std.testing.expectEqual(@as(usize, 1), log.stop_count);
        try std.testing.expectEqual(@as(usize, 1), log.restore_count);
        try std.testing.expectEqual(@as(usize, 1), log.title_count);
        try std.testing.expect(log.agent_was_null_at_restore);
    }
}

test "TRM-PTY-002.I6 three open PTY reader threads keep reading while SPLIT is active" {
    // @test(TRM-PTY-002.I6#1d5fc6d7)
    const allocator = std.testing.allocator;
    const RealCatSpawner = struct {
        fn spawn(_: ?*anyopaque, alloc: std.mem.Allocator, request: SpawnRequest) Error!*pty.PtyHandle {
            return try pty.PtyHandle.spawn(alloc, .{
                .argv = &.{"/bin/cat"},
                .rows = request.rows,
                .cols = request.cols,
            });
        }
    };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = null, .spawnFn = RealCatSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try manager.toggleSplitVm();
    try std.testing.expectEqual(Focus.split, manager.currentFocus());

    try manager.agentHandle().?.write("agent-while-split\n");
    try manager.vmHandle().?.write("vm-while-split\n");
    try manager.splitHandle().?.write("split-echo\n");

    var buf: [1024]u8 = undefined;
    var elapsed: u64 = 0;
    while (elapsed < 3000) : (elapsed += 10) {
        const agent_ok = std.mem.indexOf(u8, manager.agentScreen(&buf), "agent-while-split") != null;
        const vm_ok = std.mem.indexOf(u8, manager.vmScreen(&buf), "vm-while-split") != null;
        const split_ok = std.mem.indexOf(u8, manager.splitScreen(&buf), "split-echo") != null;
        if (agent_ok and vm_ok and split_ok) break;
        testSleepMs(10);
    }
    try std.testing.expect(std.mem.indexOf(u8, manager.agentScreen(&buf), "agent-while-split") != null);
    try std.testing.expect(std.mem.indexOf(u8, manager.vmScreen(&buf), "vm-while-split") != null);
    try std.testing.expect(std.mem.indexOf(u8, manager.splitScreen(&buf), "split-echo") != null);
}

test "TRM-RND-001.I4 split mouse translation and input routing target only the active split pane" {
    // @test(TRM-RND-001.I4#d56173be)
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 24,
        .cols = 80,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        .split_position = .bottom,
        .split_size_percent = 35,
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.toggleSplitVm();
    const layout = viewport.computeSplitLayout(80, 24, .bottom, 35);
    try std.testing.expect(layout.active);

    const agent_handle = manager.agentHandle().?;
    const split_handle = manager.splitHandle().?;
    agent_handle.pushOutput("\x1b[?1000h\x1b[?1006h");
    split_handle.pushOutput("\x1b[?1000h\x1b[?1006h\x1b[?2004h");
    // Focus is SPLIT after toggle.
    var buf: [128]u8 = undefined;
    const split_before = split_handle.writeCount();
    const agent_before = agent_handle.writeCount();

    const split_click = try manager.handleMouse(.{
        .col = 10,
        .row = layout.split.y + 2,
        .button = .left,
        .action = .press,
    });
    try std.testing.expectEqual(MouseResult.forwarded, split_click);
    try std.testing.expectEqual(split_before + 1, split_handle.writeCount());
    try std.testing.expectEqual(agent_before, agent_handle.writeCount());
    try std.testing.expectEqualStrings("\x1b[<0;11;3M", split_handle.lastWritten(&buf));

    // Clicking the agent pane while SPLIT is focused is ignored.
    const agent_area_click = try manager.handleMouse(.{
        .col = 4,
        .row = 3,
        .button = .left,
        .action = .press,
    });
    try std.testing.expectEqual(MouseResult.ignored, agent_area_click);
    try std.testing.expectEqual(split_before + 1, split_handle.writeCount());

    // Divider and status-bar rows never forward.
    try std.testing.expectEqual(MouseResult.ignored, try manager.handleMouse(.{
        .col = 20,
        .row = layout.divider.y,
        .button = .left,
        .action = .press,
    }));
    try std.testing.expectEqual(MouseResult.ignored, try manager.handleMouse(.{
        .col = 4,
        .row = 23,
        .button = .left,
        .action = .press,
    }));

    // Focusing AGENT while split remains visible translates only clicks inside the agent pane.
    manager.focus = .agent;
    try std.testing.expect(manager.isSplitVisible());
    const agent_click = try manager.handleMouse(.{
        .col = 4,
        .row = 3,
        .button = .left,
        .action = .press,
    });
    try std.testing.expectEqual(MouseResult.forwarded, agent_click);
    try std.testing.expectEqualStrings("\x1b[<0;5;4M", agent_handle.lastWritten(&buf));
    const split_pane_click = try manager.handleMouse(.{
        .col = 10,
        .row = layout.split.y + 2,
        .button = .left,
        .action = .press,
    });
    try std.testing.expectEqual(MouseResult.ignored, split_pane_click);

    // Toggling split hidden restores full-viewport agent sizing and mouse forwarding.
    try manager.toggleSplitVm();
    try std.testing.expect(!manager.isSplitVisible());
    try std.testing.expectEqual(pty.Size{ .rows = 23, .cols = 80 }, agent_handle.size());
    const lower_click = try manager.handleMouse(.{
        .col = 10,
        .row = layout.split.y + 2,
        .button = .left,
        .action = .press,
    });
    try std.testing.expectEqual(MouseResult.forwarded, lower_click);

    // Bracketed paste goes to the split PTY when SPLIT is focused.
    try manager.toggleSplitVm();
    try std.testing.expectEqual(Focus.split, manager.currentFocus());
    try manager.sendPaste("paste-split");
    try std.testing.expectEqualStrings("\x1b[200~paste-split\x1b[201~", split_handle.lastWritten(&buf));
    try std.testing.expect(manager.split_vm_input_received);
    try std.testing.expect(!manager.vm_input_received);
}

test "REVIEW-BUG terminal split fallback leaves hidden split focused and routes input to it" {
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        .split_position = .bottom,
        .split_size_percent = 35,
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.toggleSplitVm();
    try manager.resize(12, 40);
    const fallback = viewport.computeSplitLayout(40, 12, .bottom, 35);
    try std.testing.expect(!fallback.active);
    try std.testing.expect(!manager.isSplitVisible());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
    const agent = manager.agentHandle().?;
    const split = manager.splitHandle().?;
    const before_agent = agent.writeCount();
    const before_split = split.writeCount();
    try manager.sendInput("x");
    try std.testing.expectEqual(before_agent + 1, agent.writeCount());
    try std.testing.expectEqual(before_split, split.writeCount());
}

test "REVIEW-BUG terminal replaceAgent spawns replacement at full viewport despite visible split" {
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
        .split_position = .bottom,
        .split_size_percent = 35,
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.toggleSplitVm();
    const layout = viewport.computeSplitLayout(120, 40, .bottom, 35);
    try std.testing.expect(layout.active);
    try manager.replaceAgent();
    const replacement = manager.agentHandle().?;
    try std.testing.expectEqual(pty.Size{ .rows = layout.agent.height, .cols = layout.agent.width }, replacement.size());
    try std.testing.expectEqual(layout.agent.width, manager.agentVt().?.cols());
    try std.testing.expectEqual(layout.agent.height, manager.agentVt().?.rows());
}

test "REVIEW-BUG terminal pending split event overwrites fallback_started with next exit" {
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    spawner.split_exits[0] = .{ .code = 127 };
    spawner.split_exits[1] = .{ .code = 0 };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.toggleSplitVm();
    try std.testing.expect(manager.tick() == null);
    try std.testing.expect(manager.tick() == null);
    const ev = manager.tickSplit() orelse return error.TestUnexpectedResult;
    switch (ev) {
        .split_vm_fallback_started => {},
        else => return error.TestUnexpectedResult,
    }
}

test "REVIEW-BUG terminal failed split resize leaves agent stuck at split geometry" {
    const allocator = std.testing.allocator;
    const FailSplitResizeSpawner = struct {
        fn spawn(_: ?*anyopaque, alloc: std.mem.Allocator, request: SpawnRequest) Error!*pty.PtyHandle {
            if (request.kind == .split_vm) {
                const handle = try pty.PtyHandle.spawn(alloc, .{ .argv = &.{ "/bin/sleep", "30" } });
                _ = handle.terminate();
                return handle;
            }
            return pty.PtyHandle.initFakeWithSize(alloc, null, request.rows, request.cols);
        }
    };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = null, .spawnFn = FailSplitResizeSpawner.spawn },
        .split_position = .bottom,
        .split_size_percent = 35,
    });
    defer manager.deinit();
    try manager.startAgent();
    const before = manager.agentHandle().?.size();
    try std.testing.expectError(error.NotRunning, manager.openSplitVm());
    try std.testing.expect(!manager.hasSplit());
    try std.testing.expectEqual(before, manager.agentHandle().?.size());
}

test "REVIEW-BUG terminal agent exit leaves focus on dead VM console" {
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{ .next_agent_exit = .{ .code = 0 } };
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.guestShortcut();
    try std.testing.expect(manager.hasVm());
    try std.testing.expectEqual(Focus.vm, manager.currentFocus());
    _ = manager.tick() orelse return error.TestUnexpectedResult;
    try std.testing.expect(!manager.hasVm());
    try std.testing.expect(!manager.hasAgent());
    try std.testing.expectEqual(Focus.agent, manager.currentFocus());
}

test "REVIEW-BUG terminal relaunchAgentForRecreation resets split state but keeps stale split handle" {
    const allocator = std.testing.allocator;
    var spawner = FakeSpawner{};
    var manager = Manager.init(allocator, .{
        .context = test_context,
        .rows = 40,
        .cols = 120,
        .spawner = .{ .ctx = &spawner, .spawnFn = FakeSpawner.spawn },
    });
    defer manager.deinit();
    try manager.startAgent();
    try manager.toggleSplitVm();
    try std.testing.expect(manager.hasSplit());
    manager.detachAndReapAgentForRecreation();
    try manager.relaunchAgentForRecreation();
    try std.testing.expect(!manager.hasSplit());
}

test "REVIEW-BUG terminal buildVmArgv accepts whitespace in vm shell" {
    const allocator = std.testing.allocator;
    if (buildVmArgv(allocator, test_context, "bash -c id")) |argv| {
        var owned = argv;
        owned.deinit();
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidVmShell, err);
    }
}
