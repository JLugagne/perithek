const std = @import("std");
const vaxis = @import("vaxis");
const config = @import("config");
const terminal = @import("terminal");
const focus = @import("focus.zig");
const router_mod = @import("router.zig");
const types = @import("router_types.zig");
const Router = router_mod.Router;
const Manager = router_mod.Manager;
const PortError = router_mod.PortError;
const TerminalPort = router_mod.TerminalPort;
const LifecycleResult = router_mod.LifecycleResult;
const FocusStateView = router_mod.FocusStateView;
const MouseResult = router_mod.MouseResult;
const ScrollKey = router_mod.ScrollKey;
const PtyMouseEvent = router_mod.PtyMouseEvent;
const Notice = router_mod.Notice;
const OverlaySink = router_mod.OverlaySink;
const NoticeKind = router_mod.NoticeKind;
pub const FakeTerminal = struct {
    const BufCap = 16384;

    agent_buf: [BufCap]u8 = @splat(0),
    agent_len: usize = 0,
    agent_write_calls: usize = 0,
    agent_write_attempts: usize = 0,

    vm_buf: [BufCap]u8 = @splat(0),
    vm_len: usize = 0,
    vm_write_calls: usize = 0,
    vm_write_attempts: usize = 0,

    last_paste: [BufCap]u8 = @splat(0),
    last_paste_len: usize = 0,
    paste_calls: usize = 0,

    mouse_calls: usize = 0,
    mouse_result: MouseResult = .forwarded,
    fail_mouse: bool = false,

    scroll_calls: usize = 0,
    scroll_result: bool = true,
    last_scroll_key: ScrollKey = .page_up,

    split_buf: [BufCap]u8 = @splat(0),
    split_len: usize = 0,
    split_write_calls: usize = 0,
    split_write_attempts: usize = 0,

    toggle_calls: usize = 0,
    fail_toggle: bool = false,
    toggle_split_calls: usize = 0,
    fail_toggle_split: bool = false,
    split_present: bool = false,

    active_pty: focus.PtyTarget = .agent,
    vm_present: bool = false,
    agent_present: bool = true,

    fail_writes: bool = false,
    fail_err: PortError = error.WriteFailed,

    script: [32]LifecycleResult = undefined,
    script_len: usize = 0,
    script_pos: usize = 0,
    poll_calls: usize = 0,

    sync_calls: usize = 0,
    last_sync: FocusStateView = .{ .mode = .agent, .return_target = .agent },

    pub fn totalPtyWriteAttempts(self: *const FakeTerminal) usize {
        return self.agent_write_attempts + self.vm_write_attempts + self.split_write_attempts;
    }

    pub fn termPort(self: *FakeTerminal) TerminalPort {
        return .{
            .ctx = self,
            .vtable = &vt_vtable,
        };
    }

    pub fn from(ctx: ?*anyopaque) *FakeTerminal {
        return @ptrCast(@alignCast(ctx.?));
    }

    pub fn recordBuf(buf: []u8, len: *usize, bytes: []const u8) void {
        const room = buf.len - len.*;
        const n = @min(room, bytes.len);
        @memcpy(buf[len.*..][0..n], bytes[0..n]);
        len.* += n;
    }

    pub fn writeInput(ctx: ?*anyopaque, bytes: []const u8) PortError!void {
        const self = from(ctx);
        switch (self.active_pty) {
            .vm => self.vm_write_attempts += 1,
            .split => self.split_write_attempts += 1,
            .agent => self.agent_write_attempts += 1,
        }
        if (self.fail_writes) return self.fail_err;
        switch (self.active_pty) {
            .vm => {
                self.vm_write_calls += 1;
                recordBuf(&self.vm_buf, &self.vm_len, bytes);
            },
            .split => {
                self.split_write_calls += 1;
                recordBuf(&self.split_buf, &self.split_len, bytes);
            },
            .agent => {
                self.agent_write_calls += 1;
                recordBuf(&self.agent_buf, &self.agent_len, bytes);
            },
        }
    }

    pub fn writePaste(ctx: ?*anyopaque, text: []const u8) PortError!void {
        const self = from(ctx);
        if (self.fail_writes) return self.fail_err;
        self.paste_calls += 1;
        recordBuf(&self.last_paste, &self.last_paste_len, text);
    }

    pub fn mouse(ctx: ?*anyopaque, _: PtyMouseEvent) PortError!MouseResult {
        const self = from(ctx);
        if (self.fail_writes or self.fail_mouse) return self.fail_err;
        self.mouse_calls += 1;
        return self.mouse_result;
    }

    pub fn scrollShortcut(ctx: ?*anyopaque, key: ScrollKey, shift: bool) bool {
        const self = from(ctx);
        self.scroll_calls += 1;
        self.last_scroll_key = key;
        return shift and self.scroll_result;
    }

    pub fn toggleGuest(ctx: ?*anyopaque) PortError!void {
        const self = from(ctx);
        if (self.fail_toggle) return error.SpawnFailed;
        self.toggle_calls += 1;
        if (!self.vm_present) self.vm_present = true;
        if (self.active_pty == .vm) {
            self.active_pty = if (self.split_present) .split else .agent;
        } else {
            self.active_pty = .vm;
        }
    }

    pub fn toggleSplit(ctx: ?*anyopaque) PortError!void {
        const self = from(ctx);
        if (self.fail_toggle_split) return error.SpawnFailed;
        self.toggle_split_calls += 1;
        if (!self.split_present) {
            self.split_present = true;
            self.active_pty = .split;
            return;
        }
        self.split_present = false;
        if (self.active_pty == .split) self.active_pty = .agent;
    }

    pub fn splitVisible(ctx: ?*anyopaque) bool {
        return from(ctx).split_present;
    }

    pub fn syncFocus(ctx: ?*anyopaque, view: FocusStateView) PortError!void {
        const self = from(ctx);
        self.sync_calls += 1;
        self.last_sync = view;
        switch (view.mode) {
            .agent => self.active_pty = .agent,
            .vm => self.active_pty = .vm,
            .split => self.active_pty = .split,
            .menu, .dialog => {},
        }
    }

    pub fn pollLifecycle(ctx: ?*anyopaque) PortError!LifecycleResult {
        const self = from(ctx);
        self.poll_calls += 1;
        if (self.script_pos >= self.script_len) return .{};
        const res = self.script[self.script_pos];
        self.script_pos += 1;
        switch (res.kind) {
            .vm_exited, .vm_failed => self.vm_present = false,
            .vm_fallback_started => self.vm_present = true,
            .split_vm_exited, .split_vm_failed => self.split_present = false,
            .split_vm_fallback_started => self.split_present = true,
            .agent_exited => self.agent_present = false,
            .none => {},
        }
        return res;
    }

    pub fn hasVm(ctx: ?*anyopaque) bool {
        return from(ctx).vm_present;
    }

    pub fn hasAgent(ctx: ?*anyopaque) bool {
        return from(ctx).agent_present;
    }

    const vt_vtable = TerminalPort.VTable{
        .writeInput = writeInput,
        .writePaste = writePaste,
        .mouse = mouse,
        .scrollShortcut = scrollShortcut,
        .toggleGuest = toggleGuest,
        .toggleSplit = toggleSplit,
        .splitVisible = splitVisible,
        .syncFocus = syncFocus,
        .pollLifecycle = pollLifecycle,
        .hasVm = hasVm,
        .hasAgent = hasAgent,
    };
};

pub const FakeOverlay = struct {
    key_calls: usize = 0,
    last_key_code: u21 = 0,
    last_key_mods: vaxis.Key.Modifiers = .{},

    paste_calls: usize = 0,
    paste_buf: [16384]u8 = @splat(0),
    paste_len: usize = 0,

    mouse_calls: usize = 0,
    last_mouse_mode: focus.Focus = .menu,

    host_hit: bool = false,
    host_hit_col: u16 = 0,
    host_hit_row: u16 = 0,

    dialog_layer_kind: ?focus.DialogKind = null,
    dialog_layer: ?focus.DialogLayer = null,

    notice_calls: usize = 0,
    kind_counts: [32]usize = @splat(0),

    pub fn sink(self: *FakeOverlay) OverlaySink {
        return .{
            .ctx = self,
            .vtable = &ov_vtable,
        };
    }

    pub fn from(ctx: ?*anyopaque) *FakeOverlay {
        return @ptrCast(@alignCast(ctx.?));
    }

    pub fn dialogKey(ctx: ?*anyopaque, key: vaxis.Key) void {
        const self = from(ctx);
        self.key_calls += 1;
        self.last_key_code = key.codepoint;
        self.last_key_mods = key.mods;
    }

    pub fn dialogPaste(ctx: ?*anyopaque, text: []const u8) void {
        const self = from(ctx);
        self.paste_calls += 1;
        const room = self.paste_buf.len - self.paste_len;
        const n = @min(room, text.len);
        @memcpy(self.paste_buf[self.paste_len..][0..n], text[0..n]);
        self.paste_len += n;
    }

    pub fn overlayMouse(ctx: ?*anyopaque, mode: focus.Focus, _: PtyMouseEvent) void {
        const self = from(ctx);
        self.mouse_calls += 1;
        self.last_mouse_mode = mode;
    }

    pub fn notice(ctx: ?*anyopaque, n: Notice) void {
        const self = from(ctx);
        self.notice_calls += 1;
        const idx = @backingInt(n.kind);
        if (idx < self.kind_counts.len) self.kind_counts[idx] += 1;
    }

    pub fn hostHitTest(ctx: ?*anyopaque, col: u16, row: u16) bool {
        const self = from(ctx);
        self.host_hit_col = col;
        self.host_hit_row = row;
        return self.host_hit;
    }

    pub fn dialogLayer(ctx: ?*anyopaque, kind: focus.DialogKind) ?focus.DialogLayer {
        const self = from(ctx);
        if (self.dialog_layer_kind) |k| {
            if (k == kind) return self.dialog_layer;
        }
        return null;
    }

    pub fn countNotice(self: *const FakeOverlay, kind: NoticeKind) usize {
        return self.kind_counts[@backingInt(kind)];
    }

    pub fn dialogPasteSlice(self: *const FakeOverlay) []const u8 {
        return self.paste_buf[0..self.paste_len];
    }

    const ov_vtable = OverlaySink.VTable{
        .dialogKey = dialogKey,
        .dialogPaste = dialogPaste,
        .overlayMouse = overlayMouse,
        .notice = notice,
        .hostHitTest = hostHitTest,
        .dialogLayer = dialogLayer,
    };
};

pub fn makeRouter(fake_t: *FakeTerminal, fake_o: *FakeOverlay) !Router {
    return Router.init(std.testing.allocator, .{
        .terminal = fake_t.termPort(),
        .overlay = fake_o.sink(),
    });
}

// ============================================================================
// Tests
// ============================================================================

pub const expect = std.testing.expect;
pub const expectEqual = std.testing.expectEqual;
pub const expectEqualStrings = std.testing.expectEqualStrings;
pub const expectError = std.testing.expectError;

pub fn altChar(ch: u21) vaxis.Key {
    return .{ .codepoint = ch, .mods = .{ .alt = true } };
}

pub fn charKey(ch: u21) vaxis.Key {
    return .{ .codepoint = ch };
}

pub fn charByteKey(ch: u21) vaxis.Key {
    return .{ .codepoint = ch };
}

pub const test_mgr_context = terminal.manager.Context{
    .env_paths = &.{ "base.yaml", "override.yaml" },
    .sbxenv_name = "tui-test",
    .agent = "claude",
    .workdir_basename = "proj",
    .vm_shell = "bash",
};

pub const FakeManagerSpawner = struct {
    agent_handles: [8]?*terminal.pty.PtyHandle = @splat(null),
    vm_handles: [8]?*terminal.pty.PtyHandle = @splat(null),
    agent_count: usize = 0,
    vm_count: usize = 0,

    pub fn spawn(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.manager.SpawnRequest) terminal.manager.Error!*terminal.pty.PtyHandle {
        const self: *FakeManagerSpawner = @ptrCast(@alignCast(ctx.?));
        const handle = try terminal.pty.PtyHandle.initFakeWithSize(allocator, null, request.rows, request.cols);
        if (request.kind == .agent) {
            if (self.agent_count < self.agent_handles.len) self.agent_handles[self.agent_count] = handle;
            self.agent_count += 1;
        } else {
            if (self.vm_count < self.vm_handles.len) self.vm_handles[self.vm_count] = handle;
            self.vm_count += 1;
        }
        return handle;
    }
};

pub fn initRealManager(allocator: std.mem.Allocator, mgr: *Manager, spawner: *FakeManagerSpawner) !void {
    mgr.* = Manager.init(allocator, .{
        .context = test_mgr_context,
        .rows = 24,
        .cols = 80,
        .spawner = .{ .ctx = spawner, .spawnFn = FakeManagerSpawner.spawn },
        .stderr_fd = null,
    });
    try mgr.startAgent();
}
