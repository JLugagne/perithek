const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const terminal = @import("terminal");
const focus = @import("focus.zig");
const menu = @import("menu.zig");
const selection_mod = @import("selection.zig");

/// Configured shortcut chord type (`CFG-HST-001`).
pub const Chord = config.shortcut.Chord;
/// Host config type carrying `host_shortcut` and `guest_shortcut`.
pub const HostConfig = config.HostConfig;
/// PTY lifecycle manager type from `terminal` domain.
pub const Manager = terminal.manager.Manager;
/// Viewport mouse event type expected by `Manager.handleMouse`.
pub const PtyMouseEvent = terminal.vt.MouseEvent;
/// Result of `Manager.handleMouse` (`ignored`, `forwarded`, `scrolled`).
pub const MouseResult = terminal.manager.MouseResult;
/// Local scrollback key selector (`page_up`, `page_down`).
pub const ScrollKey = terminal.manager.ScrollKey;

/// Explicit port error set for `TerminalPort` vtable methods.
pub const PortError = error{
    OutOfMemory,
    WriteFailed,
    NotRunning,
    AlreadyClosed,
    NoActivePty,
    SpawnFailed,
    LifecycleFailed,
};

/// Explicit domain error set for public `Router` APIs. Never leaks `anyerror`.
pub const Error = error{
    OutOfMemory,
    DuplicateShortcut,
    InvalidOverlayFocus,
    ExplicitHostUserActionRequired,
    GuestSpawnFailed,
    SplitSpawnFailed,
    LifecycleFailed,
};

/// Maximum retained partial-sequence bytes across `feedHostBytes` calls (bounds memory).
pub const max_pending_bytes: usize = 64 * 1024;
/// Per-chunk bracketed paste byte limit inside `vaxis.Parser` (bounds parser allocations).
pub const parser_paste_limit: usize = 64 * 1024;

/// Bracketed paste start/end markers (DEC 2004).
const bp_start = "\x1b[200~";
const bp_end = "\x1b[201~";
/// Double-ESC paste marker that would otherwise trigger `vaxis.Parser`'s alt-prefix recursion into paste mode.
const double_bp_start = "\x1b" ++ bp_start;
/// Upper bound on retained paste-collection bytes in `pending` (payload <= `parser_paste_limit`).
const max_paste_collect_bytes: usize = parser_paste_limit + bp_start.len + bp_end.len;

/// Active discard mode for an oversized/unterminated sequence until its real terminator arrives.
const DiscardMode = enum {
    none,
    paste,
    osc,
    string,
    csi,
};

/// Lifecycle transition observed from `Manager.tick()`.
pub const LifecycleKind = enum {
    none,
    agent_exited,
    vm_exited,
    vm_failed,
    vm_fallback_started,
    split_vm_exited,
    split_vm_failed,
    split_vm_fallback_started,
};

/// Lifecycle event kind and process exit code reported by the PTY manager.
pub const LifecycleResult = struct {
    kind: LifecycleKind = .none,
    exit_code: u8 = 0,
};

/// Focus and overlay return target pushed to the PTY manager after transitions.
pub const FocusStateView = struct {
    mode: focus.Focus,
    return_target: focus.PtyTarget,
};

/// Runtime vtable port to the PTY manager (`ADR-0002`, keeps TUI free of comptime generics).
pub const TerminalPort = struct {
    ctx: ?*anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        writeInput: *const fn (ctx: ?*anyopaque, bytes: []const u8) PortError!void,
        writePaste: *const fn (ctx: ?*anyopaque, text: []const u8) PortError!void,
        mouse: *const fn (ctx: ?*anyopaque, event: PtyMouseEvent) PortError!MouseResult,
        scrollShortcut: *const fn (ctx: ?*anyopaque, key: ScrollKey, shift: bool) bool,
        toggleGuest: *const fn (ctx: ?*anyopaque) PortError!void,
        toggleSplit: *const fn (ctx: ?*anyopaque) PortError!void = defaultToggleSplit,
        splitVisible: *const fn (ctx: ?*anyopaque) bool = defaultSplitVisible,
        syncFocus: *const fn (ctx: ?*anyopaque, view: FocusStateView) PortError!void,
        pollLifecycle: *const fn (ctx: ?*anyopaque) PortError!LifecycleResult,
        hasVm: *const fn (ctx: ?*anyopaque) bool,
        hasAgent: *const fn (ctx: ?*anyopaque) bool,
    };

    /// Production adapter binding `TerminalPort` to a `terminal.manager.Manager`.
    pub fn fromManager(mgr: *Manager) TerminalPort {
        return .{
            .ctx = mgr,
            .vtable = &manager_vtable,
        };
    }
};

fn mapManagerError(err: terminal.manager.Error) PortError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.WriteFailed => error.WriteFailed,
        error.NotRunning, error.AgentNotRunning, error.VmNotRunning => error.NotRunning,
        error.AlreadyClosed => error.AlreadyClosed,
        error.NoActivePty => error.NoActivePty,
        error.OpenPtyFailed, error.ForkFailed, error.PipeFailed, error.ReaderThreadFailed => error.SpawnFailed,
        error.ResizeFailed,
        error.InvalidArgument,
        error.InvalidEnvPath,
        error.InvalidVmShell,
        error.InvalidSandboxName,
        error.AgentAlreadyRunning,
        error.InvalidOverlayFocus,
        => error.LifecycleFailed,
    };
}

fn mgrFromCtx(ctx: ?*anyopaque) *Manager {
    return @ptrCast(@alignCast(ctx.?));
}

fn mgrWriteInput(ctx: ?*anyopaque, bytes: []const u8) PortError!void {
    mgrFromCtx(ctx).sendInput(bytes) catch |err| return mapManagerError(err);
}

fn mgrWritePaste(ctx: ?*anyopaque, text: []const u8) PortError!void {
    mgrFromCtx(ctx).sendPaste(text) catch |err| return mapManagerError(err);
}

fn mgrMouse(ctx: ?*anyopaque, event: PtyMouseEvent) PortError!MouseResult {
    return mgrFromCtx(ctx).handleMouse(event) catch |err| return mapManagerError(err);
}

fn mgrScrollShortcut(ctx: ?*anyopaque, key: ScrollKey, shift: bool) bool {
    return mgrFromCtx(ctx).handleScrollShortcut(key, shift);
}

fn mgrToggleGuest(ctx: ?*anyopaque) PortError!void {
    mgrFromCtx(ctx).guestShortcut() catch |err| return mapManagerError(err);
}

fn mgrToggleSplit(ctx: ?*anyopaque) PortError!void {
    mgrFromCtx(ctx).toggleSplitVm() catch |err| return mapManagerError(err);
}

fn mgrSplitVisible(ctx: ?*anyopaque) bool {
    return mgrFromCtx(ctx).isSplitVisible();
}

fn mgrSyncFocus(ctx: ?*anyopaque, view: FocusStateView) PortError!void {
    const mgr = mgrFromCtx(ctx);
    mgr.focus = switch (view.mode) {
        .agent => .agent,
        .vm => .vm,
        .split => .split,
        .menu => .menu,
        .dialog => .dialog,
    };
    mgr.overlay_return = switch (view.return_target) {
        .agent => .agent,
        .vm => .vm,
        .split => .split,
    };
}

fn tickManagerLifecycle(mgr: *Manager) LifecycleResult {
    if (mgr.tick()) |ev| {
        return switch (ev) {
            .agent_exited => |info| .{ .kind = .agent_exited, .exit_code = info.code },
            .vm_exited => |info| .{ .kind = .vm_exited, .exit_code = info.code },
            .vm_failed => |info| .{ .kind = .vm_failed, .exit_code = info.code },
            .vm_fallback_started => .{ .kind = .vm_fallback_started, .exit_code = 0 },
        };
    }
    if (mgr.tickSplit()) |split_ev| {
        return switch (split_ev) {
            .split_vm_exited => |info| .{ .kind = .split_vm_exited, .exit_code = info.code },
            .split_vm_failed => |info| .{ .kind = .split_vm_failed, .exit_code = info.code },
            .split_vm_fallback_started => .{ .kind = .split_vm_fallback_started, .exit_code = 0 },
        };
    }
    return .{};
}

fn mgrPollLifecycle(ctx: ?*anyopaque) PortError!LifecycleResult {
    return tickManagerLifecycle(mgrFromCtx(ctx));
}

fn mgrHasVm(ctx: ?*anyopaque) bool {
    return mgrFromCtx(ctx).hasVm();
}

fn mgrHasAgent(ctx: ?*anyopaque) bool {
    return mgrFromCtx(ctx).hasAgent();
}

const manager_vtable = TerminalPort.VTable{
    .writeInput = mgrWriteInput,
    .writePaste = mgrWritePaste,
    .mouse = mgrMouse,
    .scrollShortcut = mgrScrollShortcut,
    .toggleGuest = mgrToggleGuest,
    .toggleSplit = mgrToggleSplit,
    .splitVisible = mgrSplitVisible,
    .syncFocus = mgrSyncFocus,
    .pollLifecycle = mgrPollLifecycle,
    .hasVm = mgrHasVm,
    .hasAgent = mgrHasAgent,
};

fn defaultToggleSplit(_: ?*anyopaque) PortError!void {}
fn defaultSplitVisible(_: ?*anyopaque) bool {
    return false;
}

/// Overlay lifecycle notification kinds delivered to dialog controllers.
pub const NoticeKind = enum {
    menu_opened,
    menu_closed,
    dialog_opened,
    sub_overlay_cancelled,
    dialog_closed,
    recreation_started,
    recreation_retry,
    recreation_finished,
    recreation_failed,
    exit_nonzero,
    background_update,
};

/// Notification to the composition root / dialog controllers (never triggers focus changes itself).
pub const Notice = struct {
    kind: NoticeKind,
    dialog_kind: ?focus.DialogKind = null,
};

/// Port to modal dialog controllers / overlay chrome owned by the composition root.
/// All slices passed to callbacks are borrowed for the duration of the call only.
pub const OverlaySink = struct {
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    pub const VTable = struct {
        dialogKey: *const fn (ctx: ?*anyopaque, key: vaxis.Key) void,
        dialogPaste: *const fn (ctx: ?*anyopaque, text: []const u8) void,
        overlayMouse: *const fn (ctx: ?*anyopaque, mode: focus.Focus, event: PtyMouseEvent) void,
        notice: *const fn (ctx: ?*anyopaque, notice: Notice) void,
        /// Optional host chrome hitbox test (status bar counters + toast cards)
        /// for opening the Approvals dialog on left mouse press.
        hostHitTest: ?*const fn (ctx: ?*anyopaque, col: u16, row: u16) bool = null,
        /// Optional terminal light/dark scheme report (Mode 2031 / CSI ?997n).
        colorScheme: ?*const fn (ctx: ?*anyopaque, scheme: vaxis.Color.Scheme) void = null,
        /// Optional terminal color report (OSC 4/10/11/12).
        colorReport: ?*const fn (ctx: ?*anyopaque, report: vaxis.Color.Report) void = null,
        /// Optional active dialog layer query used to keep focus/layer state
        /// synchronized before key dispatch (e.g. dirty editor guard).
        dialogLayer: ?*const fn (ctx: ?*anyopaque, kind: focus.DialogKind) ?focus.DialogLayer = null,
    };

    pub fn noop() OverlaySink {
        return .{ .ctx = null, .vtable = &noop_overlay_vtable };
    }
};

fn noopVoidKey(_: ?*anyopaque, _: vaxis.Key) void {}
fn noopVoidText(_: ?*anyopaque, _: []const u8) void {}
fn noopVoidMouse(_: ?*anyopaque, _: focus.Focus, _: PtyMouseEvent) void {}
fn noopVoidNotice(_: ?*anyopaque, _: Notice) void {}

const noop_overlay_vtable = OverlaySink.VTable{
    .dialogKey = noopVoidKey,
    .dialogPaste = noopVoidText,
    .overlayMouse = noopVoidMouse,
    .notice = noopVoidNotice,
};

/// Initialization options for `Router` (configured shortcuts and vtable ports).
pub const Options = struct {
    host_shortcut: Chord = config.config.default_host_shortcut,
    guest_shortcut: Chord = config.config.default_guest_shortcut,
    split_shortcut: Chord = config.config.default_split_shortcut,
    focus_up_shortcut: Chord = config.config.default_focus_up_shortcut,
    focus_down_shortcut: Chord = config.config.default_focus_down_shortcut,
    focus_left_shortcut: Chord = config.config.default_focus_left_shortcut,
    focus_right_shortcut: Chord = config.config.default_focus_right_shortcut,
    split_position: config.SplitPosition = config.config.default_split_position,
    terminal: TerminalPort,
    overlay: OverlaySink,
};

/// Semantic host-terminal-input events (`TUI-IN-001`).
pub const Event = union(enum) {
    key: vaxis.Key,
    mouse: PtyMouseEvent,
    paste: []const u8,
};

/// Disposition of a handled host-terminal-input event.
pub const Outcome = enum {
    forwarded_key,
    raw_forwarded,
    local_scroll,
    host_menu_opened,
    host_menu_closed,
    dialog_opened,
    dialog_closed,
    sublayer_cancelled,
    guest_switched_vm,
    guest_switched_agent,
    guest_switched_split,
    split_opened,
    split_closed,
    focus_switched_agent,
    focus_switched_split,
    overlay_key_ignored,
    dialog_key_consumed,
    recreation_retrying,
    exit_pending,
    paste_forwarded,
    paste_delivered_dialog,
    paste_discarded,
    mouse_forwarded,
    mouse_scrolled,
    mouse_ignored,
    mouse_overlay,
    pty_write_blocked_delegated,
    ignored,
};

/// Summary of a raw byte feed through `vaxis.Parser`.
pub const FeedSummary = struct {
    events_handled: usize = 0,
    dropped_bytes: usize = 0,
    pending_bytes: usize = 0,
};

/// Counter/badge update carried by a background event (`SEC-AUT-001` allows counters only).
pub const BackgroundUpdate = union(enum) {
    approval_requested,
    approval_closed,
    notification_only,
    counts: menu.Counts,
    agent_output,
};

/// Error when caller-provided encoding buffer is too small for the encoded key.
pub const EncodeError = error{BufferTooSmall};

const ByteBufWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn byte(w: *ByteBufWriter, b: u8) EncodeError!void {
        if (w.pos >= w.buf.len) return error.BufferTooSmall;
        w.buf[w.pos] = b;
        w.pos += 1;
    }

    fn all(w: *ByteBufWriter, s: []const u8) EncodeError!void {
        if (s.len > w.buf.len - w.pos) return error.BufferTooSmall;
        @memcpy(w.buf[w.pos..][0..s.len], s);
        w.pos += s.len;
    }

    fn csiModTilde(w: *ByteBufWriter, prefix_num: u8, mod: u8) EncodeError!void {
        var tmp: [24]u8 = undefined;
        const s = std.fmt.bufPrint(&tmp, "\x1b[{d};{d}~", .{ prefix_num, mod }) catch return error.BufferTooSmall;
        try w.all(s);
    }
};

fn xtermModParam(mods: vaxis.Key.Modifiers) u8 {
    var m: u8 = 1;
    if (mods.shift) m += 1;
    if (mods.alt) m += 2;
    if (mods.ctrl) m += 4;
    return m;
}

/// Encode a `vaxis.Key` into terminal key bytes (legacy xterm + modifyOtherKeys).
/// Never allocates. Returns slice into `buf`.
pub fn encodeKey(key: vaxis.Key, buf: []u8) EncodeError![]const u8 {
    var w = ByteBufWriter{ .buf = buf };
    const mods = key.mods;
    const cp = key.codepoint;

    switch (cp) {
        vaxis.Key.escape => {
            if (mods.ctrl and !mods.alt) {
                try w.all("\x1b[27;5;27~");
            } else {
                if (mods.alt) try w.byte(0x1b);
                try w.byte(0x1b);
            }
            return w.buf[0..w.pos];
        },
        vaxis.Key.enter, vaxis.Key.kp_enter => {
            if (mods.ctrl or mods.shift) {
                var tmp: [24]u8 = undefined;
                const s = std.fmt.bufPrint(&tmp, "\x1b[27;{d};13~", .{xtermModParam(mods)}) catch return error.BufferTooSmall;
                try w.all(s);
            } else {
                if (mods.alt) try w.byte(0x1b);
                try w.byte(0x0d);
            }
            return w.buf[0..w.pos];
        },
        vaxis.Key.tab => {
            if (mods.shift and !mods.ctrl and !mods.alt) {
                try w.all("\x1b[Z");
            } else if (!mods.shift and !mods.ctrl and !mods.alt) {
                try w.byte('\t');
            } else if (mods.alt and !mods.ctrl and !mods.shift) {
                try w.all("\x1b\t");
            } else {
                var tmp: [24]u8 = undefined;
                const s = std.fmt.bufPrint(&tmp, "\x1b[27;{d};9~", .{xtermModParam(mods)}) catch return error.BufferTooSmall;
                try w.all(s);
            }
            return w.buf[0..w.pos];
        },
        vaxis.Key.backspace => {
            if (mods.alt) try w.byte(0x1b);
            try w.byte(if (mods.ctrl) 0x08 else 0x7f);
            return w.buf[0..w.pos];
        },
        vaxis.Key.page_up, vaxis.Key.page_down, vaxis.Key.insert, vaxis.Key.delete => {
            const num: u8 = switch (cp) {
                vaxis.Key.page_up => 5,
                vaxis.Key.page_down => 6,
                vaxis.Key.insert => 2,
                else => 3,
            };
            if (mods.shift or mods.alt or mods.ctrl) {
                try w.csiModTilde(num, xtermModParam(mods));
            } else {
                var tmp: [16]u8 = undefined;
                const s = std.fmt.bufPrint(&tmp, "\x1b[{d}~", .{num}) catch return error.BufferTooSmall;
                try w.all(s);
            }
            return w.buf[0..w.pos];
        },
        vaxis.Key.up, vaxis.Key.down, vaxis.Key.right, vaxis.Key.left, vaxis.Key.home, vaxis.Key.end => {
            const letter: u8 = switch (cp) {
                vaxis.Key.up => 'A',
                vaxis.Key.down => 'B',
                vaxis.Key.right => 'C',
                vaxis.Key.left => 'D',
                vaxis.Key.home => 'H',
                else => 'F',
            };
            if (mods.shift or mods.alt or mods.ctrl) {
                var tmp: [20]u8 = undefined;
                const s = std.fmt.bufPrint(&tmp, "\x1b[1;{d}{c}", .{ xtermModParam(mods), letter }) catch return error.BufferTooSmall;
                try w.all(s);
            } else {
                const seq = [_]u8{ 0x1b, '[', letter };
                try w.all(&seq);
            }
            return w.buf[0..w.pos];
        },
        vaxis.Key.f1, vaxis.Key.f2, vaxis.Key.f3, vaxis.Key.f4 => {
            const letter: u8 = switch (cp) {
                vaxis.Key.f1 => 'P',
                vaxis.Key.f2 => 'Q',
                vaxis.Key.f3 => 'R',
                else => 'S',
            };
            if (mods.shift or mods.alt or mods.ctrl) {
                var tmp: [20]u8 = undefined;
                const s = std.fmt.bufPrint(&tmp, "\x1b[1;{d}{c}", .{ xtermModParam(mods), letter }) catch return error.BufferTooSmall;
                try w.all(s);
            } else {
                const seq = [_]u8{ 0x1b, 'O', letter };
                try w.all(&seq);
            }
            return w.buf[0..w.pos];
        },
        vaxis.Key.f5, vaxis.Key.f6, vaxis.Key.f7, vaxis.Key.f8, vaxis.Key.f9, vaxis.Key.f10, vaxis.Key.f11, vaxis.Key.f12 => {
            const codes = [_]u8{ 15, 17, 18, 19, 20, 21, 23, 24 };
            const idx: usize = @intCast(cp - vaxis.Key.f5);
            const num = codes[idx];
            if (mods.shift or mods.alt or mods.ctrl) {
                try w.csiModTilde(num, xtermModParam(mods));
            } else {
                var tmp: [16]u8 = undefined;
                const s = std.fmt.bufPrint(&tmp, "\x1b[{d}~", .{num}) catch return error.BufferTooSmall;
                try w.all(s);
            }
            return w.buf[0..w.pos];
        },
        else => {},
    }

    // Unhandled Kitty/vaxis BMP Private Use Area functional/modifier codepoints (0xE000..0xF8FF)
    // with no generated text must never leak UTF-8 PUA bytes or bogus CSI sequences to the PTY:
    if (cp >= 0xE000 and cp <= 0xF8FF) {
        const has_text = if (key.text) |t| t.len > 0 else false;
        if (!has_text) return "";
    }

    // Text generated by the key event (verbatim graphemes, Unicode, shifted punctuation).
    if (!mods.ctrl) {
        if (key.text) |t| {
            if (t.len > 0) {
                if (mods.alt) try w.byte(0x1b);
                try w.all(t);
                return w.buf[0..w.pos];
            }
        }
    }

    if (mods.ctrl) {
        // Raw C0 control codepoint supplied directly:
        if (cp < 0x20 and cp != 0x1b) {
            if (mods.alt) try w.byte(0x1b);
            try w.byte(@intCast(cp));
            return w.buf[0..w.pos];
        }
        var ctrl_byte: ?u8 = null;
        if (cp < 128) {
            const c: u8 = @intCast(cp);
            const lower = std.ascii.toLower(c);
            if (lower >= 'a' and lower <= 'z') {
                ctrl_byte = lower - 'a' + 1;
            } else switch (c) {
                ' ', '@' => ctrl_byte = 0x00,
                '[' => ctrl_byte = 0x1b,
                '\\' => ctrl_byte = 0x1c,
                ']' => ctrl_byte = 0x1d,
                '^', '~' => ctrl_byte = 0x1e,
                '_', '-', '/' => ctrl_byte = 0x1f,
                '?', '8' => ctrl_byte = 0x7f,
                else => {},
            }
        }
        if (ctrl_byte) |b| {
            if (mods.alt) try w.byte(0x1b);
            try w.byte(b);
            return w.buf[0..w.pos];
        }
        // Non-legacy Ctrl chord -> xterm modifyOtherKeys CSI 27 ; mod ; codepoint ~:
        var tmp: [32]u8 = undefined;
        const s = std.fmt.bufPrint(&tmp, "\x1b[27;{d};{d}~", .{ xtermModParam(mods), cp }) catch return error.BufferTooSmall;
        try w.all(s);
        return w.buf[0..w.pos];
    }

    if (cp == vaxis.Key.multicodepoint or cp > 0x10ffff) return "";
    const effective_cp: u21 = if (mods.shift) key.shifted_codepoint orelse cp else cp;
    if (mods.alt) try w.byte(0x1b);
    if (effective_cp < 128) {
        var c: u8 = @intCast(effective_cp);
        if (mods.shift and std.ascii.isLower(c)) c = std.ascii.toUpper(c);
        try w.byte(c);
        return w.buf[0..w.pos];
    }
    var utf8_buf: [4]u8 = undefined;
    const n = std.unicode.utf8Encode(@intCast(effective_cp), &utf8_buf) catch return "";
    try w.all(utf8_buf[0..n]);
    return w.buf[0..w.pos];
}

/// Match a configured `shortcut.Chord` against a `vaxis.Key` (caps/num lock ignored).
pub fn matchChord(key: vaxis.Key, chord: Chord) bool {
    if (key.mods.super or key.mods.hyper or key.mods.meta) return false;
    switch (chord.modifier) {
        .alt => if (!key.mods.alt or key.mods.ctrl or key.mods.shift) return false,
        .ctrl => if (!key.mods.ctrl or key.mods.alt or key.mods.shift) return false,
        .shift => if (!key.mods.shift or key.mods.alt or key.mods.ctrl) return false,
    }
    if (chord.key.arrow) |arrow| {
        const expected = switch (arrow) {
            .up => vaxis.Key.up,
            .down => vaxis.Key.down,
            .left => vaxis.Key.left,
            .right => vaxis.Key.right,
        };
        return key.codepoint == expected;
    }
    return switch (chord.key.kind) {
        .char => key.codepoint < 128 and
            std.ascii.toLower(@intCast(key.codepoint)) == std.ascii.toLower(chord.key.value),
        .space => key.codepoint == vaxis.Key.space,
        .tab => key.codepoint == vaxis.Key.tab,
        .enter => key.codepoint == vaxis.Key.enter,
        .function => chord.key.value >= 1 and chord.key.value <= 12 and
            key.codepoint == vaxis.Key.f1 + @as(u21, chord.key.value - 1),
    };
}

fn isPlainEscape(key: vaxis.Key) bool {
    return key.codepoint == vaxis.Key.escape and
        !key.mods.shift and !key.mods.ctrl and !key.mods.alt and
        !key.mods.super and !key.mods.hyper and !key.mods.meta;
}

fn isPlainChar(key: vaxis.Key) bool {
    return !key.mods.ctrl and !key.mods.alt and !key.mods.shift and
        !key.mods.super and !key.mods.hyper and !key.mods.meta and
        key.codepoint >= 0x20 and key.codepoint < 0x7f;
}

fn isLocalScrollKey(key: vaxis.Key) bool {
    if (key.codepoint != vaxis.Key.page_up and key.codepoint != vaxis.Key.page_down) return false;
    return key.mods.shift and !key.mods.ctrl and !key.mods.alt and
        !key.mods.super and !key.mods.hyper and !key.mods.meta;
}

fn isWriteLifecycleError(err: PortError) bool {
    return switch (err) {
        error.WriteFailed, error.NotRunning, error.AlreadyClosed, error.NoActivePty => true,
        else => false,
    };
}

fn convertMouse(m: vaxis.Mouse) ?PtyMouseEvent {
    if (m.col < 0 or m.row < 0) return null;
    const button: terminal.vt.MouseButton = switch (m.button) {
        .left => .left,
        .middle => .middle,
        .right => .right,
        .none => .none,
        .wheel_up => .wheel_up,
        .wheel_down => .wheel_down,
        .wheel_left => .wheel_left,
        .wheel_right => .wheel_right,
        .button_8, .button_9, .button_10, .button_11 => .none,
    };
    const action: terminal.vt.MouseAction = switch (m.type) {
        .press => .press,
        .release => .release,
        .motion, .drag => .motion,
    };
    return .{
        .col = @intCast(m.col),
        .row = @intCast(m.row),
        .button = button,
        .action = action,
        .mods = .{ .shift = m.mods.shift, .alt = m.mods.alt, .ctrl = m.mods.ctrl },
    };
}

/// Host-terminal-input ingress router (`TUI-IN-001`, `TUI-NAV-001`, `TUI-NAV-002`).
/// @implements(TUI-NAV-002#8a0e4af1)
pub const Router = struct {
    allocator: std.mem.Allocator,
    focus: focus.FocusMachine = .{},
    menu_model: menu.MenuModel,
    terminal: TerminalPort,
    overlay: OverlaySink,
    host_chord: Chord,
    guest_chord: Chord,
    split_chord: Chord,
    focus_up_chord: Chord,
    focus_down_chord: Chord,
    focus_left_chord: Chord,
    focus_right_chord: Chord,
    split_position: config.SplitPosition = config.config.default_split_position,
    parser: vaxis.Parser = .{},
    selection: selection_mod.TextSelection = .{},
    pending: std.ArrayList(u8) = .empty,
    discard_mode: DiscardMode = .none,
    discard_pos: usize = 0,
    paste_match: usize = 0,
    paste_scan_rel: ?usize = null,
    osc_scan_rel: ?usize = null,

    agent_write_blocked: bool = false,
    vm_write_blocked: bool = false,
    split_write_blocked: bool = false,
    pty_write_attempts: usize = 0,
    background_events_handled: usize = 0,

    /// Create a `Router`; rejects duplicate shortcut chords across all seven bindings (`CFG-HST-001.I5`).
    pub fn init(allocator: std.mem.Allocator, options: Options) Error!Router {
        const chords = [_]Chord{
            options.host_shortcut,
            options.guest_shortcut,
            options.split_shortcut,
            options.focus_up_shortcut,
            options.focus_down_shortcut,
            options.focus_left_shortcut,
            options.focus_right_shortcut,
        };
        for (chords, 0..) |a, i| {
            for (chords[i + 1 ..]) |b| {
                if (a.eql(b)) return error.DuplicateShortcut;
            }
        }
        var self = Router{
            .allocator = allocator,
            .menu_model = menu.MenuModel.init(allocator),
            .terminal = options.terminal,
            .overlay = options.overlay,
            .host_chord = options.host_shortcut,
            .guest_chord = options.guest_shortcut,
            .split_chord = options.split_shortcut,
            .focus_up_chord = options.focus_up_shortcut,
            .focus_down_chord = options.focus_down_shortcut,
            .focus_left_chord = options.focus_left_shortcut,
            .focus_right_chord = options.focus_right_shortcut,
            .split_position = options.split_position,
        };
        self.focus.split_position = options.split_position;
        self.parser.paste_limit = parser_paste_limit;
        self.syncPorts() catch |err| {
            self.deinit();
            return err;
        };
        return self;
    }

    /// Convenience constructor binding a `terminal.manager.Manager` and `HostConfig` shortcuts.
    pub fn initForManager(allocator: std.mem.Allocator, mgr: *Manager, cfg: HostConfig, overlay: OverlaySink) Error!Router {
        return init(allocator, .{
            .host_shortcut = cfg.host_shortcut,
            .guest_shortcut = cfg.guest_shortcut,
            .split_shortcut = cfg.split_shortcut,
            .focus_up_shortcut = cfg.focus_up_shortcut,
            .focus_down_shortcut = cfg.focus_down_shortcut,
            .focus_left_shortcut = cfg.focus_left_shortcut,
            .focus_right_shortcut = cfg.focus_right_shortcut,
            .split_position = cfg.split_position,
            .terminal = .fromManager(mgr),
            .overlay = overlay,
        });
    }

    /// Snapshot of the seven live shortcut bindings.
    pub const ShortcutBindings = struct {
        host_shortcut: Chord,
        guest_shortcut: Chord,
        split_shortcut: Chord,
        focus_up_shortcut: Chord,
        focus_down_shortcut: Chord,
        focus_left_shortcut: Chord,
        focus_right_shortcut: Chord,
    };

    /// Read the current live shortcut bindings.
    pub fn shortcuts(self: *const Router) ShortcutBindings {
        return .{
            .host_shortcut = self.host_chord,
            .guest_shortcut = self.guest_chord,
            .split_shortcut = self.split_chord,
            .focus_up_shortcut = self.focus_up_chord,
            .focus_down_shortcut = self.focus_down_chord,
            .focus_left_shortcut = self.focus_left_chord,
            .focus_right_shortcut = self.focus_right_chord,
        };
    }

    /// Replace live shortcut bindings and split edge after validation (`[c]` Settings).
    pub fn updateSettings(self: *Router, bindings: ShortcutBindings, split_position: config.SplitPosition) Error!void {
        const chords = [_]Chord{
            bindings.host_shortcut,
            bindings.guest_shortcut,
            bindings.split_shortcut,
            bindings.focus_up_shortcut,
            bindings.focus_down_shortcut,
            bindings.focus_left_shortcut,
            bindings.focus_right_shortcut,
        };
        for (chords, 0..) |a, i| {
            for (chords[i + 1 ..]) |b| {
                if (a.eql(b)) return error.DuplicateShortcut;
            }
        }
        self.host_chord = bindings.host_shortcut;
        self.guest_chord = bindings.guest_shortcut;
        self.split_chord = bindings.split_shortcut;
        self.focus_up_chord = bindings.focus_up_shortcut;
        self.focus_down_chord = bindings.focus_down_shortcut;
        self.focus_left_chord = bindings.focus_left_shortcut;
        self.focus_right_chord = bindings.focus_right_shortcut;
        self.split_position = split_position;
        self.focus.split_position = split_position;
    }

    /// Free pending input bytes and release partial sequences held by `vaxis.Parser`.
    pub fn deinit(self: *Router) void {
        self.parser.deinit();
        self.pending.deinit(self.allocator);
        self.pending = .empty;
        self.menu_model.deinit();
    }

    /// Current focus mode (`agent`, `vm`, `menu`, `dialog`).
    pub fn currentFocus(self: *const Router) focus.Focus {
        return self.focus.currentFocus();
    }

    /// PTY target overlays will return to on close.
    pub fn returnTarget(self: *const Router) focus.PtyTarget {
        return self.focus.returnTarget();
    }

    /// Current configured split edge used for directional focus routing.
    pub fn splitPosition(self: *const Router) config.SplitPosition {
        return self.split_position;
    }

    /// True when exit was requested (`q` in recovery error, or agent PTY exit).
    pub fn exitRequested(self: *const Router) bool {
        return self.focus.exit_requested;
    }

    /// Requested process exit code (non-zero for recovery-error Exit; agent code for agent exit).
    pub fn exitCode(self: *const Router) u8 {
        return self.focus.exit_code;
    }

    /// Compute current layout geometry (no sidebar; on-demand overlays only).
    pub fn chromeLayout(self: *const Router, host_cols: u16, host_rows: u16) menu.ChromeLayout {
        return menu.computeChromeLayout(host_cols, host_rows, self.focus.mode, self.focus.dialog);
    }

    /// Unified `TUI-IN-001` host-terminal-input event entry point.
    /// @implements(TUI-IN-001#16c951b8)
    pub fn handleEvent(self: *Router, event: Event) Error!Outcome {
        return switch (event) {
            .key => |k| self.handleKey(k),
            .mouse => |m| self.handleMouse(m),
            .paste => |p| self.handlePaste(p),
        };
    }

    fn classifyKey(self: *const Router, key: vaxis.Key) focus.KeyInput {
        if (matchChord(key, self.host_chord)) return .{ .class = .host_shortcut };
        if (matchChord(key, self.guest_chord)) return .{ .class = .guest_shortcut };
        if (matchChord(key, self.split_chord)) return .{ .class = .split_shortcut };
        if (matchChord(key, self.focus_up_chord)) return .{ .class = .focus_up };
        if (matchChord(key, self.focus_down_chord)) return .{ .class = .focus_down };
        if (matchChord(key, self.focus_left_chord)) return .{ .class = .focus_left };
        if (matchChord(key, self.focus_right_chord)) return .{ .class = .focus_right };
        if (isPlainEscape(key)) return .{ .class = .escape };
        if (isPlainChar(key)) return .{ .class = .char, .ch = @intCast(key.codepoint) };
        return .{ .class = .other };
    }

    fn isShortcutClass(class: focus.KeyClass) bool {
        return switch (class) {
            .host_shortcut, .guest_shortcut, .split_shortcut, .focus_up, .focus_down, .focus_left, .focus_right => true,
            .escape, .char, .other => false,
        };
    }

    fn isDirectionalClass(class: focus.KeyClass) bool {
        return switch (class) {
            .focus_up, .focus_down, .focus_left, .focus_right => true,
            .host_shortcut, .guest_shortcut, .split_shortcut, .escape, .char, .other => false,
        };
    }

    fn applyDesiredDialogLayer(self: *Router, desired: focus.DialogLayer) void {
        const dlg = &(self.focus.dialog orelse return);
        if (dlg.layer == .recreating or dlg.layer == .recovery_error) return;
        switch (desired) {
            .root => {
                if (dlg.layer == .sub_form or dlg.layer == .confirm or dlg.layer == .nested) dlg.layer = .root;
            },
            .sub_form => {
                if (dlg.layer == .root or dlg.layer == .confirm or dlg.layer == .nested) dlg.layer = .sub_form;
            },
            .confirm => {
                if (dlg.layer == .root or dlg.layer == .sub_form or dlg.layer == .nested) dlg.layer = .confirm;
            },
            .nested => {
                if (dlg.layer == .root or dlg.layer == .sub_form or dlg.layer == .confirm) dlg.layer = .nested;
            },
            .recreating, .recovery_error => dlg.layer = desired,
        }
    }

    /// @implements(TUI-NAV-001.I1#8b86f976)
    /// @implements(TUI-NAV-001.I8#020bb9bb)
    /// @implements(TUI-NAV-002.I1#032452be)
    /// @implements(TUI-NAV-002.I2#cd081616)
    /// @implements(TUI-NAV-002.I3#e3286364)
    /// @implements(TUI-SEL-001.I5#6486ebec)
    pub fn handleKey(self: *Router, key: vaxis.Key) Error!Outcome {
        self.selection.cancel();
        const prev_focus = self.focus;
        var settings_recording = false;

        if (self.focus.mode == .dialog and self.focus.dialog != null) {
            const dialog_kind = self.focus.dialog.?.kind;
            if (self.overlay.vtable.dialogLayer) |get_layer| {
                if (get_layer(self.overlay.ctx, dialog_kind)) |desired| {
                    self.applyDesiredDialogLayer(desired);
                    if (dialog_kind == .settings and desired == .sub_form) settings_recording = true;
                }
            }
        }

        // While recording a shortcut inside Settings, every chord (including
        // configured navigation shortcuts and Esc) goes straight to the modal.
        if (settings_recording) {
            if (self.focus.exit_requested or self.focus.session_ended) return .overlay_key_ignored;
            self.overlay.vtable.dialogKey(self.overlay.ctx, key);
            if (self.overlay.vtable.dialogLayer) |get_layer| {
                if (get_layer(self.overlay.ctx, .settings)) |desired| {
                    self.applyDesiredDialogLayer(desired);
                }
            }
            return .dialog_key_consumed;
        }

        var kinput = self.classifyKey(key);
        if (isDirectionalClass(kinput.class)) {
            const split_visible = self.terminal.vtable.splitVisible(self.terminal.ctx);
            const pty_mode = self.focus.mode == .agent or self.focus.mode == .vm or self.focus.mode == .split;
            if (!(split_visible and pty_mode)) {
                if (!pty_mode) return .overlay_key_ignored;
                kinput = .{ .class = .other };
            }
        }

        // Local VT scrollback interception (only in AGENT/VM/SPLIT, never for shortcuts).
        if (!isShortcutClass(kinput.class) and
            (self.focus.mode == .agent or self.focus.mode == .vm or self.focus.mode == .split) and isLocalScrollKey(key))
        {
            const sk: ScrollKey = if (key.codepoint == vaxis.Key.page_up) .page_up else .page_down;
            if (self.terminal.vtable.scrollShortcut(self.terminal.ctx, sk, true)) {
                return .local_scroll;
            }
        }

        const decision = self.focus.handleKey(kinput);
        switch (decision) {
            .forward_to_pty => {
                if (self.focus.mode != .agent and self.focus.mode != .vm and self.focus.mode != .split) return .overlay_key_ignored;
                if (self.focus.session_ended) {
                    try self.pollLifecycleAndApply();
                    return .pty_write_blocked_delegated;
                }
                var kbuf: [64]u8 = undefined;
                var heap_buf: ?[]u8 = null;
                defer if (heap_buf) |hb| self.allocator.free(hb);

                const bytes: []const u8 = encodeKey(key, &kbuf) catch |err| switch (err) {
                    error.BufferTooSmall => blk: {
                        const text_len: usize = if (key.text) |t| t.len else 32;
                        const hb = try self.allocator.alloc(u8, text_len + 32);
                        heap_buf = hb;
                        const encoded = encodeKey(key, hb) catch return error.LifecycleFailed;
                        break :blk encoded;
                    },
                };
                if (bytes.len == 0) return .ignored;
                if (try self.writeActivePty(bytes)) return .forwarded_key;
                return .pty_write_blocked_delegated;
            },
            .open_menu => {
                self.ensureReturnTargetAlive();
                try self.syncPorts();
                self.notify(.menu_opened, null);
                return .host_menu_opened;
            },
            .close_menu => {
                self.ensureReturnTargetAlive();
                try self.syncPorts();
                self.notify(.menu_closed, null);
                return .host_menu_closed;
            },
            .open_dialog => {
                const kind = self.focus.dialog.?.kind;
                if (kind == .approvals) self.menu_model.resetUnread();
                try self.syncPorts();
                self.notify(.dialog_opened, kind);
                return .dialog_opened;
            },
            .close_dialog => {
                const closed_kind: ?focus.DialogKind = if (prev_focus.dialog) |d| d.kind else null;
                self.ensureReturnTargetAlive();
                try self.syncPorts();
                self.notify(.dialog_closed, closed_kind);
                return .dialog_closed;
            },
            .cancel_sublayer => {
                const kind: ?focus.DialogKind = if (self.focus.dialog) |d| d.kind else null;
                try self.syncPorts();
                self.notify(.sub_overlay_cancelled, kind);
                return .sublayer_cancelled;
            },
            .guest_to_vm, .guest_to_agent, .guest_to_split => {
                self.terminal.vtable.toggleGuest(self.terminal.ctx) catch |err| {
                    self.focus = prev_focus;
                    try self.syncPorts();
                    try self.pollLifecycleAndApply();
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        else => error.GuestSpawnFailed,
                    };
                };
                if (decision == .guest_to_vm) {
                    self.vm_write_blocked = false;
                    if (!self.terminal.vtable.hasVm(self.terminal.ctx)) self.focus.onVmExited();
                }
                self.ensureReturnTargetAlive();
                try self.syncPorts();
                return switch (decision) {
                    .guest_to_vm => .guest_switched_vm,
                    .guest_to_split => .guest_switched_split,
                    else => .guest_switched_agent,
                };
            },
            .split_to_split, .split_to_agent => {
                self.terminal.vtable.toggleSplit(self.terminal.ctx) catch |err| {
                    self.focus = prev_focus;
                    try self.syncPorts();
                    try self.pollLifecycleAndApply();
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        else => error.SplitSpawnFailed,
                    };
                };
                const visible_after = self.terminal.vtable.splitVisible(self.terminal.ctx);
                if (!visible_after) {
                    if (self.focus.mode == .split) self.focus.onSplitExited();
                } else if (decision == .split_to_split) {
                    self.split_write_blocked = false;
                }
                self.ensureReturnTargetAlive();
                try self.syncPorts();
                return if (self.focus.mode == .split and visible_after) .split_opened else .split_closed;
            },
            .focus_to_agent, .focus_to_split => {
                try self.syncPorts();
                return if (decision == .focus_to_split) .focus_switched_split else .focus_switched_agent;
            },
            .pass_to_dialog => {
                if (self.focus.mode != .dialog) return .overlay_key_ignored;
                self.overlay.vtable.dialogKey(self.overlay.ctx, key);
                return .dialog_key_consumed;
            },
            .retry_recreation => {
                try self.syncPorts();
                const kind: ?focus.DialogKind = if (self.focus.dialog) |d| d.kind else null;
                self.notify(.recreation_retry, kind);
                return .recreation_retrying;
            },
            .exit_nonzero => {
                try self.syncPorts();
                self.notify(.exit_nonzero, null);
                return .exit_pending;
            },
            .ignore => return .overlay_key_ignored,
        }
    }

    /// Verbatim raw key/control-sequence passthrough (already encoded bytes).
    /// @implements(TUI-NAV-002.I1#032452be)
    pub fn handleRawKeyBytes(self: *Router, bytes: []const u8) Error!Outcome {
        self.selection.cancel();
        switch (self.focus.mode) {
            .agent, .vm, .split => {
                if (bytes.len == 0) return .ignored;
                if (try self.writeActivePty(bytes)) return .raw_forwarded;
                return .pty_write_blocked_delegated;
            },
            .menu, .dialog => return .ignored,
        }
    }

    /// @implements(TUI-NAV-002.I4#2a2a8183)
    /// @implements(TUI-NAV-002.I5#9bac963a)
    /// @implements(TUI-SEL-001.I5#6486ebec)
    pub fn handlePaste(self: *Router, text: []const u8) Error!Outcome {
        self.selection.cancel();
        switch (self.focus.mode) {
            .agent, .vm, .split => {
                if (try self.writePasteActive(text)) return .paste_forwarded;
                return .pty_write_blocked_delegated;
            },
            .menu => return .paste_discarded,
            .dialog => switch (self.focus.dialog.?.layer) {
                .recreating, .recovery_error => return .paste_discarded,
                .root, .sub_form, .confirm, .nested => {
                    self.overlay.vtable.dialogPaste(self.overlay.ctx, text);
                    return .paste_delivered_dialog;
                },
            },
        }
    }

    /// Route viewport mouse events in AGENT/VM (VT mouse or local wheel scroll via Manager),
    /// open `[a]` on host status-bar/toast hitboxes, and consume mouse in overlays without touching either PTY.
    /// @implements(TUI-NAV-002.I4#2a2a8183)
    /// @implements(TUI-NAV-002.I5#9bac963a)
    /// @implements(TUI-NAV-001.I4#eb9a6627)
    /// @implements(TUI-BAR-001.I5#7c76be02)
    /// @implements(TUI-NTF-001.I5#4c0ef8a2)
    /// @implements(TUI-SEL-001.I1#1a210bfe)
    /// @implements(TUI-SEL-001.I4#1182812c)
    pub fn handleMouse(self: *Router, event: PtyMouseEvent) Error!Outcome {
        // Mouse-drag text selection takes precedence only once the pointer
        // moves with the left button held; plain clicks keep their normal
        // hitbox/PTY behavior.
        if (event.action == .motion and self.selection.isDown() and
            (event.button == .left or event.button == .none))
        {
            _ = self.selection.update(event.col, event.row);
            return .mouse_ignored;
        }
        if (event.action == .release and self.selection.isDown() and
            (event.button == .left or event.button == .none))
        {
            if (self.selection.finish(event.col, event.row) != null) {
                return .mouse_ignored;
            }
        }
        switch (self.focus.mode) {
            .agent, .vm, .split => {
                const host_hit = if (self.overlay.vtable.hostHitTest) |hit_test|
                    hit_test(self.overlay.ctx, event.col, event.row)
                else
                    false;
                if (host_hit) {
                    self.selection.cancel();
                    if (event.button == .left and event.action == .press) {
                        try self.openDialogForHost(.approvals);
                        return .dialog_opened;
                    }
                    return .mouse_ignored;
                }
                if (event.button == .left and event.action == .press) {
                    self.selection.begin(event.col, event.row);
                } else if (event.action == .press) {
                    self.selection.cancel();
                }
                const target = focus.PtyTarget.fromFocus(self.focus.mode).?;
                if (self.isTargetBlocked(target)) {
                    try self.pollLifecycleAndApply();
                    return .pty_write_blocked_delegated;
                }
                const mr = self.terminal.vtable.mouse(self.terminal.ctx, event) catch |err| {
                    if (isWriteLifecycleError(err)) {
                        self.markTargetBlocked(target);
                        try self.pollLifecycleAndApply();
                        return .pty_write_blocked_delegated;
                    }
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        else => error.LifecycleFailed,
                    };
                };
                return switch (mr) {
                    .forwarded => .mouse_forwarded,
                    .scrolled => .mouse_scrolled,
                    .ignored => .mouse_ignored,
                };
            },
            .menu => {
                if (try self.maybeOpenApprovalsFromHitbox(event)) {
                    self.selection.cancel();
                    return .dialog_opened;
                }
                if (event.button == .left and event.action == .press) {
                    self.selection.begin(event.col, event.row);
                } else if (event.action == .press) {
                    self.selection.cancel();
                }
                self.overlay.vtable.overlayMouse(self.overlay.ctx, self.focus.mode, event);
                return .mouse_overlay;
            },
            .dialog => {
                if (event.button == .left and event.action == .press) {
                    self.selection.begin(event.col, event.row);
                } else if (event.action == .press) {
                    self.selection.cancel();
                }
                self.overlay.vtable.overlayMouse(self.overlay.ctx, self.focus.mode, event);
                return .mouse_overlay;
            },
        }
    }

    /// Current text-selection range on the rendered screen, if any.
    pub fn selectionRange(self: *const Router) ?selection_mod.Range {
        return self.selection.range();
    }

    /// Consume a completed drag selection range for clipboard copy.
    pub fn takeSelectionCopyRange(self: *Router) ?selection_mod.Range {
        return self.selection.takeCopyRange();
    }

    /// Clear any active text selection.
    pub fn clearSelection(self: *Router) void {
        self.selection.cancel();
    }

    fn maybeOpenApprovalsFromHitbox(self: *Router, event: PtyMouseEvent) Error!bool {
        if (event.button != .left or event.action != .press) return false;
        const hit_test = self.overlay.vtable.hostHitTest orelse return false;
        if (!hit_test(self.overlay.ctx, event.col, event.row)) return false;
        self.openDialogForHost(.approvals) catch return false;
        return true;
    }

    /// Raw host terminal byte stream adapter using `vaxis.Parser` (Alt chords, Kitty CSI u, SGR mouse, bracketed paste).
    /// Streams input incrementally with bounded `pending` storage: never drops a leading ESC/OSC/paste
    /// prefix to re-parse its tail, and drains oversized sequences to their real terminators in O(1) state.
    /// @implements(TUI-IN-001#16c951b8)
    pub fn feedHostBytes(self: *Router, bytes: []const u8) Error!FeedSummary {
        var summary = FeedSummary{};
        var in_pos: usize = 0;

        while (true) {
            if (self.discard_mode != .none) {
                in_pos += self.drainDiscard(bytes[in_pos..], &summary);
                if (self.discard_mode != .none) break;
                continue;
            }

            try self.drainNormalInput(bytes, &in_pos, &summary);
            if (self.discard_mode == .none) break;
        }

        summary.pending_bytes = self.pending.items.len;
        return summary;
    }

    fn handleParsedEvent(self: *Router, ev: vaxis.Event, summary: *FeedSummary) Error!void {
        switch (ev) {
            .key_press => |k| {
                _ = try self.handleKey(k);
                summary.events_handled += 1;
            },
            .paste => |p| {
                defer self.allocator.free(p);
                _ = try self.handlePaste(p);
                summary.events_handled += 1;
            },
            .mouse => |m| {
                if (convertMouse(m)) |me| {
                    _ = try self.handleMouse(me);
                    summary.events_handled += 1;
                }
            },
            .clipboard => |c| {
                // Clipboard replies belong to host chrome, never guest PTY; free parser allocation.
                c.deinit(self.allocator);
            },
            .clipboard_types => |t| {
                t.deinit(self.allocator);
            },
            .color_scheme => |scheme| {
                summary.events_handled += 1;
                if (self.overlay.vtable.colorScheme) |cb| cb(self.overlay.ctx, scheme);
            },
            .color_report => |report| {
                summary.events_handled += 1;
                if (self.overlay.vtable.colorReport) |cb| cb(self.overlay.ctx, report);
            },
            else => {},
        }
    }

    /// Drain incoming bytes of an oversized sequence currently in `discard_mode` until its real
    /// terminator (`bp_end` for paste, BEL/ST for OSC, ST for DCS/strings, CSI final byte for CSI).
    /// Returns number of bytes consumed from `input`. Never stores discarded bytes or emits events.
    fn drainDiscard(self: *Router, input: []const u8, summary: *FeedSummary) usize {
        var i: usize = 0;
        while (i < input.len) : (i += 1) {
            const b = input[i];
            summary.dropped_bytes += 1;
            switch (self.discard_mode) {
                .none => return i,
                .paste => {
                    if (b == bp_end[self.discard_pos]) {
                        self.discard_pos += 1;
                    } else {
                        self.discard_pos = if (b == 0x1b) 1 else 0;
                    }
                    if (self.discard_pos == bp_end.len) {
                        self.discard_mode = .none;
                        self.discard_pos = 0;
                        return i + 1;
                    }
                },
                .osc => {
                    if (b == 0x07) {
                        self.discard_mode = .none;
                        self.discard_pos = 0;
                        return i + 1;
                    }
                    if (self.discard_pos == 1) {
                        if (b == '\\') {
                            self.discard_mode = .none;
                            self.discard_pos = 0;
                            return i + 1;
                        }
                        self.discard_pos = if (b == 0x1b) 1 else 0;
                    } else if (b == 0x1b) {
                        self.discard_pos = 1;
                    }
                },
                .string => {
                    if (self.discard_pos == 1) {
                        if (b == '\\') {
                            self.discard_mode = .none;
                            self.discard_pos = 0;
                            return i + 1;
                        }
                        self.discard_pos = if (b == 0x1b) 1 else 0;
                    } else if (b == 0x1b) {
                        self.discard_pos = 1;
                    }
                },
                .csi => {
                    if (b >= 0x40 and b <= 0x7e) {
                        self.discard_mode = .none;
                        self.discard_pos = 0;
                        return i + 1;
                    }
                },
            }
        }
        return input.len;
    }

    /// Compact consumed bytes `0..pos.*` out of `self.pending` so unconsumed items start at index 0.
    fn compactPending(self: *Router, pos: *usize) void {
        const p = pos.*;
        if (p == 0) return;
        const avail = self.pending.items.len - p;
        if (avail > 0) {
            std.mem.copyForwards(u8, self.pending.items[0..avail], self.pending.items[p..]);
            self.pending.shrinkRetainingCapacity(avail);
        } else {
            self.pending.clearRetainingCapacity();
        }
        pos.* = 0;
    }

    /// Compact `self.pending` first, then append from `bytes[in_pos.*..]` up to `target_len` retained items.
    /// Guarantees `self.pending.items.len <= max(old_avail, target_len)` and bounds `pending.capacity`.
    fn topUpPending(self: *Router, pos: *usize, target_len: usize, bytes: []const u8, in_pos: *usize) Error!void {
        self.compactPending(pos);
        const avail = self.pending.items.len;
        if (avail >= target_len or in_pos.* >= bytes.len) return;
        const n = @min(bytes.len - in_pos.*, target_len - avail);
        self.pending.appendSlice(self.allocator, bytes[in_pos.*..][0..n]) catch return error.OutOfMemory;
        in_pos.* += n;
    }

    /// Bounded-chunk normal-mode streaming pass over `pending` and `bytes[in_pos.*..]`.
    /// Bracketed pastes (payload <= `parser_paste_limit`) and OSC sequences are framed here so their
    /// payload bytes are never handed to ground-state key parsing, even across arbitrary chunk splits.
    fn drainNormalInput(self: *Router, bytes: []const u8, in_pos: *usize, summary: *FeedSummary) Error!void {
        var pos: usize = 0;
        defer {
            const total = self.pending.items.len;
            const rem = total - pos;
            if (rem > 0 and pos > 0) {
                std.mem.copyForwards(u8, self.pending.items[0..rem], self.pending.items[pos..]);
            }
            self.pending.shrinkRetainingCapacity(rem);
            summary.pending_bytes = rem;
        }

        while (true) {
            if (self.discard_mode != .none) return;

            const avail = self.pending.items.len - pos;
            if (avail == 0) {
                if (in_pos.* >= bytes.len) return;
                try self.topUpPending(&pos, max_pending_bytes, bytes, in_pos);
                continue;
            }

            // Safe lookahead refill BEFORE Branches 1-4: compact consumed prefix and top up whenever
            // `avail` is small or starts with ESC and has room left. Prevents a `0x1b` at byte index
            // `max_pending_bytes - 1` (or `"\x1b\x1b[D"`, multi-byte UTF-8, paste markers) from being
            // split into a spurious plain Escape / Alt+Esc while bytes remain in `bytes`.
            if (in_pos.* < bytes.len and
                (avail < 16 or (self.pending.items[pos] == 0x1b and avail < max_pending_bytes)))
            {
                try self.topUpPending(&pos, max_pending_bytes, bytes, in_pos);
                continue;
            }

            const slice = self.pending.items[pos..];

            // 1. Bracketed paste start marker: buffer whole payload up to parser_paste_limit until bp_end.
            if (slice.len >= bp_start.len and std.mem.eql(u8, slice[0..bp_start.len], bp_start)) {
                if (self.paste_scan_rel == null) {
                    self.paste_scan_rel = bp_start.len;
                    self.paste_match = 0;
                }
                var i = self.paste_scan_rel.?;
                var end_rel: ?usize = null;
                while (i < slice.len) {
                    const b = slice[i];
                    i += 1;
                    if (b == bp_end[self.paste_match]) {
                        self.paste_match += 1;
                    } else {
                        self.paste_match = if (b == 0x1b) 1 else 0;
                    }
                    if (self.paste_match == bp_end.len) {
                        end_rel = i;
                        break;
                    }
                }

                if (end_rel) |end_r| {
                    const term_start = end_r - bp_end.len;
                    const payload = slice[bp_start.len..term_start];
                    const too_big = payload.len > parser_paste_limit;
                    pos += end_r;
                    self.paste_scan_rel = null;
                    self.paste_match = 0;
                    if (too_big) {
                        summary.dropped_bytes += end_r;
                    } else {
                        _ = try self.handlePaste(payload);
                        summary.events_handled += 1;
                    }
                    continue;
                }

                self.paste_scan_rel = slice.len;
                const confirmed_payload_len = (slice.len - bp_start.len) - self.paste_match;
                if (confirmed_payload_len > parser_paste_limit or slice.len >= max_paste_collect_bytes) {
                    // Oversized paste: discard buffered prefix and drain until the real bp_end marker.
                    self.discard_mode = .paste;
                    self.discard_pos = self.paste_match;
                    self.paste_scan_rel = null;
                    self.paste_match = 0;
                    summary.dropped_bytes += slice.len;
                    pos = self.pending.items.len;
                    return;
                }

                if (in_pos.* < bytes.len) {
                    try self.topUpPending(&pos, max_paste_collect_bytes, bytes, in_pos);
                    continue;
                }
                return;
            }

            // 2. Proper prefix of bp_start (>= 2 bytes, e.g. "\x1b[", "\x1b[20"): await enough to disambiguate.
            if (slice.len >= 2 and slice.len < bp_start.len and std.mem.eql(u8, slice, bp_start[0..slice.len])) {
                if (in_pos.* < bytes.len) {
                    try self.topUpPending(&pos, bp_start.len, bytes, in_pos);
                    continue;
                }
                return;
            }

            // 3. OSC sequence ("\x1b]"): frame until BEL or ST before handing complete sequence to parser.
            if (slice.len >= 2 and slice[0] == 0x1b and slice[1] == ']') {
                if (self.osc_scan_rel == null) self.osc_scan_rel = 2;
                var i = self.osc_scan_rel.?;
                var end_rel: ?usize = null;
                var bare_esc_rel: ?usize = null;
                while (i < slice.len) {
                    const b = slice[i];
                    if (b == 0x07) {
                        end_rel = i + 1;
                        break;
                    }
                    if (b == 0x1b) {
                        if (i + 1 >= slice.len) break;
                        if (slice[i + 1] == '\\') {
                            end_rel = i + 2;
                            break;
                        }
                        bare_esc_rel = i;
                        break;
                    }
                    i += 1;
                }

                if (end_rel) |end_r| {
                    const seq = slice[0..end_r];
                    self.osc_scan_rel = null;
                    const res = self.parser.parse(seq, self.allocator) catch |err| {
                        if (err == error.OutOfMemory) return error.OutOfMemory;
                        pos += end_r;
                        summary.dropped_bytes += end_r;
                        continue;
                    };
                    pos += end_r;
                    if (res.event) |ev| try self.handleParsedEvent(ev, summary);
                    std.debug.assert(self.parser.paste == null);
                    continue;
                }

                if (bare_esc_rel) |bare| {
                    // Unterminated OSC aborted by a new ESC sequence (matches xterm/vaxis resync):
                    summary.dropped_bytes += bare;
                    pos += bare;
                    self.osc_scan_rel = null;
                    continue;
                }

                self.osc_scan_rel = i;
                if (slice.len >= max_pending_bytes) {
                    self.discard_mode = .osc;
                    self.discard_pos = if (slice[slice.len - 1] == 0x1b) 1 else 0;
                    self.osc_scan_rel = null;
                    summary.dropped_bytes += slice.len;
                    pos = self.pending.items.len;
                    return;
                }
                if (in_pos.* < bytes.len) {
                    try self.topUpPending(&pos, max_pending_bytes, bytes, in_pos);
                    continue;
                }
                return;
            }

            // 4. Ordinary ground / CSI / DCS / SS3 / mouse / Kitty key sequence via vaxis.Parser:
            self.osc_scan_rel = null;
            self.paste_scan_rel = null;
            self.paste_match = 0;

            // Intercept multi-ESC paste markers (and proper prefixes of them) BEFORE `vaxis.Parser.parse`
            // so its ESC ESC '[' recursion can NEVER set `self.parser.paste`. Dropping all redundant
            // leading ESCs routes the remaining "\x1b[200~..." exclusively through Branch 1's bounded paste
            // state machine: overlays never close from a smuggled ESC, oversized bodies are discarded,
            // and `self.parser.paste == null` is preserved as an invariant on every step.
            if (slice.len >= 2 and slice[0] == 0x1b and slice[1] == 0x1b) {
                const marker_tail = bp_start[1..]; // "[200~"
                var esc_run: usize = 0;
                while (esc_run < slice.len and slice[esc_run] == 0x1b) : (esc_run += 1) {}
                const rest = slice[esc_run..];
                const starts_paste = rest.len >= marker_tail.len and
                    std.mem.eql(u8, rest[0..marker_tail.len], marker_tail);
                if (starts_paste) {
                    const drop_n = esc_run - 1;
                    pos += drop_n;
                    summary.dropped_bytes += drop_n;
                    continue;
                }
                const is_paste_prefix = rest.len < marker_tail.len and
                    std.mem.eql(u8, rest, marker_tail[0..rest.len]);
                // Preserve the existing two-ESC ambiguity wait (e.g. "\x1b\x1b"); for runs
                // beginning a paste marker, wait until the marker tail is disambiguated.
                if (is_paste_prefix and (rest.len > 0 or esc_run == 2)) {
                    if (in_pos.* < bytes.len) {
                        try self.topUpPending(&pos, max_pending_bytes, bytes, in_pos);
                        continue;
                    }
                    return;
                }
            }

            const res = self.parser.parse(slice, self.allocator) catch |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
                // Malformed host sequence byte: advance one byte deterministically to resync.
                pos += 1;
                summary.dropped_bytes += 1;
                continue;
            };
            if (res.n == 0) {
                if (slice.len >= max_pending_bytes) {
                    // Unterminated CSI / DCS / string sequence exceeded cap -> discard to real terminator.
                    var esc_idx: usize = 0;
                    while (esc_idx < slice.len and slice[esc_idx] == 0x1b) esc_idx += 1;
                    const kind_ch: u8 = if (esc_idx < slice.len) slice[esc_idx] else 0;
                    switch (kind_ch) {
                        'P', 'X', '^', '_' => {
                            self.discard_mode = .string;
                            self.discard_pos = if (slice[slice.len - 1] == 0x1b) 1 else 0;
                        },
                        ']' => {
                            self.discard_mode = .osc;
                            self.discard_pos = if (slice[slice.len - 1] == 0x1b) 1 else 0;
                        },
                        else => {
                            self.discard_mode = .csi;
                            self.discard_pos = 0;
                        },
                    }
                    summary.dropped_bytes += slice.len;
                    pos = self.pending.items.len;
                    return;
                }
                if (in_pos.* < bytes.len) {
                    try self.topUpPending(&pos, max_pending_bytes, bytes, in_pos);
                    continue;
                }
                return;
            }

            pos += @min(res.n, slice.len);
            if (res.event) |ev| try self.handleParsedEvent(ev, summary);
            std.debug.assert(self.parser.paste == null);
        }
    }

    /// Background `sbx` daemon / agent PTY / timer events: update counters only, never focus or dialogs (`SEC-AUT-001`).
    /// @implements(TUI-NAV-001.I4#eb9a6627)
    pub fn handleBackgroundEvent(self: *Router, origin: security.authz.Origin, update: BackgroundUpdate) Error!void {
        if (origin == .host_user_key) return error.ExplicitHostUserActionRequired;
        if (!self.focus.onBackgroundEvent(origin)) return error.ExplicitHostUserActionRequired;

        var c = self.menu_model.counts;
        switch (update) {
            .approval_requested => {
                c.open_approvals +|= 1;
                c.unread_count +|= 1;
                self.menu_model.setCounts(c);
            },
            .approval_closed => {
                c.open_approvals -|= 1;
                self.menu_model.setCounts(c);
            },
            .notification_only => {
                c.unread_count +|= 1;
                self.menu_model.setCounts(c);
            },
            .counts => |new_counts| self.menu_model.setCounts(new_counts),
            .agent_output => {},
        }
        self.background_events_handled += 1;
        self.notify(.background_update, null);
    }

    /// Poll PTY manager lifecycle (`Manager.tick`) and apply VM/agent exit transitions.
    pub fn pollTick(self: *Router) Error!void {
        return self.pollLifecycleAndApply();
    }

    /// Enter nested sub-form layer inside the active dialog and sync PTY manager focus.
    pub fn enterSubForm(self: *Router) Error!void {
        self.focus.pushSubForm() catch return error.InvalidOverlayFocus;
        try self.syncPorts();
    }

    /// Enter confirmation layer inside the active dialog and sync PTY manager focus.
    pub fn enterConfirm(self: *Router) Error!void {
        self.focus.pushConfirm() catch return error.InvalidOverlayFocus;
        try self.syncPorts();
    }

    /// Explicit host-user direct dialog open (not callable from background event handlers).
    pub fn openDialogForHost(self: *Router, kind: focus.DialogKind) Error!void {
        self.focus.openDialog(kind) catch return error.InvalidOverlayFocus;
        if (kind == .approvals) self.menu_model.resetUnread();
        try self.syncPorts();
        self.notify(.dialog_opened, kind);
    }

    /// Close the active top-level modal dialog on explicit host-user action.
    pub fn closeDialog(self: *Router) Error!void {
        const closed_kind: ?focus.DialogKind = if (self.focus.dialog) |d| d.kind else null;
        self.focus.closeDialog() catch return error.InvalidOverlayFocus;
        self.ensureReturnTargetAlive();
        try self.syncPorts();
        self.notify(.dialog_closed, closed_kind);
    }

    /// Begin hot recreation steps 1..6; only explicit host-user origin is authorized (`SEC-AUT-001.I1`).
    /// @implements(TUI-NAV-001.I3#d6169625)
    pub fn beginRecreation(self: *Router, origin: security.authz.Origin) Error!void {
        self.focus.beginRecreation(origin) catch |err| return switch (err) {
            error.ExplicitHostUserActionRequired => error.ExplicitHostUserActionRequired,
            error.InvalidOverlayFocus => error.InvalidOverlayFocus,
        };
        const kind: ?focus.DialogKind = if (self.focus.dialog) |d| d.kind else null;
        try self.syncPorts();
        self.notify(.recreation_started, kind);
    }

    /// Complete recreation: success focuses AGENT and unblocks fresh PTYs; failure shows recovery error.
    pub fn finishRecreation(self: *Router, outcome: focus.RecreationOutcome) Error!void {
        const kind: ?focus.DialogKind = if (self.focus.dialog) |d| d.kind else null;
        self.focus.finishRecreation(outcome) catch return error.InvalidOverlayFocus;
        if (outcome == .succeeded) {
            self.agent_write_blocked = false;
            self.vm_write_blocked = false;
            self.split_write_blocked = false;
        }
        try self.syncPorts();
        self.notify(if (outcome == .succeeded) .recreation_finished else .recreation_failed, kind);
    }

    fn syncPorts(self: *Router) Error!void {
        self.terminal.vtable.syncFocus(self.terminal.ctx, .{
            .mode = self.focus.mode,
            .return_target = self.focus.return_target,
        }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.LifecycleFailed,
        };
    }

    fn notify(self: *Router, kind: NoticeKind, dialog_kind: ?focus.DialogKind) void {
        self.overlay.vtable.notice(self.overlay.ctx, .{ .kind = kind, .dialog_kind = dialog_kind });
    }

    fn ensureReturnTargetAlive(self: *Router) void {
        const has_vm = self.terminal.vtable.hasVm(self.terminal.ctx);
        if (self.focus.mode == .vm and !has_vm) {
            self.focus.onVmExited();
        } else if ((self.focus.mode == .menu or self.focus.mode == .dialog) and
            self.focus.return_target == .vm and !has_vm)
        {
            self.focus.onVmExited();
        }
        const split_visible = self.terminal.vtable.splitVisible(self.terminal.ctx);
        if (self.focus.mode == .split and !split_visible) {
            self.focus.onSplitExited();
        } else if ((self.focus.mode == .menu or self.focus.mode == .dialog) and
            self.focus.return_target == .split and !split_visible)
        {
            self.focus.onSplitExited();
        }
    }

    fn isTargetBlocked(self: *const Router, target: focus.PtyTarget) bool {
        return switch (target) {
            .agent => self.agent_write_blocked or self.focus.session_ended,
            .vm => self.vm_write_blocked,
            .split => self.split_write_blocked,
        };
    }

    fn markTargetBlocked(self: *Router, target: focus.PtyTarget) void {
        switch (target) {
            .agent => self.agent_write_blocked = true,
            .vm => self.vm_write_blocked = true,
            .split => self.split_write_blocked = true,
        }
    }

    /// Write verbatim key/control bytes to active PTY; on EPIPE/EIO stop writes to fd and delegate lifecycle.
    /// @implements(TUI-NAV-002.E1#ed144acb)
    fn writeActivePty(self: *Router, bytes: []const u8) Error!bool {
        const target = focus.PtyTarget.fromFocus(self.focus.mode) orelse return false;
        if (self.isTargetBlocked(target)) {
            try self.pollLifecycleAndApply();
            return false;
        }
        self.pty_write_attempts += 1;
        self.terminal.vtable.writeInput(self.terminal.ctx, bytes) catch |err| {
            if (isWriteLifecycleError(err)) {
                self.markTargetBlocked(target);
                try self.pollLifecycleAndApply();
                return false;
            }
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.LifecycleFailed,
            };
        };
        return true;
    }

    /// @implements(TUI-NAV-002.E1#ed144acb)
    fn writePasteActive(self: *Router, text: []const u8) Error!bool {
        const target = focus.PtyTarget.fromFocus(self.focus.mode) orelse return false;
        if (self.isTargetBlocked(target)) {
            try self.pollLifecycleAndApply();
            return false;
        }
        self.pty_write_attempts += 1;
        self.terminal.vtable.writePaste(self.terminal.ctx, text) catch |err| {
            if (isWriteLifecycleError(err)) {
                self.markTargetBlocked(target);
                try self.pollLifecycleAndApply();
                return false;
            }
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.LifecycleFailed,
            };
        };
        return true;
    }

    fn pollLifecycleAndApply(self: *Router) Error!void {
        const res = self.terminal.vtable.pollLifecycle(self.terminal.ctx) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.LifecycleFailed,
        };
        switch (res.kind) {
            .none => {},
            .vm_exited, .vm_failed => {
                self.vm_write_blocked = false;
                self.focus.onVmExited();
                try self.syncPorts();
            },
            .vm_fallback_started => {
                self.vm_write_blocked = false;
                try self.syncPorts();
            },
            .split_vm_exited, .split_vm_failed => {
                self.split_write_blocked = false;
                self.focus.onSplitExited();
                try self.syncPorts();
            },
            .split_vm_fallback_started => {
                self.split_write_blocked = false;
                try self.syncPorts();
            },
            .agent_exited => {
                self.focus.onAgentExited();
                self.focus.exit_code = res.exit_code;
                self.agent_write_blocked = true;
            },
        }
    }
};

// ============================================================================
// Test doubles (stack-allocated, no heap allocations inside callbacks)
// ============================================================================

const FakeTerminal = struct {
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

    fn totalPtyWriteAttempts(self: *const FakeTerminal) usize {
        return self.agent_write_attempts + self.vm_write_attempts + self.split_write_attempts;
    }

    fn termPort(self: *FakeTerminal) TerminalPort {
        return .{
            .ctx = self,
            .vtable = &vt_vtable,
        };
    }

    fn from(ctx: ?*anyopaque) *FakeTerminal {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn recordBuf(buf: []u8, len: *usize, bytes: []const u8) void {
        const room = buf.len - len.*;
        const n = @min(room, bytes.len);
        @memcpy(buf[len.*..][0..n], bytes[0..n]);
        len.* += n;
    }

    fn writeInput(ctx: ?*anyopaque, bytes: []const u8) PortError!void {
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

    fn writePaste(ctx: ?*anyopaque, text: []const u8) PortError!void {
        const self = from(ctx);
        if (self.fail_writes) return self.fail_err;
        self.paste_calls += 1;
        recordBuf(&self.last_paste, &self.last_paste_len, text);
    }

    fn mouse(ctx: ?*anyopaque, _: PtyMouseEvent) PortError!MouseResult {
        const self = from(ctx);
        if (self.fail_writes or self.fail_mouse) return self.fail_err;
        self.mouse_calls += 1;
        return self.mouse_result;
    }

    fn scrollShortcut(ctx: ?*anyopaque, key: ScrollKey, shift: bool) bool {
        const self = from(ctx);
        self.scroll_calls += 1;
        self.last_scroll_key = key;
        return shift and self.scroll_result;
    }

    fn toggleGuest(ctx: ?*anyopaque) PortError!void {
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

    fn toggleSplit(ctx: ?*anyopaque) PortError!void {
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

    fn splitVisible(ctx: ?*anyopaque) bool {
        return from(ctx).split_present;
    }

    fn syncFocus(ctx: ?*anyopaque, view: FocusStateView) PortError!void {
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

    fn pollLifecycle(ctx: ?*anyopaque) PortError!LifecycleResult {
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

    fn hasVm(ctx: ?*anyopaque) bool {
        return from(ctx).vm_present;
    }

    fn hasAgent(ctx: ?*anyopaque) bool {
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

const FakeOverlay = struct {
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

    fn sink(self: *FakeOverlay) OverlaySink {
        return .{
            .ctx = self,
            .vtable = &ov_vtable,
        };
    }

    fn from(ctx: ?*anyopaque) *FakeOverlay {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn dialogKey(ctx: ?*anyopaque, key: vaxis.Key) void {
        const self = from(ctx);
        self.key_calls += 1;
        self.last_key_code = key.codepoint;
        self.last_key_mods = key.mods;
    }

    fn dialogPaste(ctx: ?*anyopaque, text: []const u8) void {
        const self = from(ctx);
        self.paste_calls += 1;
        const room = self.paste_buf.len - self.paste_len;
        const n = @min(room, text.len);
        @memcpy(self.paste_buf[self.paste_len..][0..n], text[0..n]);
        self.paste_len += n;
    }

    fn overlayMouse(ctx: ?*anyopaque, mode: focus.Focus, _: PtyMouseEvent) void {
        const self = from(ctx);
        self.mouse_calls += 1;
        self.last_mouse_mode = mode;
    }

    fn notice(ctx: ?*anyopaque, n: Notice) void {
        const self = from(ctx);
        self.notice_calls += 1;
        const idx = @backingInt(n.kind);
        if (idx < self.kind_counts.len) self.kind_counts[idx] += 1;
    }

    fn hostHitTest(ctx: ?*anyopaque, col: u16, row: u16) bool {
        const self = from(ctx);
        self.host_hit_col = col;
        self.host_hit_row = row;
        return self.host_hit;
    }

    fn dialogLayer(ctx: ?*anyopaque, kind: focus.DialogKind) ?focus.DialogLayer {
        const self = from(ctx);
        if (self.dialog_layer_kind) |k| {
            if (k == kind) return self.dialog_layer;
        }
        return null;
    }

    fn countNotice(self: *const FakeOverlay, kind: NoticeKind) usize {
        return self.kind_counts[@backingInt(kind)];
    }

    fn dialogPasteSlice(self: *const FakeOverlay) []const u8 {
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

fn makeRouter(fake_t: *FakeTerminal, fake_o: *FakeOverlay) !Router {
    return Router.init(std.testing.allocator, .{
        .terminal = fake_t.termPort(),
        .overlay = fake_o.sink(),
    });
}

// ============================================================================
// Tests
// ============================================================================

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualStrings = std.testing.expectEqualStrings;
const expectError = std.testing.expectError;

fn altChar(ch: u21) vaxis.Key {
    return .{ .codepoint = ch, .mods = .{ .alt = true } };
}

fn charKey(ch: u21) vaxis.Key {
    return .{ .codepoint = ch };
}

fn charByteKey(ch: u21) vaxis.Key {
    return .{ .codepoint = ch };
}

test "chord matching respects configured chords and modifiers" {
    // @test(TUI-NAV-001.I1#8b86f976)
    // @test(TUI-NAV-002.I2#cd081616)
    const host = config.config.default_host_shortcut;
    const guest = config.config.default_guest_shortcut;
    try expect(matchChord(altChar('m'), host));
    try expect(matchChord(altChar('M'), host));
    try expect(!matchChord(altChar('i'), host));
    try expect(matchChord(altChar('i'), guest));
    // Extra ctrl or shift must not accidentally trigger Alt+H:
    try expect(!matchChord(.{ .codepoint = 'h', .mods = .{ .alt = true, .ctrl = true } }, host));
    try expect(!matchChord(.{ .codepoint = 'h', .mods = .{ .alt = true, .shift = true } }, host));
    try expect(!matchChord(charByteKey('h'), host));

    // Space, function keys, Ctrl+Space:
    const ctrl_space = Chord.parse("Ctrl+Space") catch unreachable;
    try expect(matchChord(.{ .codepoint = ' ', .mods = .{ .ctrl = true } }, ctrl_space));
    try expect(!matchChord(.{ .codepoint = ' ', .mods = .{} }, ctrl_space));
    const alt_f5 = Chord.parse("Alt+F5") catch unreachable;
    try expect(matchChord(.{ .codepoint = vaxis.Key.f5, .mods = .{ .alt = true } }, alt_f5));
    try expect(!matchChord(.{ .codepoint = vaxis.Key.f6, .mods = .{ .alt = true } }, alt_f5));
}

test "encodeKey encodes keys, control chords, arrows, function keys and text" {
    // @test(TUI-NAV-002.I1#032452be)
    var buf: [128]u8 = undefined;
    try expectEqualStrings("\x03", try encodeKey(.{ .codepoint = 'c', .mods = .{ .ctrl = true } }, &buf));
    try expectEqualStrings("\x03", try encodeKey(.{ .codepoint = 3 }, &buf));
    try expectEqualStrings("\x1b", try encodeKey(charByteKey(vaxis.Key.escape), &buf));
    try expectEqualStrings("\x1bx", try encodeKey(altChar('x'), &buf));
    try expectEqualStrings("\x1bX", try encodeKey(altChar('X'), &buf));
    try expectEqualStrings("\r", try encodeKey(charByteKey(vaxis.Key.enter), &buf));
    try expectEqualStrings("\t", try encodeKey(charByteKey(vaxis.Key.tab), &buf));
    try expectEqualStrings("\x1b[Z", try encodeKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }, &buf));
    try expectEqualStrings("\x7f", try encodeKey(charByteKey(vaxis.Key.backspace), &buf));
    try expectEqualStrings("\x1b[A", try encodeKey(charByteKey(vaxis.Key.up), &buf));
    try expectEqualStrings("\x1b[B", try encodeKey(charByteKey(vaxis.Key.down), &buf));
    try expectEqualStrings("\x1b[5;2~", try encodeKey(.{ .codepoint = vaxis.Key.page_up, .mods = .{ .shift = true } }, &buf));
    try expectEqualStrings("\x1b[6~", try encodeKey(charByteKey(vaxis.Key.page_down), &buf));
    try expectEqualStrings("\x1bOP", try encodeKey(charByteKey(vaxis.Key.f1), &buf));
    try expectEqualStrings("\x1b[15~", try encodeKey(charByteKey(vaxis.Key.f5), &buf));
    try expectEqualStrings("a", try encodeKey(.{ .codepoint = 'a', .text = "a" }, &buf));
    try expectEqualStrings("A", try encodeKey(.{ .codepoint = 'a', .mods = .{ .shift = true }, .text = "A" }, &buf));
    try expectEqualStrings("\x00", try encodeKey(.{ .codepoint = ' ', .mods = .{ .ctrl = true } }, &buf));

    // Unicode and multi-codepoint text passthrough:
    try expectEqualStrings("\xc3\xa9", try encodeKey(.{ .codepoint = 0xe9 }, &buf));
    try expectEqualStrings("e\xcc\x81", try encodeKey(.{ .codepoint = vaxis.Key.multicodepoint, .text = "e\xcc\x81" }, &buf));

    // Long alt text that exceeds small stack buffer returns BufferTooSmall (Router falls back to heap):
    var tiny: [4]u8 = undefined;
    try expectError(error.BufferTooSmall, encodeKey(altChar('x'), tiny[0..1]));
}

test "TUI-NAV-002.I1 verbatim key passthrough in AGENT and VM, local scrollback exceptions" {
    // @test(TUI-NAV-002.I1#032452be)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // AGENT passthrough:
    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = 'c', .mods = .{ .ctrl = true } }));
    try expectEqual(Outcome.forwarded_key, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(Outcome.forwarded_key, try r.handleKey(altChar('x')));
    try expectEqualStrings("\x03\x1b\x1bx", ft.agent_buf[0..ft.agent_len]);
    try expectEqual(@as(usize, 0), ft.vm_len);
    try expectEqual(@as(usize, 0), ft.paste_calls);

    // Shift+PageUp when local scrollback handles it -> zero PTY bytes:
    ft.agent_len = 0;
    try expectEqual(Outcome.local_scroll, try r.handleKey(.{ .codepoint = vaxis.Key.page_up, .mods = .{ .shift = true } }));
    try expectEqual(@as(usize, 0), ft.agent_len);
    try expectEqual(@as(usize, 1), ft.scroll_calls);

    // When VT mouse mode is on (scroll handler returns false), Shift+PageUp goes to PTY:
    ft.scroll_result = false;
    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = vaxis.Key.page_up, .mods = .{ .shift = true } }));
    try expectEqualStrings("\x1b[5;2~", ft.agent_buf[0..ft.agent_len]);

    // Switch to VM via guest shortcut -> passthrough goes only to VM PTY:
    try expectEqual(Outcome.guest_switched_vm, try r.handleKey(altChar('i')));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    ft.vm_len = 0;
    try expectEqual(Outcome.forwarded_key, try r.handleKey(charByteKey('k')));
    try expectEqualStrings("k", ft.vm_buf[0..ft.vm_len]);
    // Agent length unchanged by VM typing:
    const agent_before = ft.agent_len;
    _ = try r.handleKey(charByteKey('z'));
    try expectEqual(agent_before, ft.agent_len);
    try expectEqual(@as(usize, 2), ft.vm_len);
}

test "TUI-NAV-002.I2 I3 custom shortcuts are honored and never leak to PTY" {
    // @test(TUI-NAV-002.I2#cd081616)
    // @test(TUI-NAV-002.I3#e3286364)
    const allocator = std.testing.allocator;
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    const custom_host = Chord.parse("Ctrl+Space") catch unreachable;
    const custom_guest = Chord.parse("Alt+V") catch unreachable;
    var r = try Router.init(allocator, .{
        .host_shortcut = custom_host,
        .guest_shortcut = custom_guest,
        .terminal = ft.termPort(),
        .overlay = fo.sink(),
    });
    defer r.deinit();

    // Default Alt+H and Alt+G are now ordinary keys and pass through verbatim!
    try expectEqual(Outcome.forwarded_key, try r.handleKey(altChar('m')));
    try expectEqual(Outcome.forwarded_key, try r.handleKey(altChar('i')));
    try expectEqualStrings("\x1bm\x1bi", ft.agent_buf[0..ft.agent_len]);
    try expectEqual(@as(usize, 0), ft.toggle_calls);

    // Custom host shortcut Ctrl+Space opens menu and never forwards its bytes:
    const before = ft.agent_len;
    try expectEqual(Outcome.host_menu_opened, try r.handleKey(.{ .codepoint = ' ', .mods = .{ .ctrl = true } }));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(before, ft.agent_len);

    // Guest shortcut in MENU is consumed (no PTY toggle, no passthrough):
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('v')));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(@as(usize, 0), ft.toggle_calls);

    // Close menu with Ctrl+Space -> back to AGENT:
    try expectEqual(Outcome.host_menu_closed, try r.handleKey(.{ .codepoint = ' ', .mods = .{ .ctrl = true } }));
    try expectEqual(focus.Focus.agent, r.currentFocus());

    // Custom guest shortcut Alt+V toggles VM without PTY bytes:
    try expectEqual(Outcome.guest_switched_vm, try r.handleKey(altChar('v')));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    try expectEqual(@as(usize, 1), ft.toggle_calls);
    try expectEqual(Outcome.guest_switched_agent, try r.handleKey(altChar('v')));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(before, ft.agent_len);
    try expectEqual(@as(usize, 0), ft.vm_len);

    // Duplicate shortcuts rejected:
    try expectError(error.DuplicateShortcut, Router.init(allocator, .{
        .host_shortcut = custom_host,
        .guest_shortcut = custom_host,
        .terminal = ft.termPort(),
        .overlay = fo.sink(),
    }));
}

test "TUI-NAV-001.E1 and TUI-NAV-002.I4 MENU consumes unassigned keys, mouse, paste; zero PTY bytes" {
    // @test(TUI-NAV-001.E1#6f41801f)
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.S3#91daac4e)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    const agent_attempts = ft.agent_write_attempts;

    // Unassigned keys ignored and menu stays open (E1):
    for ([_]vaxis.Key{
        charByteKey('x'),
        charByteKey('z'),
        charByteKey('1'),
        charByteKey('A'),
        .{ .codepoint = 'a', .mods = .{ .ctrl = true } },
        .{ .codepoint = 'n', .mods = .{ .alt = true } },
        charByteKey(vaxis.Key.tab),
        charByteKey(vaxis.Key.enter),
        charByteKey(vaxis.Key.up),
    }) |k| {
        try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(k));
        try expectEqual(focus.Focus.menu, r.currentFocus());
    }

    // Paste discarded completely in MENU (S3, I4): zero PTY writes and zero dialog paste delivery:
    try expectEqual(Outcome.paste_discarded, try r.handlePaste("should never leave the host"));
    try expectEqual(Outcome.paste_discarded, try r.handlePaste("\x1b]52;c;SGl0\x07"));
    try expectEqual(@as(usize, 0), fo.paste_calls);

    // Mouse events consumed by overlay, never forwarded to Manager.handleMouse or PTY:
    try expectEqual(Outcome.mouse_overlay, try r.handleMouse(.{ .col = 5, .row = 5, .button = .left, .action = .press }));
    try expectEqual(Outcome.mouse_overlay, try r.handleMouse(.{ .col = 5, .row = 5, .button = .wheel_up, .action = .press }));
    try expectEqual(@as(usize, 2), fo.mouse_calls);
    try expectEqual(@as(usize, 0), ft.mouse_calls);

    // Raw byte feed in MENU: paste markers + payload, mouse sequences, keys -> zero PTY bytes:
    const summary = try r.feedHostBytes("\x1b[200~raw-secret-payload\x1b[201~\x1b[<0;10;5Mxqz");
    try expect(summary.events_handled >= 3);
    try expectEqual(agent_attempts, ft.agent_write_attempts);
    try expectEqual(@as(usize, 0), ft.agent_write_calls);
    try expectEqual(@as(usize, 0), ft.vm_write_calls);
    try expectEqual(@as(usize, 0), ft.paste_calls);
    try expectEqual(focus.Focus.menu, r.currentFocus());
}

test "TUI-NAV-002.I5 DIALOG consumes shortcuts, routes keys/paste/mouse only to dialog" {
    // @test(TUI-NAV-002.I5#9bac963a)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Open Secrets dialog via menu 's':
    _ = try r.handleKey(altChar('m'));
    _ = try r.handleKey(charByteKey('s'));
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    const dkind = r.focus.dialog.?.kind;
    try expectEqual(focus.DialogKind.secrets, dkind);

    const agent_len = ft.agent_len;
    const vm_len = ft.vm_len;
    const toggle_before = ft.toggle_calls;

    // Host & guest shortcuts ignored in DIALOG (any layer) with zero stray text to dialog sink:
    for ([_]focus.DialogLayer{ .root, .sub_form, .confirm }) |layer| {
        r.focus.dialog.?.layer = layer;
        try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('m')));
        try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('i')));
        try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('M')));
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(layer, r.focus.dialog.?.layer);
        try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
        try expectEqual(@as(usize, 0), fo.key_calls);
    }

    // Normal dialog keys go only to dialog sink:
    r.focus.dialog.?.layer = .root;
    try expectEqual(Outcome.dialog_key_consumed, try r.handleKey(charByteKey('j')));
    try expectEqual(Outcome.dialog_key_consumed, try r.handleKey(charByteKey(vaxis.Key.tab)));
    try expectEqual(Outcome.dialog_key_consumed, try r.handleKey(.{ .codepoint = 'c', .mods = .{ .ctrl = true } }));
    try expectEqual(@as(usize, 3), fo.key_calls);
    try expectEqual(@as(u21, 'c'), fo.last_key_code);

    // Paste goes only to dialog (S2):
    try expectEqual(Outcome.paste_delivered_dialog, try r.handlePaste("tok_live_ABC123"));
    try expectEqualStrings("tok_live_ABC123", fo.dialogPasteSlice());

    // Mouse goes only to overlay, never to port.mouse:
    try expectEqual(Outcome.mouse_overlay, try r.handleMouse(.{ .col = 2, .row = 2, .button = .left, .action = .press }));
    try expectEqual(@as(usize, 0), ft.mouse_calls);

    // Esc in root closes dialog back to previous PTY (AGENT):
    try expectEqual(Outcome.dialog_closed, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(agent_len, ft.agent_len);
    try expectEqual(vm_len, ft.vm_len);
    try expectEqual(toggle_before, ft.toggle_calls);
}

test "TUI-NAV-001.I4 I5 TUI-BAR-001.I5 S3 TUI-NTF-001.I5 S2 host mouse click opens approvals with zero PTY bytes" {
    // @test(TUI-NAV-001.I4#eb9a6627)
    // @test(TUI-NAV-001.I5#d726f6c2)
    // @test(TUI-BAR-001.I5#7c76be02)
    // @test(TUI-BAR-001.S3#a33ddd6a)
    // @test(TUI-NTF-001.I5#4c0ef8a2)
    // @test(TUI-NTF-001.S2#a078c749)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Left press on a host hitbox from AGENT opens approvals in DIALOG with zero PTY mouse bytes.
    fo.host_hit = true;
    try expectEqual(Outcome.dialog_opened, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .press }));
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expectEqual(focus.DialogKind.approvals, r.focus.dialog.?.kind);
    try expectEqual(@as(usize, 0), ft.mouse_calls);
    try expectEqual(@as(usize, 0), ft.agent_write_calls + ft.vm_write_calls);
    try expectEqual(@as(usize, 1), fo.countNotice(.dialog_opened));
    try expectEqual(@as(u16, 70), fo.host_hit_col);
    try expectEqual(@as(u16, 23), fo.host_hit_row);

    // Dialog open ignores host hitboxes (mouse consumed by overlay only).
    const mouse_calls_before = fo.mouse_calls;
    try expectEqual(Outcome.mouse_overlay, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .press }));
    try expectEqual(@as(usize, mouse_calls_before + 1), fo.mouse_calls);
    try expectEqual(focus.DialogKind.approvals, r.focus.dialog.?.kind);
    try expectEqual(@as(usize, 0), ft.mouse_calls);

    // Esc closes; while host_hit is true, non-left/release/motion/wheel events
    // are absorbed with zero calls to the PTY mouse port.
    _ = try r.handleKey(charByteKey(vaxis.Key.escape));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 70, .row = 23, .button = .right, .action = .press }));
    try expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .release }));
    try expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 70, .row = 23, .button = .none, .action = .motion }));
    try expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 70, .row = 23, .button = .wheel_up, .action = .press }));
    try expectEqual(@as(usize, 0), ft.mouse_calls);
    try expectEqual(focus.Focus.agent, r.currentFocus());

    // Outside host hitboxes, the same events forward to the PTY normally.
    fo.host_hit = false;
    try expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .press }));
    try expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 70, .row = 23, .button = .right, .action = .press }));
    try expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .release }));
    try expectEqual(@as(usize, 3), ft.mouse_calls);
    const pty_mouse_after_nonleft = ft.mouse_calls;
    fo.host_hit = true;

    // From VM mode the same status-bar hitbox absorbs non-left and opens approvals on left press, returning to VM on close.
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    try expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 70, .row = 23, .button = .right, .action = .press }));
    try expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .release }));
    try expectEqual(pty_mouse_after_nonleft, ft.mouse_calls);
    try expectEqual(Outcome.dialog_opened, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .press }));
    try expectEqual(focus.DialogKind.approvals, r.focus.dialog.?.kind);
    try expectEqual(pty_mouse_after_nonleft, ft.mouse_calls);
    _ = try r.handleKey(charByteKey(vaxis.Key.escape));
    try expectEqual(focus.Focus.vm, r.currentFocus());

    // From MENU mode a click on status bar/toast hitbox opens approvals directly.
    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(Outcome.dialog_opened, try r.handleMouse(.{ .col = 10, .row = 20, .button = .left, .action = .press }));
    try expectEqual(focus.DialogKind.approvals, r.focus.dialog.?.kind);
    try expectEqual(pty_mouse_after_nonleft, ft.mouse_calls);

    // Active recreation layer ignores hitboxes and never opens another dialog.
    try r.beginRecreation(.host_user_key);
    try expectEqual(focus.DialogLayer.recreating, r.focus.dialog.?.layer);
    try expectEqual(Outcome.mouse_overlay, try r.handleMouse(.{ .col = 70, .row = 23, .button = .left, .action = .press }));
    try expectEqual(focus.DialogKind.approvals, r.focus.dialog.?.kind);
    try expectEqual(pty_mouse_after_nonleft, ft.mouse_calls);
}

test "TUI-NAV-002.S2 Secrets masked input bracketed paste via feedHostBytes and handleEvent" {
    // @test(TUI-NAV-002.S2#bce8b03b)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Open Secrets from VM so previous PTY is VM; also spawn VM PTY handle tracking:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    _ = try r.handleKey(altChar('m'));
    _ = try r.handleKey(charByteKey('s'));
    try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
    try r.enterSubForm();
    try expectEqual(focus.DialogLayer.sub_form, r.focus.dialog.?.layer);

    const summary = try r.feedHostBytes("\x1b[200~ghp_SecretToken0123!@#$\x1b[201~");
    try expect(summary.events_handled >= 1);
    try expectEqualStrings("ghp_SecretToken0123!@#$", fo.dialogPasteSlice());

    // Via handleEvent too:
    const out = try r.handleEvent(.{ .paste = "second-token-456" });
    try expectEqual(Outcome.paste_delivered_dialog, out);
    try expectEqualStrings("ghp_SecretToken0123!@#$second-token-456", fo.dialogPasteSlice());

    // Zero bytes to either PTY:
    try expectEqual(@as(usize, 0), ft.agent_write_attempts);
    try expectEqual(@as(usize, 0), ft.vm_write_attempts);
    try expectEqual(@as(usize, 0), ft.paste_calls);
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expectEqual(focus.DialogLayer.sub_form, r.focus.dialog.?.layer);

    // Esc cancels sub-form -> parent Secrets dialog root -> Esc closes -> returns to VM!
    try expectEqual(Outcome.sublayer_cancelled, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expectEqual(focus.DialogLayer.root, r.focus.dialog.?.layer);
    try expectEqual(Outcome.dialog_closed, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(focus.Focus.vm, r.currentFocus());
}

test "TUI-NAV-001 recreating and recovery-error lock input, Esc and shortcuts disabled at router" {
    // @test(TUI-NAV-001.I3#d6169625)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    _ = try r.handleKey(altChar('m'));
    _ = try r.handleKey(charByteKey('f'));
    try expectEqual(focus.DialogKind.folders, r.focus.dialog.?.kind);
    try r.enterConfirm();
    try expectEqual(focus.DialogLayer.confirm, r.focus.dialog.?.layer);

    // Non-host origin cannot start recreation:
    try expectError(error.ExplicitHostUserActionRequired, r.beginRecreation(.daemon_event));
    try r.beginRecreation(.host_user_key);
    try expectEqual(focus.DialogLayer.recreating, r.focus.dialog.?.layer);

    const agent_before = ft.agent_write_attempts;
    // Esc, host/guest shortcuts, keys, paste, mouse all swallowed without reaching dialog or PTY:
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('m')));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('i')));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(charByteKey('q')));
    try expectEqual(Outcome.paste_discarded, try r.handlePaste("paste-during-recreating"));
    try expectEqual(Outcome.mouse_overlay, try r.handleMouse(.{ .col = 1, .row = 1, .button = .left, .action = .press }));
    try expectEqual(@as(usize, 0), fo.key_calls);
    try expectEqual(@as(usize, 0), fo.paste_calls);
    try expect(!r.exitRequested());
    try expectEqual(focus.DialogLayer.recreating, r.focus.dialog.?.layer);

    // Failure -> recovery error modal; only r and q accepted:
    try r.finishRecreation(.failed);
    try expectEqual(focus.DialogLayer.recovery_error, r.focus.dialog.?.layer);
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('m')));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(charByteKey('a')));
    try expect(!r.exitRequested());
    try expectEqual(focus.DialogLayer.recovery_error, r.focus.dialog.?.layer);

    // Retry r -> recreating again (emits recreation_retry notice):
    try expectEqual(Outcome.recreation_retrying, try r.handleKey(charByteKey('r')));
    try expectEqual(focus.DialogLayer.recreating, r.focus.dialog.?.layer);
    try expect(fo.countNotice(.recreation_retry) >= 1);

    // Fail again -> recovery_error -> q -> exit_pending, non-zero exit code, notice emitted, no PTY bytes:
    try r.finishRecreation(.failed);
    try expectEqual(Outcome.exit_pending, try r.handleKey(charByteKey('q')));
    try expect(r.exitRequested());
    try expect(r.exitCode() != 0);
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expect(fo.countNotice(.exit_nonzero) >= 1);
    try expectEqual(agent_before, ft.agent_write_attempts);

    // Recreation success returns to AGENT and clears broken write flags:
    var r2 = try makeRouter(&ft, &fo);
    defer r2.deinit();
    ft.agent_write_attempts = 0;
    _ = try r2.handleKey(altChar('m'));
    _ = try r2.handleKey(charByteKey('f'));
    try r2.beginRecreation(.host_user_key);
    try r2.finishRecreation(.succeeded);
    try expectEqual(focus.Focus.agent, r2.currentFocus());
    try expect(!r2.focus.session_ended);
}

test "TUI-NAV-002.E1 EPIPE/EIO write failures stop writes to fd and delegate to PTY manager" {
    // @test(TUI-NAV-002.E1#ed144acb)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Simulate EIO/EPIPE (both map to WriteFailed in PtyHandle) on agent master fd:
    ft.fail_writes = true;
    ft.fail_err = error.WriteFailed;
    const out1 = try r.handleKey(charByteKey('a'));
    try expectEqual(Outcome.pty_write_blocked_delegated, out1);
    try expect(r.agent_write_blocked);
    try expectEqual(@as(usize, 1), ft.agent_write_attempts);
    try expect(ft.poll_calls >= 1);
    const poll_after_first = ft.poll_calls;

    // Subsequent keys must NOT attempt further writes to the broken fd:
    for (0..8) |_| {
        try expectEqual(Outcome.pty_write_blocked_delegated, try r.handleKey(charByteKey('b')));
    }
    try expectEqual(@as(usize, 1), ft.agent_write_attempts);
    try expect(ft.poll_calls > poll_after_first);
    try expectEqual(@as(usize, 0), ft.agent_len);
    // Focus NOT stolen away to dialog/menu by write failure:
    try expectEqual(focus.Focus.agent, r.currentFocus());

    // Non-host recreation origin refused without touching focus or unblocking writes:
    try expectError(error.ExplicitHostUserActionRequired, r.beginRecreation(.daemon_event));
    try expect(r.agent_write_blocked); // still blocked

    // VM focus EIO with lifecycle reporting VM exit -> returns focus to AGENT and re-enables VM for next spawn:
    var ft2 = FakeTerminal{};
    var fo2 = FakeOverlay{};
    var r2 = try makeRouter(&ft2, &fo2);
    defer r2.deinit();
    _ = try r2.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r2.currentFocus());

    ft2.fail_writes = true;
    ft2.fail_err = error.WriteFailed; // EIO on VM master fd
    ft2.script[0] = .{ .kind = .vm_exited, .exit_code = 1 };
    ft2.script_len = 1;
    const out_vm = try r2.handlePaste("ls -la\n");
    try expectEqual(Outcome.pty_write_blocked_delegated, out_vm);
    try expectEqual(focus.Focus.agent, r2.currentFocus()); // delegated VM exit lifecycle applied!
    try expect(!ft2.vm_present);

    // Agent still healthy -> typing goes to agent:
    ft2.fail_writes = false;
    try expectEqual(Outcome.forwarded_key, try r2.handleKey(charByteKey('x')));
    try expectEqualStrings("x", ft2.agent_buf[0..ft2.agent_len]);

    // Paste EPIPE on agent also stops further paste writes without panic:
    ft2.fail_writes = true;
    try expectEqual(Outcome.pty_write_blocked_delegated, try r2.handlePaste("p1"));
    try expectEqual(Outcome.pty_write_blocked_delegated, try r2.handlePaste("p2"));
    try expectEqual(@as(usize, 0), ft2.paste_calls); // none succeeded, and fake fail prevented record

    // Raw key bytes path also protected by write-block:
    const attempts_before = ft2.agent_write_attempts;
    try expectEqual(Outcome.pty_write_blocked_delegated, try r2.handleRawKeyBytes("\x1b[99~"));
    try expectEqual(attempts_before, ft2.agent_write_attempts);
}

test "TUI-IN-001 unit ingress handleEvent and feedHostBytes sequences" {
    // @test(TUI-IN-001#16c951b8)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Raw host bytes Alt+H then n -> Network modal:
    _ = try r.feedHostBytes("\x1bm");
    try expectEqual(focus.Focus.menu, r.currentFocus());
    _ = try r.feedHostBytes("n");
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expectEqual(focus.DialogKind.network, r.focus.dialog.?.kind);

    // Partial CSI sequence across reads:
    _ = try r.handleKey(charByteKey(vaxis.Key.escape)); // Esc in root dialog closes to AGENT
    try expectEqual(focus.Focus.agent, r.currentFocus());
    ft.agent_len = 0;
    const s1 = try r.feedHostBytes("\x1b[");
    try expectEqual(@as(usize, 0), s1.events_handled);
    try expectEqual(@as(usize, 2), s1.pending_bytes);
    const s2 = try r.feedHostBytes("A");
    try expectEqual(@as(usize, 1), s2.events_handled);
    try expectEqual(@as(usize, 0), s2.pending_bytes);
    try expectEqualStrings("\x1b[A", ft.agent_buf[0..ft.agent_len]);

    // handleEvent key / mouse / paste union dispatch:
    try expectEqual(Outcome.forwarded_key, try r.handleEvent(.{ .key = charByteKey('q') }));
    try expectEqual(Outcome.mouse_forwarded, try r.handleEvent(.{ .mouse = .{ .col = 1, .row = 1, .button = .left, .action = .press } }));
    try expectEqual(Outcome.paste_forwarded, try r.handleEvent(.{ .paste = "clip" }));
    try expectEqualStrings("\x1b[Aq", ft.agent_buf[0..ft.agent_len]);
    try expectEqualStrings("clip", ft.last_paste[0..ft.last_paste_len]);

    // Malformed bytes never panic and OOM/bounds stay safe:
    const bad = try r.feedHostBytes("\xff\xfe\x1b]999;unterminated");
    _ = bad;
    try expect(r.chromeLayout(80, 24).menu_dock == null);

    // Background event origin validation:
    try expectError(error.ExplicitHostUserActionRequired, r.handleBackgroundEvent(.host_user_key, .notification_only));
}

test "TUI-NAV-001.I4 and SEC-AUT-001 background events update badges only, zero focus/mutation side effects" {
    // @test(TUI-NAV-001.I4#eb9a6627)
    // @test(TUI-NAV-001.S4#67768b88)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    _ = try r.handleKey(charByteKey('h'));
    const agent_len = ft.agent_len;
    try r.handleBackgroundEvent(.daemon_event, .approval_requested);
    try r.handleBackgroundEvent(.daemon_event, .approval_requested);
    try r.handleBackgroundEvent(.daemon_event, .notification_only);
    try expectEqual(@as(u32, 2), r.menu_model.counts.open_approvals);
    try expectEqual(@as(u32, 3), r.menu_model.counts.unread_count);
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expect(r.focus.dialog == null);
    try expectEqual(agent_len, ft.agent_len);
    try expectEqual(@as(usize, 0), ft.toggle_calls);

    // Typing still goes to agent while approvals arrive in background:
    r.handleBackgroundEvent(.daemon_event, .approval_requested) catch unreachable;
    _ = try r.handleKey(charByteKey('i'));
    try expectEqualStrings("hi", ft.agent_buf[0..ft.agent_len]);

    // Open approvals dialog resets unread count badge immediately:
    r.menu_model.counts.unread_count = 7;
    _ = try r.handleKey(altChar('m'));
    _ = try r.handleKey(charByteKey('a'));
    try expectEqual(focus.DialogKind.approvals, r.focus.dialog.?.kind);
    try expectEqual(@as(u32, 0), r.menu_model.counts.unread_count);
    try expectEqual(@as(u32, 3), r.menu_model.counts.open_approvals);
}

test "router and feedHostBytes OOM safety via checkAllAllocationFailures" {
    const Impl = struct {
        fn run(allocator: std.mem.Allocator) !void {
            var ft = FakeTerminal{};
            var fo = FakeOverlay{};
            var r = try Router.init(allocator, .{
                .terminal = ft.termPort(),
                .overlay = fo.sink(),
            });
            defer r.deinit();

            _ = try r.feedHostBytes("\x1bm");
            _ = try r.feedHostBytes("s");
            try r.enterSubForm();
            _ = try r.handlePaste("secret-value-payload");
            _ = try r.feedHostBytes("\x1b[200~partial-paste-data-that-allocates");
            _ = try r.feedHostBytes("more-data\x1b[201~");

            // Large partial CSI forces pending ArrayList growth:
            var big: [8192]u8 = undefined;
            @memset(&big, '1');
            big[0] = 0x1b;
            big[1] = '[';
            _ = try r.feedHostBytes(&big);

            // Long alt text forces encodeKey heap fallback path (in AGENT focus):
            _ = try r.handleKey(charByteKey(vaxis.Key.escape));
            _ = try r.handleKey(charByteKey(vaxis.Key.escape));
            var long_text: [512]u8 = undefined;
            @memset(&long_text, 'z');
            _ = try r.handleKey(.{ .codepoint = vaxis.Key.multicodepoint, .mods = .{ .alt = true }, .text = &long_text });

            // Host OSC sequences (clipboard replies / reports) parsed and freed without leaks:
            _ = try r.feedHostBytes("\x1b]52;c;aGVsbG8=\x07");
            _ = try r.feedHostBytes("\x1b]10;rgb:ff/ff/ff\x07");
            _ = try r.feedHostBytes("\x1b[<0;10;5M");
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Impl.run, .{});
}

// ============================================================================
// Cross-module integration tests with real `terminal.manager.Manager`
// ============================================================================

const test_mgr_context = terminal.manager.Context{
    .env_paths = &.{ "base.yaml", "override.yaml" },
    .sbxenv_name = "tui-test",
    .agent = "claude",
    .workdir_basename = "proj",
    .vm_shell = "bash",
};

const FakeManagerSpawner = struct {
    agent_handles: [8]?*terminal.pty.PtyHandle = @splat(null),
    vm_handles: [8]?*terminal.pty.PtyHandle = @splat(null),
    agent_count: usize = 0,
    vm_count: usize = 0,

    fn spawn(ctx: ?*anyopaque, allocator: std.mem.Allocator, request: terminal.manager.SpawnRequest) terminal.manager.Error!*terminal.pty.PtyHandle {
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

fn initRealManager(allocator: std.mem.Allocator, mgr: *Manager, spawner: *FakeManagerSpawner) !void {
    mgr.* = Manager.init(allocator, .{
        .context = test_mgr_context,
        .rows = 24,
        .cols = 80,
        .spawner = .{ .ctx = spawner, .spawnFn = FakeManagerSpawner.spawn },
        .stderr_fd = null,
    });
    try mgr.startAgent();
}

test "TUI-NAV-001.S1 integration: Alt+H then n opens Network modal in DIALOG" {
    // @integration(TUI-NAV-001.S1#eddd4bb7)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();

    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);

    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    try expectEqual(focus.Focus.agent, r.currentFocus());
    _ = try r.feedHostBytes("\x1bm");
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(terminal.manager.Focus.menu, mgr.currentFocus());

    _ = try r.feedHostBytes("n");
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expectEqual(terminal.manager.Focus.dialog, mgr.currentFocus());
    const dlg = r.focus.dialog orelse return error.TestUnexpectedResult;
    try expectEqual(focus.DialogKind.network, dlg.kind);

    // Host shortcut bytes and menu keys never reached either PTY:
    try expectEqual(@as(usize, 0), spawner.agent_handles[0].?.writeCount());
}

test "TUI-NAV-001.S2 S3 integration: Esc from menu returns to previous PTY without forwarding Esc" {
    // @integration(TUI-NAV-001.S2#8f3d718e)
    // @integration(TUI-NAV-001.S3#921a7cc2)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();
    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    // S2: menu opened from AGENT -> Esc -> AGENT, Esc NOT forwarded to PTY.
    _ = try r.feedHostBytes("\x1bm");
    try expectEqual(focus.Focus.menu, r.currentFocus());
    _ = try r.feedHostBytes("\x1b");
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, mgr.currentFocus());
    const agent_h = spawner.agent_handles[0].?;
    try expectEqual(@as(usize, 0), agent_h.writeCount());

    // Typing after close goes to agent PTY via Manager:
    _ = try r.handleKey(charByteKey('k'));
    var lbuf: [32]u8 = undefined;
    try expectEqualStrings("k", agent_h.lastWritten(&lbuf));

    // S3: spawn/focus VM via guest shortcut, open menu from VM, Esc -> back to VM:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    try expectEqual(terminal.manager.Focus.vm, mgr.currentFocus());
    _ = try r.feedHostBytes("\x1bm");
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(focus.PtyTarget.vm, r.returnTarget());
    _ = try r.handleKey(charByteKey(vaxis.Key.escape));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    try expectEqual(terminal.manager.Focus.vm, mgr.currentFocus());

    const vm_h = spawner.vm_handles[0].?;
    try expectEqual(@as(usize, 0), vm_h.writeCount());
    // Input after returning to VM reaches VM PTY, not agent PTY:
    _ = try r.handleKey(charByteKey('v'));
    try expectEqualStrings("v", vm_h.lastWritten(&lbuf));
    try expectEqual(@as(usize, 1), agent_h.writeCount());

    // Also host shortcut in MENU closes back to VM:
    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    try expectEqual(terminal.manager.Focus.vm, mgr.currentFocus());
}

test "TUI-NAV-001.S4 integration: approval event while typing keeps AGENT focus (SEC-AUT-001)" {
    // @integration(TUI-NAV-001.S4#67768b88)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();
    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    _ = try r.handleKey(charByteKey('h'));
    _ = try r.handleKey(charByteKey('e'));
    try r.handleBackgroundEvent(.daemon_event, .approval_requested);
    try r.handleBackgroundEvent(.daemon_event, .approval_requested);
    _ = try r.handleKey(charByteKey('l'));
    try r.handleBackgroundEvent(.agent_pty_output, .agent_output);
    _ = try r.handleKey(charByteKey('l'));
    _ = try r.handleKey(charByteKey('o'));

    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, mgr.currentFocus());
    try expect(r.focus.dialog == null);
    try expectEqual(@as(usize, 0), fo.countNotice(.dialog_opened));
    try expectEqual(@as(usize, 0), fo.countNotice(.menu_opened));
    // All 5 typed chars reached agent PTY, zero overlay bytes leaked:
    const agent_h = spawner.agent_handles[0].?;
    try expectEqual(@as(usize, 5), agent_h.writeCount());
    try expectEqual(@as(u32, 2), r.menu_model.counts.open_approvals);
}

test "VM exit in background during MENU and DIALOG updates return target to AGENT (Manager.tick)" {
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-001.I3#d6169625)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();
    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    // Open VM, then MENU from VM:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(focus.PtyTarget.vm, r.returnTarget());

    // VM shell exits in background:
    spawner.vm_handles[0].?.simulateExit(.{ .code = 0 });
    try r.pollTick();
    try expect(!mgr.hasVm());
    try expectEqual(focus.Focus.menu, r.currentFocus()); // overlay kept open!
    try expectEqual(focus.PtyTarget.agent, r.returnTarget());
    try expectEqual(terminal.manager.Focus.agent, mgr.overlayReturnTarget());

    _ = try r.handleKey(charByteKey(vaxis.Key.escape));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, mgr.currentFocus());

    // Now in DIALOG (sub-form) opened from a second VM: VM exit keeps sub-form, updates return target:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    _ = try r.handleKey(altChar('m'));
    _ = try r.handleKey(charByteKey('s'));
    try r.enterSubForm();
    try expectEqual(focus.DialogLayer.sub_form, r.focus.dialog.?.layer);
    try expectEqual(focus.PtyTarget.vm, r.returnTarget());

    spawner.vm_handles[1].?.simulateExit(.{ .code = 0 });
    try r.pollTick();
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    const dlg = r.focus.dialog orelse return error.TestUnexpectedResult;
    try expectEqual(focus.DialogKind.secrets, dlg.kind);
    try expectEqual(focus.DialogLayer.sub_form, dlg.layer);
    try expectEqual(focus.PtyTarget.agent, r.returnTarget());
    try expectEqual(terminal.manager.Focus.dialog, mgr.currentFocus());

    _ = try r.handleKey(charByteKey(vaxis.Key.escape));
    try expectEqual(focus.DialogLayer.root, r.focus.dialog.?.layer);
    _ = try r.handleKey(charByteKey(vaxis.Key.escape));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, mgr.currentFocus());
}

test "TUI-NAV-002.S1 integration: Ctrl+C Esc Alt+X go verbatim to agent PTY master fd" {
    // @integration(TUI-NAV-002.S1#c34096e3)
    // @test(TUI-NAV-002.I3#e3286364)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();
    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    // Spawn VM handle so VM exists, then return to AGENT so we can prove VM gets zero bytes:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.agent, r.currentFocus());

    const agent_h = spawner.agent_handles[0].?;
    const vm_h = spawner.vm_handles[0].?;
    const agent_wc = agent_h.writeCount();
    const vm_wc = vm_h.writeCount();

    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = 'c', .mods = .{ .ctrl = true } }));
    var b1: [16]u8 = undefined;
    try expectEqualStrings("\x03", agent_h.lastWritten(&b1));

    try expectEqual(Outcome.forwarded_key, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqualStrings("\x1b", agent_h.lastWritten(&b1));

    try expectEqual(Outcome.forwarded_key, try r.handleKey(altChar('x')));
    try expectEqualStrings("\x1bx", agent_h.lastWritten(&b1));

    try expectEqual(agent_wc + 3, agent_h.writeCount());
    try expectEqual(vm_wc, vm_h.writeCount()); // zero bytes to VM

    // Host shortcut Alt+H intercepted (zero PTY bytes) -> MENU:
    try expectEqual(Outcome.host_menu_opened, try r.handleKey(altChar('m')));
    try expectEqual(agent_wc + 3, agent_h.writeCount());
    try expectEqual(focus.Focus.menu, r.currentFocus());
}

test "TUI-NAV-002.S2 S3 integration: paste routing with both PTYs alive in Manager" {
    // @integration(TUI-NAV-002.S2#bce8b03b)
    // @integration(TUI-NAV-002.S3#91daac4e)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();
    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    _ = try r.handleKey(altChar('i')); // VM exists & focused
    _ = try r.handleKey(altChar('i')); // back to AGENT, VM still alive
    const agent_h = spawner.agent_handles[0].?;
    const vm_h = spawner.vm_handles[0].?;
    const aw = agent_h.writeCount();
    const vw = vm_h.writeCount();

    // S3: bracketed paste in MENU -> discarded, both PTYs untouched:
    _ = try r.handleKey(altChar('m'));
    const sum_menu = try r.feedHostBytes("\x1b[200~pasted-while-menu-open\x1b[201~");
    try expect(sum_menu.events_handled >= 1);
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(@as(usize, 0), fo.paste_calls);
    try expectEqual(aw, agent_h.writeCount());
    try expectEqual(vw, vm_h.writeCount());

    // Open Secrets dialog from menu -> paste token only into dialog:
    _ = try r.handleKey(charByteKey('s'));
    try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
    try r.enterSubForm(); // masked input sub-form
    const sum_dlg = try r.feedHostBytes("\x1b[200~xoxb-masked-secret-value\x1b[201~");
    try expect(sum_dlg.events_handled >= 1);
    try expectEqualStrings("xoxb-masked-secret-value", fo.dialogPasteSlice());
    try expectEqual(aw, agent_h.writeCount());
    try expectEqual(vw, vm_h.writeCount());
    try expectEqual(focus.Focus.dialog, r.currentFocus());
}

test "TUI-IN-001 integration: host-terminal-input end-to-end mouse, paste, scrollback, authorization" {
    // @integration(TUI-IN-001#16c951b8)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();
    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    const agent_h = spawner.agent_handles[0].?;
    // Enable VT mouse reporting in agent VT emulator:
    agent_h.pushOutput("\x1b[?1000h\x1b[?1006h");
    const wc0 = agent_h.writeCount();

    // SGR mouse click at 1-based (col 10, row 5) -> 0-based (9, 4) -> encoded back to agent PTY:
    _ = try r.feedHostBytes("\x1b[<0;10;5M");
    try expectEqual(wc0 + 1, agent_h.writeCount());
    var mb: [32]u8 = undefined;
    try expectEqualStrings("\x1b[<0;10;5M", agent_h.lastWritten(&mb));

    // Status bar click at row H-1 (1-based row 24) never forwarded to PTY:
    _ = try r.feedHostBytes("\x1b[<0;10;24M");
    try expectEqual(wc0 + 1, agent_h.writeCount());

    // Mouse in MENU goes only to overlay:
    _ = try r.handleKey(altChar('m'));
    const wc_menu = agent_h.writeCount();
    _ = try r.feedHostBytes("\x1b[<0;10;5M");
    try expectEqual(wc_menu, agent_h.writeCount());
    try expect(fo.mouse_calls >= 1);
    try expectEqual(fo.last_mouse_mode, focus.Focus.menu);

    // Kitty CSI u encoding of Alt+H: CSI 104;3u (modifier param 3 = alt):
    _ = try r.handleKey(charByteKey(vaxis.Key.escape)); // close menu -> AGENT
    _ = try r.feedHostBytes("\x1b[109;3u"); // Alt+H via Kitty CSI u
    try expectEqual(focus.Focus.menu, r.currentFocus());

    // Local scrollback with real Manager VT: disable mouse mode, push scrollback lines, Shift+PageUp scrolls locally with zero PTY write:
    _ = try r.handleKey(charByteKey(vaxis.Key.escape)); // close menu
    agent_h.pushOutput("\x1b[?1000l");
    var lines: [64]u8 = undefined;
    // Fill scrollback via VT feed using printable lines:
    for (0..40) |i| {
        const line = std.fmt.bufPrint(&lines, "row-{d}\r\n", .{i}) catch unreachable;
        agent_h.pushOutput(line);
    }
    const wc_before_scroll = agent_h.writeCount();
    try expectEqual(Outcome.local_scroll, try r.handleKey(.{ .codepoint = vaxis.Key.page_up, .mods = .{ .shift = true } }));
    try expectEqual(wc_before_scroll, agent_h.writeCount());
    try expect(agent_h.pointer().isScrolledBack());
    // Typing snaps scrollback back to bottom and writes to PTY:
    _ = try r.handleKey(charByteKey('x'));
    try expect(!agent_h.pointer().isScrolledBack());

    // SEC-AUT-001 authorization boundary on ingress:
    const focus_snap = r.focus;
    try expectError(error.ExplicitHostUserActionRequired, r.beginRecreation(.automatic_timer));
    try expectError(error.ExplicitHostUserActionRequired, r.handleBackgroundEvent(.host_user_key, .approval_requested));
    try expect(std.meta.eql(focus_snap, r.focus));
}

test "TUI-IN-001 integration: real /bin/cat PTY passthrough end-to-end" {
    // @integration(TUI-IN-001#16c951b8)
    const allocator = std.testing.allocator;
    const CatSpawner = struct {
        fn spawn(_: ?*anyopaque, alloc: std.mem.Allocator, req: terminal.manager.SpawnRequest) terminal.manager.Error!*terminal.pty.PtyHandle {
            return terminal.pty.PtyHandle.spawn(alloc, .{ .argv = &.{"/bin/cat"}, .rows = req.rows, .cols = req.cols });
        }
    };
    var mgr = Manager.init(allocator, .{
        .context = test_mgr_context,
        .rows = 24,
        .cols = 80,
        .spawner = .{ .spawnFn = CatSpawner.spawn },
        .stderr_fd = null,
    });
    defer mgr.deinit();
    try mgr.startup();

    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    const msg = "perithek-passthrough";
    for (msg) |ch| {
        _ = try r.handleKey(charByteKey(ch));
    }
    var screen_buf: [1024]u8 = undefined;
    var elapsed: u64 = 0;
    while (elapsed < 3000) : (elapsed += 10) {
        if (std.mem.indexOf(u8, mgr.agentScreen(&screen_buf), msg) != null) break;
        sleepMs(10);
    }
    try expect(std.mem.indexOf(u8, mgr.agentScreen(&screen_buf), msg) != null);

    // While in MENU, keys must NOT reach /bin/cat:
    _ = try r.handleKey(altChar('m'));
    _ = try r.handleKey(charByteKey('x'));
    _ = try r.handleKey(charByteKey(vaxis.Key.escape));
    sleepMs(30);
    _ = mgr.agentScreen(&screen_buf);
    // Screen still contains only the original echoed text (plus prompt area):
    try expect(std.mem.indexOf(u8, mgr.agentScreen(&screen_buf), "perithek-passthroughx") == null);
}

fn sleepMs(ms: u64) void {
    var req = std.posix.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = std.c.nanosleep(&req, null);
}

test "TUI-NAV-002.E1 unit: NotRunning / AlreadyClosed / NoActivePty write failures also delegate safely" {
    // @test(TUI-NAV-002.E1#ed144acb)
    const errs = [_]PortError{ error.NotRunning, error.AlreadyClosed, error.NoActivePty };
    for (errs) |err_val| {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        ft.fail_writes = true;
        ft.fail_err = err_val;
        try expectEqual(Outcome.pty_write_blocked_delegated, try r.handleKey(charByteKey('q')));
        try expect(r.agent_write_blocked);
        const attempts = ft.agent_write_attempts;
        _ = try r.handleKey(charByteKey('q'));
        try expectEqual(attempts, ft.agent_write_attempts);
        try expectEqual(focus.Focus.agent, r.currentFocus());
    }
}

fn noopSigPipeHandler(sig: std.c.SIG) callconv(.c) void {
    _ = sig;
}

test "TUI-NAV-002.E1 integration: real kernel EPIPE write stops fd writes and delegates to Manager.tick" {
    // @integration(TUI-NAV-002.E1#ed144acb)
    // @test(TUI-NAV-002.E1#ed144acb)
    const allocator = std.testing.allocator;

    // Ignore SIGPIPE during pipe writes so kernel EPIPE is returned synchronously.
    const act: std.posix.Sigaction = .{
        .handler = .{ .handler = noopSigPipeHandler },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    var old_act: std.posix.Sigaction = undefined;
    std.posix.sigaction(.PIPE, &act, &old_act);
    defer std.posix.sigaction(.PIPE, &old_act, null);

    var pipe_fds: [2]c_int = .{ -1, -1 };
    try expectEqual(@as(c_int, 0), std.c.pipe(&pipe_fds));
    // Close read end -> every write(2) to write end fails with real kernel EPIPE (errno 32).
    _ = std.c.close(pipe_fds[0]);
    defer _ = std.c.close(pipe_fds[1]);

    const PipePort = struct {
        mgr: *Manager,
        write_fd: c_int,
        write_syscalls: usize = 0,
        epipe_observed: usize = 0,
        poll_ticks: usize = 0,

        fn from(ctx: ?*anyopaque) *@This() {
            return @ptrCast(@alignCast(ctx.?));
        }

        fn writeFd(self: *@This(), bytes: []const u8) PortError!void {
            self.write_syscalls += 1;
            const rc = std.c.write(self.write_fd, bytes.ptr, bytes.len);
            if (rc < 0) {
                const e = std.posix.errno(rc);
                if (e == .PIPE) self.epipe_observed += 1;
                return error.WriteFailed; // same mapping PtyHandle.write uses for EPIPE/EIO
            }
        }

        fn writeInput(ctx: ?*anyopaque, bytes: []const u8) PortError!void {
            return from(ctx).writeFd(bytes);
        }

        fn writePaste(ctx: ?*anyopaque, text: []const u8) PortError!void {
            return from(ctx).writeFd(text);
        }

        fn mouse(_: ?*anyopaque, _: PtyMouseEvent) PortError!MouseResult {
            return .ignored;
        }

        fn scrollShortcut(_: ?*anyopaque, _: ScrollKey, _: bool) bool {
            return false;
        }

        fn toggleGuest(ctx: ?*anyopaque) PortError!void {
            const self = from(ctx);
            self.mgr.guestShortcut() catch return error.SpawnFailed;
        }

        fn toggleSplit(ctx: ?*anyopaque) PortError!void {
            const self = from(ctx);
            self.mgr.toggleSplitVm() catch return error.SpawnFailed;
        }

        fn splitVisible(ctx: ?*anyopaque) bool {
            return from(ctx).mgr.isSplitVisible();
        }

        fn syncFocus(ctx: ?*anyopaque, view: FocusStateView) PortError!void {
            const self = from(ctx);
            self.mgr.focus = switch (view.mode) {
                .agent => .agent,
                .vm => .vm,
                .split => .split,
                .menu => .menu,
                .dialog => .dialog,
            };
            self.mgr.overlay_return = switch (view.return_target) {
                .agent => .agent,
                .vm => .vm,
                .split => .split,
            };
        }

        fn pollLifecycle(ctx: ?*anyopaque) PortError!LifecycleResult {
            const self = from(ctx);
            self.poll_ticks += 1;
            return tickManagerLifecycle(self.mgr);
        }

        fn hasVm(ctx: ?*anyopaque) bool {
            return from(ctx).mgr.hasVm();
        }

        fn hasAgent(ctx: ?*anyopaque) bool {
            return from(ctx).mgr.hasAgent();
        }

        const vt = TerminalPort.VTable{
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

    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();

    var pp = PipePort{ .mgr = &mgr, .write_fd = pipe_fds[1] };
    var fo = FakeOverlay{};
    var r = try Router.init(allocator, .{
        .terminal = .{ .ctx = &pp, .vtable = &PipePort.vt },
        .overlay = fo.sink(),
    });
    defer r.deinit();

    // Switch to VM so VM is active target:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    const vm_h = spawner.vm_handles[0].?;

    // First write hits real kernel EPIPE (errno == EPIPE verified inside PipePort) -> handled, no panic, no error:
    try expectEqual(Outcome.pty_write_blocked_delegated, try r.handleKey(charByteKey('x')));
    try expectEqual(@as(usize, 1), pp.epipe_observed);
    try expectEqual(@as(usize, 1), pp.write_syscalls);
    try expect(r.vm_write_blocked);
    try expect(pp.poll_ticks >= 1); // delegated to Manager.tick via pollLifecycle!

    // VM child exits after broken pipe; further VM writes are suppressed (zero new write syscalls)
    // and lifecycle delegation to Manager.tick returns focus to AGENT:
    vm_h.simulateExit(.{ .code = 0 });
    try expectEqual(Outcome.pty_write_blocked_delegated, try r.handleKey(charByteKey('y')));
    try expectEqual(@as(usize, 1), pp.write_syscalls); // NO additional write to blocked fd!
    try expect(!mgr.hasVm()); // Manager.tick reaped & cleared VM PTY
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, mgr.currentFocus());

    // Agent write to broken pipe also returns EPIPE and is contained without panic:
    try expectEqual(Outcome.pty_write_blocked_delegated, try r.handleKey(charByteKey('z')));
    try expect(r.agent_write_blocked);
    const agent_attempts_at_block = pp.write_syscalls;
    for (0..10) |_| {
        try expectEqual(Outcome.pty_write_blocked_delegated, try r.handleKey(charByteKey('z')));
    }
    try expectEqual(agent_attempts_at_block, pp.write_syscalls);
    try expect(!r.exitRequested()); // agent PTY handle itself did not exit in Manager
}

// ============================================================================
// Property-based tests (`testutil.forAll`, `randomAdversarialString`)
// ============================================================================

test "TUI-NAV-002.I1 I2 I3 property: random key/modifier routing never crosses PTY or leaks shortcuts" {
    // @test(TUI-NAV-002.I1#032452be)
    // @test(TUI-NAV-002.I2#cd081616)
    // @test(TUI-NAV-002.I3#e3286364)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var ft = FakeTerminal{};
            var fo = FakeOverlay{};
            var r = try Router.init(std.testing.allocator, .{
                .terminal = ft.termPort(),
                .overlay = fo.sink(),
            });
            defer r.deinit();

            for (0..64) |_| {
                // Keep router in a PTY mode (recover from menus/dialogs via Escape):
                if (r.currentFocus() == .menu or r.currentFocus() == .dialog) {
                    r.focus.mode = .agent;
                    ft.active_pty = .agent;
                    r.syncPorts() catch return error.TestUnexpectedResult;
                }
                const in_vm = rng.uintLessThan(u8, 2) == 1;
                if (in_vm and r.currentFocus() != .vm) {
                    _ = try r.handleKey(altChar('i'));
                    try expectEqual(focus.Focus.vm, r.currentFocus());
                } else if (!in_vm and r.currentFocus() == .vm) {
                    _ = try r.handleKey(altChar('i'));
                    try expectEqual(focus.Focus.agent, r.currentFocus());
                }

                ft.agent_len = 0;
                ft.vm_len = 0;
                ft.paste_calls = 0;
                const toggle_before = ft.toggle_calls;
                const scroll_before = ft.scroll_calls;

                var k: vaxis.Key = .{ .codepoint = 'a' };
                const kind_choice = rng.uintLessThan(u8, 8);
                switch (kind_choice) {
                    0 => k = altChar('m'),
                    1 => k = altChar('i'),
                    2 => k = .{ .codepoint = vaxis.Key.page_up, .mods = .{ .shift = true } },
                    3 => k = .{ .codepoint = 'c', .mods = .{ .ctrl = true } },
                    4 => k = altChar('x'),
                    5 => k = .{ .codepoint = vaxis.Key.escape },
                    6 => k = .{ .codepoint = rng.intRangeAtMost(u21, 0x20, 0x7e) },
                    else => k = .{ .codepoint = vaxis.Key.up },
                }
                ft.scroll_result = rng.uintLessThan(u8, 2) == 0;

                const out = try r.handleKey(k);
                switch (kind_choice) {
                    0 => {
                        // Host shortcut: menu opened, zero bytes to either PTY:
                        try expectEqual(Outcome.host_menu_opened, out);
                        try expectEqual(@as(usize, 0), ft.agent_len);
                        try expectEqual(@as(usize, 0), ft.vm_len);
                    },
                    1 => {
                        // Guest shortcut: toggled PTY focus, zero bytes to either PTY:
                        try expect(out == .guest_switched_vm or out == .guest_switched_agent);
                        try expectEqual(@as(usize, 0), ft.agent_len);
                        try expectEqual(@as(usize, 0), ft.vm_len);
                        try expectEqual(toggle_before + 1, ft.toggle_calls);
                    },
                    2 => {
                        if (ft.scroll_result) {
                            try expectEqual(Outcome.local_scroll, out);
                            try expectEqual(@as(usize, 0), ft.agent_len);
                            try expectEqual(@as(usize, 0), ft.vm_len);
                            try expectEqual(scroll_before + 1, ft.scroll_calls);
                        } else {
                            try expectEqual(Outcome.forwarded_key, out);
                            const expected = if (in_vm) ft.vm_buf[0..ft.vm_len] else ft.agent_buf[0..ft.agent_len];
                            try expectEqualStrings("\x1b[5;2~", expected);
                        }
                    },
                    else => {
                        try expectEqual(Outcome.forwarded_key, out);
                        if (in_vm) {
                            try expectEqual(@as(usize, 0), ft.agent_len);
                            try expect(ft.vm_len > 0);
                        } else {
                            try expectEqual(@as(usize, 0), ft.vm_len);
                            try expect(ft.agent_len > 0);
                        }
                        if (kind_choice == 3) {
                            const expected = if (in_vm) ft.vm_buf[0..ft.vm_len] else ft.agent_buf[0..ft.agent_len];
                            try expectEqualStrings("\x03", expected);
                        }
                        if (kind_choice == 4) {
                            const expected = if (in_vm) ft.vm_buf[0..ft.vm_len] else ft.agent_buf[0..ft.agent_len];
                            try expectEqualStrings("\x1bx", expected);
                        }
                    },
                }
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TUI-NAV-002.I4 I5 S2 S3 property: adversarial paste/key/mouse streams never reach PTY in overlays" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-002.S2#bce8b03b)
    // @test(TUI-NAV-002.S3#91daac4e)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var ft = FakeTerminal{};
            var fo = FakeOverlay{};
            var r = try Router.init(std.testing.allocator, .{
                .terminal = ft.termPort(),
                .overlay = fo.sink(),
            });
            defer r.deinit();

            const sample = try testutil.randomAdversarialString(allocator, rng, 10);
            defer allocator.free(sample);

            // MENU: paste and mouse and shortcuts never touch PTYs and paste is discarded:
            _ = try r.handleKey(altChar('m'));
            try expectEqual(focus.Focus.menu, r.currentFocus());
            for (0..4) |_| {
                _ = try r.handlePaste(sample);
                _ = try r.handleKey(altChar('i'));
                _ = try r.handleKey(.{ .codepoint = 'c', .mods = .{ .ctrl = true } });
                _ = try r.handleMouse(.{
                    .col = rng.uintLessThan(u16, 200),
                    .row = rng.uintLessThan(u16, 60),
                    .button = .left,
                    .action = .press,
                });
                try expectEqual(focus.Focus.menu, r.currentFocus());
            }
            // Raw byte bracketed paste in MENU too:
            var framed: std.ArrayList(u8) = .empty;
            defer framed.deinit(allocator);
            try framed.appendSlice(allocator, "\x1b[200~");
            try framed.appendSlice(allocator, sample);
            try framed.appendSlice(allocator, "\x1b[201~");
            _ = try r.feedHostBytes(framed.items);

            try expectEqual(@as(usize, 0), ft.agent_len);
            try expectEqual(@as(usize, 0), ft.vm_len);
            try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
            try expectEqual(@as(usize, 0), ft.paste_calls);
            try expectEqual(@as(usize, 0), ft.mouse_calls);
            try expectEqual(@as(usize, 0), fo.paste_calls);

            // DIALOG non-locked layer: adversarial paste arrives verbatim at dialog sink ONLY:
            _ = try r.handleKey(charByteKey('s'));
            try expectEqual(focus.Focus.dialog, r.currentFocus());
            fo.paste_len = 0;
            _ = try r.handlePaste(sample);
            try expectEqualStrings(sample, fo.dialogPasteSlice());
            // Also via raw bracketed paste framing (beware sample may contain ESC[201~? Adversarial fragments
            // don't contain the exact bp_end marker, so parser collects whole payload verbatim):
            fo.paste_len = 0;
            _ = try r.feedHostBytes(framed.items);
            try expectEqualStrings(sample, fo.dialogPasteSlice());

            // Shortcuts in DIALOG never switch PTY, open menu, or inject text into dialog:
            const keys_before = fo.key_calls;
            const toggles_before = ft.toggle_calls;
            _ = try r.handleKey(altChar('m'));
            _ = try r.handleKey(altChar('i'));
            try expectEqual(focus.Focus.dialog, r.currentFocus());
            try expectEqual(keys_before, fo.key_calls);
            try expectEqual(toggles_before, ft.toggle_calls);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TUI-NAV-001.I4 SEC-AUT-001 property: background event bursts never mutate focus or trigger actions" {
    // @test(TUI-NAV-001.I4#eb9a6627)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(_: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var ft = FakeTerminal{};
            var fo = FakeOverlay{};
            var r = try Router.init(std.testing.allocator, .{
                .terminal = ft.termPort(),
                .overlay = fo.sink(),
            });
            defer r.deinit();

            // Random starting focus/dialog configuration:
            const setup = rng.uintLessThan(u8, 6);
            switch (setup) {
                0 => {},
                1 => _ = try r.handleKey(altChar('i')),
                2 => _ = try r.handleKey(altChar('m')),
                3 => {
                    _ = try r.handleKey(altChar('m'));
                    _ = try r.handleKey(charByteKey('s'));
                    try r.enterSubForm();
                },
                4 => {
                    _ = try r.handleKey(altChar('m'));
                    _ = try r.handleKey(charByteKey('f'));
                    try r.beginRecreation(.host_user_key);
                },
                else => {
                    _ = try r.handleKey(altChar('m'));
                    _ = try r.handleKey(charByteKey('f'));
                    try r.beginRecreation(.host_user_key);
                    try r.finishRecreation(.failed);
                },
            }

            const focus_before = r.focus;
            const toggles_before = ft.toggle_calls;
            const keys_before = fo.key_calls;
            const paste_before = fo.paste_calls;
            const open_dialog_notices = fo.countNotice(.dialog_opened);
            const menu_notices = fo.countNotice(.menu_opened);

            const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
            for (0..32) |_| {
                const origin = origins[rng.uintLessThan(usize, origins.len)];
                const upd: BackgroundUpdate = switch (rng.uintLessThan(u8, 5)) {
                    0 => .approval_requested,
                    1 => .approval_closed,
                    2 => .notification_only,
                    3 => .{ .counts = .{
                        .open_approvals = rng.uintLessThan(u32, 100),
                        .unread_count = rng.uintLessThan(u32, 200),
                        .blocked_hosts = rng.uintLessThan(u32, 50),
                        .secret_count = rng.uintLessThan(u32, 20),
                        .mount_count = rng.uintLessThan(u32, 10),
                    } },
                    else => .agent_output,
                };
                try r.handleBackgroundEvent(origin, upd);
            }

            try expect(std.meta.eql(focus_before, r.focus));
            try expectEqual(toggles_before, ft.toggle_calls);
            try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
            try expectEqual(keys_before, fo.key_calls);
            try expectEqual(paste_before, fo.paste_calls);
            try expectEqual(open_dialog_notices, fo.countNotice(.dialog_opened));
            try expectEqual(menu_notices, fo.countNotice(.menu_opened));

            // Any non-host origin attempting host-only actions via ingress errors are rejected too:
            try expectError(error.ExplicitHostUserActionRequired, r.handleBackgroundEvent(.host_user_key, .approval_requested));
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

// ============================================================================
// Mutation-hardening & boundary tests
// ============================================================================

test "matchChord exhaustive modifiers and named key kinds" {
    // @test(TUI-NAV-002.I2#cd081616)
    const ctrl_sp = Chord.parse("Ctrl+Space") catch unreachable;
    try expect(!matchChord(.{ .codepoint = ' ', .mods = .{ .ctrl = true, .shift = true } }, ctrl_sp));
    try expect(!matchChord(.{ .codepoint = ' ', .mods = .{ .ctrl = true, .alt = true } }, ctrl_sp));
    try expect(!matchChord(.{ .codepoint = ' ', .mods = .{ .ctrl = true, .super = true } }, ctrl_sp));
    try expect(!matchChord(.{ .codepoint = ' ', .mods = .{ .ctrl = true, .meta = true } }, ctrl_sp));
    try expect(!matchChord(.{ .codepoint = ' ', .mods = .{ .ctrl = true, .hyper = true } }, ctrl_sp));

    const sh_tab = Chord.parse("Shift+Tab") catch unreachable;
    try expect(matchChord(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }, sh_tab));
    try expect(!matchChord(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true, .alt = true } }, sh_tab));

    const alt_tab = Chord.parse("Alt+Tab") catch unreachable;
    try expect(matchChord(.{ .codepoint = vaxis.Key.tab, .mods = .{ .alt = true } }, alt_tab));
    try expect(!matchChord(.{ .codepoint = vaxis.Key.enter, .mods = .{ .alt = true } }, alt_tab));

    const alt_enter = Chord.parse("Alt+Enter") catch unreachable;
    try expect(matchChord(.{ .codepoint = vaxis.Key.enter, .mods = .{ .alt = true } }, alt_enter));
    try expect(!matchChord(.{ .codepoint = vaxis.Key.tab, .mods = .{ .alt = true } }, alt_enter));

    const sh_f12 = Chord.parse("Shift+F12") catch unreachable;
    try expect(matchChord(.{ .codepoint = vaxis.Key.f12, .mods = .{ .shift = true } }, sh_f12));
    try expect(!matchChord(.{ .codepoint = vaxis.Key.f11, .mods = .{ .shift = true } }, sh_f12));
}

test "local scrollback and plain-key modifiers edge cases kill negation mutants" {
    // @test(TUI-NAV-002.I1#032452be)
    // @test(TUI-NAV-001.E1#6f41801f)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Shift+PageDown local scroll passes .page_down to port:
    try expectEqual(Outcome.local_scroll, try r.handleKey(.{ .codepoint = vaxis.Key.page_down, .mods = .{ .shift = true } }));
    try expectEqual(ScrollKey.page_down, ft.last_scroll_key);

    // Ctrl+Shift+PageUp or Alt+Shift+PageUp NOT local scrollback -> forwarded to PTY:
    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = vaxis.Key.page_up, .mods = .{ .shift = true, .ctrl = true } }));
    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = vaxis.Key.page_up, .mods = .{ .shift = true, .alt = true } }));
    try expectEqual(@as(usize, 1), ft.scroll_calls); // only the one genuine Shift+PageDown

    // Lone Esc in AGENT via raw bytes writes verbatim 0x1b:
    ft.agent_len = 0;
    _ = try r.feedHostBytes("\x1b");
    try expectEqualStrings("\x1b", ft.agent_buf[0..ft.agent_len]);

    // Alt+Esc in AGENT forwards ESC ESC (not plain Esc); in MENU ignored (does not close menu):
    ft.agent_len = 0;
    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = vaxis.Key.escape, .mods = .{ .alt = true } }));
    try expectEqualStrings("\x1b\x1b", ft.agent_buf[0..ft.agent_len]);

    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(.{ .codepoint = vaxis.Key.escape, .mods = .{ .alt = true } }));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(.{ .codepoint = vaxis.Key.escape, .mods = .{ .ctrl = true } }));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(.{ .codepoint = 'a', .mods = .{ .shift = true } }));
    try expectEqual(focus.Focus.menu, r.currentFocus());

    // Multi-event chunk in feedHostBytes: `ab` reaches agent, Alt+M opens menu, trailing `c` opens Settings:
    var r2 = try makeRouter(&ft, &fo);
    defer r2.deinit();
    ft.agent_len = 0;
    _ = try r2.feedHostBytes("ab\x1bmc");
    try expectEqualStrings("ab", ft.agent_buf[0..ft.agent_len]);
    try expectEqual(focus.Focus.dialog, r2.currentFocus());
    try expectEqual(focus.DialogKind.settings, r2.focus.dialog.?.kind);
}

test "TUI-NAV-002.I4 mouse drag selects screen text and queues one clipboard copy" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-SEL-001.I1#1a210bfe)
    // @test(TUI-SEL-001.I2#fddfdc41)
    // @test(TUI-SEL-001.I4#1182812c)
    // @test(TUI-SEL-001.I5#6486ebec)
    const allocator = std.testing.allocator;
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try Router.init(allocator, .{
        .terminal = ft.termPort(),
        .overlay = fo.sink(),
    });
    defer r.deinit();

    // Plain click keeps forwarding press and release to the active PTY.
    try std.testing.expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 1, .row = 1, .button = .left, .action = .press }));
    try std.testing.expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 1, .row = 1, .button = .left, .action = .release }));
    try std.testing.expectEqual(@as(usize, 2), ft.mouse_calls);
    try std.testing.expect(r.selectionRange() == null);
    try std.testing.expect(r.takeSelectionCopyRange() == null);

    // Press + drag + release produces one selection range; drag/release are consumed.
    try std.testing.expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 2, .row = 1, .button = .left, .action = .press }));
    try std.testing.expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 6, .row = 2, .button = .left, .action = .motion }));
    try std.testing.expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 6, .row = 2, .button = .left, .action = .release }));
    try std.testing.expectEqual(@as(usize, 3), ft.mouse_calls);
    const range = r.takeSelectionCopyRange() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 2), range.start.col);
    try std.testing.expectEqual(@as(u16, 1), range.start.row);
    try std.testing.expectEqual(@as(u16, 6), range.end.col);
    try std.testing.expectEqual(@as(u16, 2), range.end.row);
    try std.testing.expect(r.takeSelectionCopyRange() == null);
    try std.testing.expect(r.selectionRange() != null);

    // Any key input clears the persistent selection.
    _ = try r.handleKey(.{ .codepoint = 'x' });
    try std.testing.expect(r.selectionRange() == null);

    // Paste input also clears an active selection.
    try std.testing.expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 2, .row = 1, .button = .left, .action = .press }));
    try std.testing.expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 4, .row = 1, .button = .left, .action = .motion }));
    try std.testing.expectEqual(Outcome.mouse_ignored, try r.handleMouse(.{ .col = 4, .row = 1, .button = .left, .action = .release }));
    try std.testing.expect(r.selectionRange() != null);
    try std.testing.expectEqual(Outcome.paste_forwarded, try r.handlePaste("cleared"));
    try std.testing.expect(r.selectionRange() == null);
}

test "TUI-NAV-002.I4 raw SGR drag selection works through feedHostBytes and does not forward drag" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-SEL-001.I1#1a210bfe)
    // @test(TUI-SEL-001.I4#1182812c)
    const allocator = std.testing.allocator;
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try Router.init(allocator, .{
        .terminal = ft.termPort(),
        .overlay = fo.sink(),
    });
    defer r.deinit();

    _ = try r.feedHostBytes("\x1b[<0;3;2M"); // press at 1-based (3,2) -> 0-based (2,1)
    _ = try r.feedHostBytes("\x1b[<32;5;2M"); // drag with left held to (4,1)
    _ = try r.feedHostBytes("\x1b[<35;6;2M"); // motion with button none still extends while down
    _ = try r.feedHostBytes("\x1b[<0;6;2m"); // release at (5,1)
    try std.testing.expectEqual(@as(usize, 1), ft.mouse_calls); // only initial press forwarded
    const range = r.takeSelectionCopyRange() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 2), range.start.col);
    try std.testing.expectEqual(@as(u16, 5), range.end.col);
}

test "encodeKey additional branches and convertMouse bounds" {
    // @test(TUI-NAV-002.I1#032452be)
    var buf: [64]u8 = undefined;
    try expectEqualStrings("\x1b\r", try encodeKey(.{ .codepoint = vaxis.Key.enter, .mods = .{ .alt = true } }, &buf));
    try expectEqualStrings("\x1b\t", try encodeKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .alt = true } }, &buf));
    try expectEqualStrings("\x08", try encodeKey(.{ .codepoint = vaxis.Key.backspace, .mods = .{ .ctrl = true } }, &buf));
    try expectEqualStrings("\x1b\x7f", try encodeKey(.{ .codepoint = vaxis.Key.backspace, .mods = .{ .alt = true } }, &buf));
    try expectEqualStrings("\x1b[1;5A", try encodeKey(.{ .codepoint = vaxis.Key.up, .mods = .{ .ctrl = true } }, &buf));

    // Home / End / F2 / F4 exact sequences:
    var b2: [64]u8 = undefined;
    try expectEqualStrings("\x1b[H", try encodeKey(charByteKey(vaxis.Key.home), &b2));
    try expectEqualStrings("\x1b[F", try encodeKey(charByteKey(vaxis.Key.end), &b2));
    try expectEqualStrings("\x1bOQ", try encodeKey(charByteKey(vaxis.Key.f2), &b2));
    try expectEqualStrings("\x1bOS", try encodeKey(charByteKey(vaxis.Key.f4), &b2));
    try expectEqualStrings("\x1b[24~", try encodeKey(charByteKey(vaxis.Key.f12), &b2));
    try expectEqualStrings("\x1b[3;3~", try encodeKey(.{ .codepoint = vaxis.Key.delete, .mods = .{ .alt = true } }, &b2));
    try expectEqualStrings("\x1b\x03", try encodeKey(.{ .codepoint = 'c', .mods = .{ .ctrl = true, .alt = true } }, &b2));
    try expectEqualStrings("\x1b[27;5;49~", try encodeKey(.{ .codepoint = '1', .mods = .{ .ctrl = true } }, &b2));
    try expectEqualStrings("\x00", try encodeKey(.{ .codepoint = '@', .mods = .{ .ctrl = true } }, &b2));
    try expectEqualStrings("\x1c", try encodeKey(.{ .codepoint = '\\', .mods = .{ .ctrl = true } }, &b2));
    try expectEqualStrings("\x1d", try encodeKey(.{ .codepoint = ']', .mods = .{ .ctrl = true } }, &b2));
    try expectEqualStrings("\x1e", try encodeKey(.{ .codepoint = '^', .mods = .{ .ctrl = true } }, &b2));
    try expectEqualStrings("\x1f", try encodeKey(.{ .codepoint = '_', .mods = .{ .ctrl = true } }, &b2));
    try expectEqualStrings("\x7f", try encodeKey(.{ .codepoint = '?', .mods = .{ .ctrl = true } }, &b2));

    // convertMouse negative coords rejected and buttons/actions/mods mapped:
    try expect(convertMouse(.{ .col = -1, .row = 2, .button = .left, .mods = .{}, .type = .press }) == null);
    try expect(convertMouse(.{ .col = 2, .row = -1, .button = .left, .mods = .{}, .type = .press }) == null);
    const me = convertMouse(.{ .col = 7, .row = 3, .button = .wheel_down, .mods = .{ .shift = true, .ctrl = true }, .type = .drag }).?;
    try expectEqual(@as(u16, 7), me.col);
    try expectEqual(terminal.vt.MouseButton.wheel_down, me.button);
    try expectEqual(terminal.vt.MouseAction.motion, me.action);
    try expect(me.mods.shift and me.mods.ctrl);
    const b8 = convertMouse(.{ .col = 0, .row = 0, .button = .button_8, .mods = .{}, .type = .release }).?;
    try expectEqual(terminal.vt.MouseButton.none, b8.button);
    try expectEqual(terminal.vt.MouseAction.release, b8.action);
}

test "Router error propagation for non-EPIPE write errors, guest spawn rollback and pending cap" {
    // @test(TUI-NAV-002.E1#ed144acb)
    // @test(TUI-NAV-002.I2#cd081616)
    // @test(TUI-NAV-002.I4#2a2a8183)
    // Non-EPIPE unexpected port write errors are surfaced via typed Error (never silently swallowed):
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        ft.fail_writes = true;
        ft.fail_err = error.LifecycleFailed;
        try expectError(error.LifecycleFailed, r.handleKey(charByteKey('a')));
        try expect(!r.agent_write_blocked);

        ft.fail_err = error.OutOfMemory;
        try expectError(error.OutOfMemory, r.handleKey(charByteKey('a')));
        try expectError(error.OutOfMemory, r.handlePaste("p"));
    }

    // Guest toggle spawn failure rolls back focus and never leaks shortcut bytes:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        ft.fail_toggle = true;
        try expectError(error.GuestSpawnFailed, r.handleKey(altChar('i')));
        try expectEqual(focus.Focus.agent, r.currentFocus());
        try expectEqual(focus.Focus.agent, ft.last_sync.mode);
        try expectEqual(@as(usize, 0), ft.agent_len);
        try expect(!r.vm_write_blocked);
    }

    // Pending byte buffer cap drains oversized unterminated OSC safely without emitting keystrokes:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        var input: std.ArrayList(u8) = .empty;
        defer input.deinit(std.testing.allocator);
        try input.appendSlice(std.testing.allocator, "\x1b]");
        try input.appendNTimes(std.testing.allocator, 'x', max_pending_bytes + 100);
        const sum = try r.feedHostBytes(input.items);
        try expectEqual(@as(usize, 0), sum.events_handled);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.vm_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expect(sum.dropped_bytes >= max_pending_bytes);
        try expect(sum.pending_bytes <= max_pending_bytes);
        try expect(r.pending.items.len <= max_pending_bytes);
        try expectEqual(focus.Focus.agent, r.currentFocus());

        // Terminating the discarded OSC via ST resumes clean ground-state parsing:
        const sum2 = try r.feedHostBytes("\x1b\\ok");
        try expectEqual(@as(usize, 2), sum2.events_handled);
        try expectEqualStrings("ok", ft.agent_buf[0..ft.agent_len]);
    }

    // Overlay raw byte discard and confirm paste routing:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        try r.openDialogForHost(.network);
        try r.enterConfirm();
        try expectEqual(Outcome.paste_delivered_dialog, try r.handlePaste("confirm-paste"));
        try expectEqual(Outcome.ignored, try r.handleRawKeyBytes("raw-bytes"));
        try expectEqual(@as(usize, 0), ft.agent_len);
        _ = try r.handleKey(charByteKey(vaxis.Key.escape)); // confirm -> root
        try expectEqual(Outcome.ignored, try r.handleRawKeyBytes("more"));
        try expectEqual(focus.Focus.dialog, r.currentFocus());
    }
}

test "handleBackgroundEvent counter arithmetic exact and saturating" {
    // @test(TUI-NAV-001.I4#eb9a6627)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // approval_closed at 0 saturates without underflow:
    try r.handleBackgroundEvent(.daemon_event, .approval_closed);
    try expectEqual(@as(u32, 0), r.menu_model.counts.open_approvals);
    try expectEqual(@as(u32, 0), r.menu_model.counts.unread_count);

    try r.handleBackgroundEvent(.daemon_event, .notification_only);
    try expectEqual(@as(u32, 0), r.menu_model.counts.open_approvals);
    try expectEqual(@as(u32, 1), r.menu_model.counts.unread_count);

    try r.handleBackgroundEvent(.daemon_event, .approval_requested);
    try expectEqual(@as(u32, 1), r.menu_model.counts.open_approvals);
    try expectEqual(@as(u32, 2), r.menu_model.counts.unread_count);

    try r.handleBackgroundEvent(.daemon_event, .approval_closed);
    try expectEqual(@as(u32, 0), r.menu_model.counts.open_approvals);
    try expectEqual(@as(u32, 2), r.menu_model.counts.unread_count); // close does not change unread

    try r.handleBackgroundEvent(.daemon_event, .{ .counts = .{ .open_approvals = 11, .unread_count = 22, .blocked_hosts = 33, .secret_count = 44, .mount_count = 55 } });
    try expectEqual(menu.Counts{ .open_approvals = 11, .unread_count = 22, .blocked_hosts = 33, .secret_count = 44, .mount_count = 55 }, r.menu_model.counts);
}

test "integration: real Manager paste DEC 2004 wrapping and mouse wheel scrollback across AGENT and VM" {
    // @test(TUI-NAV-002.I1#032452be)
    // @test(TUI-NAV-002.I4#2a2a8183)
    const allocator = std.testing.allocator;
    var spawner = FakeManagerSpawner{};
    var mgr: Manager = undefined;
    try initRealManager(allocator, &mgr, &spawner);
    defer mgr.deinit();
    var cfg = try HostConfig.defaults(allocator, .{});
    defer cfg.deinit(allocator);
    var fo = FakeOverlay{};
    var r = try Router.initForManager(allocator, &mgr, cfg, fo.sink());
    defer r.deinit();

    const agent_h = spawner.agent_handles[0].?;
    agent_h.pushOutput("\x1b[?2004h");
    try expectEqual(Outcome.paste_forwarded, try r.handlePaste("agent paste\nline2"));
    var abuf: [128]u8 = undefined;
    try expectEqualStrings("\x1b[200~agent paste\nline2\x1b[201~", agent_h.lastWritten(&abuf));

    // Switch to VM -> paste goes only to VM PTY with its own bracketed-paste encoding:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.vm, r.currentFocus());
    const vm_h = spawner.vm_handles[0].?;
    const ag_wc = agent_h.writeCount();
    vm_h.pushOutput("\x1b[?2004h");
    try expectEqual(Outcome.paste_forwarded, try r.handlePaste("vm-paste"));
    var vbuf: [64]u8 = undefined;
    try expectEqualStrings("\x1b[200~vm-paste\x1b[201~", vm_h.lastWritten(&vbuf));
    try expectEqual(ag_wc, agent_h.writeCount());

    // Switch back to AGENT; VM exits in background while in AGENT -> stays AGENT:
    _ = try r.handleKey(altChar('i'));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    vm_h.simulateExit(.{ .code = 0 });
    try r.pollTick();
    try expect(!mgr.hasVm());
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(terminal.manager.Focus.agent, mgr.currentFocus());

    // Mouse wheel when VT mouse mode is OFF scrolls local scrollback without PTY write:
    agent_h.pushOutput("\x1b[?1000l");
    for (0..40) |i| {
        var lb: [32]u8 = undefined;
        const line = std.fmt.bufPrint(&lb, "line {d}\r\n", .{i}) catch unreachable;
        agent_h.pushOutput(line);
    }
    const wc0 = agent_h.writeCount();
    try expectEqual(Outcome.mouse_scrolled, try r.handleMouse(.{ .col = 2, .row = 2, .button = .wheel_up, .action = .press }));
    try expectEqual(wc0, agent_h.writeCount());
    try expect(agent_h.pointer().isScrolledBack());

    // When VT mouse mode is ON, mouse wheel forwards to PTY:
    agent_h.pushOutput("\x1b[?1000h\x1b[?1006h");
    const wc1 = agent_h.writeCount();
    try expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{ .col = 2, .row = 2, .button = .wheel_up, .action = .press }));
    try expectEqual(wc1 + 1, agent_h.writeCount());
}

test "encodeKey modified Tab Enter keypad Enter PUA functional keys and Shift+Esc" {
    // @test(TUI-NAV-002.I1#032452be)
    // @test(TUI-NAV-001.I3#d6169625)
    // @test(TUI-NAV-001.E1#6f41801f)
    var buf: [64]u8 = undefined;

    // Ctrl+Tab uses xterm modifyOtherKeys with key code 9:
    try expectEqualStrings("\x1b[27;5;9~", try encodeKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .ctrl = true } }, &buf));
    try expectEqualStrings("\x1b[27;6;9~", try encodeKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .ctrl = true, .shift = true } }, &buf));

    // Alt+Shift+Tab must preserve Shift (not collapse to plain Alt+Tab):
    const alt_sh_tab = try encodeKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .alt = true, .shift = true } }, &buf);
    try expect(alt_sh_tab.len > 0 and !std.mem.eql(u8, alt_sh_tab, "\x1b\t"));
    const is_bt_tab = std.mem.eql(u8, alt_sh_tab, "\x1b\x1b[Z");
    const is_mok_tab = std.mem.eql(u8, alt_sh_tab, "\x1b[27;4;9~");
    try expect(is_bt_tab or is_mok_tab);

    // Plain / Alt+Enter stay legacy CR; Shift / Ctrl+Alt chords preserve modifiers via CSI 27:
    try expectEqualStrings("\r", try encodeKey(.{ .codepoint = vaxis.Key.enter }, &buf));
    try expectEqualStrings("\x1b\r", try encodeKey(.{ .codepoint = vaxis.Key.enter, .mods = .{ .alt = true } }, &buf));
    try expectEqualStrings("\x1b[27;2;13~", try encodeKey(.{ .codepoint = vaxis.Key.enter, .mods = .{ .shift = true } }, &buf));
    try expectEqualStrings("\x1b[27;5;13~", try encodeKey(.{ .codepoint = vaxis.Key.enter, .mods = .{ .ctrl = true } }, &buf));
    try expectEqualStrings("\x1b[27;7;13~", try encodeKey(.{ .codepoint = vaxis.Key.enter, .mods = .{ .ctrl = true, .alt = true } }, &buf));

    // Keypad Enter maps cleanly to Enter (including modifier forms):
    try expectEqualStrings("\r", try encodeKey(.{ .codepoint = vaxis.Key.kp_enter }, &buf));
    try expectEqualStrings("\x1b\r", try encodeKey(.{ .codepoint = vaxis.Key.kp_enter, .mods = .{ .alt = true } }, &buf));
    try expectEqualStrings("\x1b[27;2;13~", try encodeKey(.{ .codepoint = vaxis.Key.kp_enter, .mods = .{ .shift = true } }, &buf));
    try expectEqualStrings("\x1b[27;5;13~", try encodeKey(.{ .codepoint = vaxis.Key.kp_enter, .mods = .{ .ctrl = true } }, &buf));
    try expectEqualStrings("\x1b[27;7;13~", try encodeKey(.{ .codepoint = vaxis.Key.kp_enter, .mods = .{ .ctrl = true, .alt = true } }, &buf));

    // Bare Kitty/vaxis PUA modifier & lock keys with no text never encode 3 UTF-8 PUA bytes:
    const pua_keys = [_]u21{
        vaxis.Key.left_shift,  vaxis.Key.left_control,  vaxis.Key.left_alt,
        vaxis.Key.right_shift, vaxis.Key.right_control, vaxis.Key.caps_lock,
        vaxis.Key.scroll_lock, vaxis.Key.num_lock,
    };
    for (pua_keys) |cp| {
        try expectEqualStrings("", try encodeKey(.{ .codepoint = cp }, &buf));
        // Even if terminal reports the modifier active on its own press (ctrl/shift mod flag set):
        try expectEqualStrings("", try encodeKey(.{ .codepoint = cp, .mods = .{ .ctrl = true, .shift = true } }, &buf));
    }
    try expectEqualStrings("", try encodeKey(.{ .codepoint = vaxis.Key.f13, .mods = .{ .alt = true } }, &buf));

    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // kp_enter in AGENT maps to Enter (\r) -> forwarded once:
    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = vaxis.Key.kp_enter }));
    try expectEqualStrings("\r", ft.agent_buf[0..ft.agent_len]);
    ft.agent_len = 0;
    ft.agent_write_calls = 0;
    ft.agent_write_attempts = 0;
    for (pua_keys) |cp| {
        try expectEqual(Outcome.ignored, try r.handleKey(.{ .codepoint = cp }));
    }
    try expectEqual(@as(usize, 0), ft.agent_write_calls);
    try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
    try expectEqual(@as(usize, 0), ft.agent_len);

    // Shift+Esc is NOT plain Esc:
    try expect(!isPlainEscape(.{ .codepoint = vaxis.Key.escape, .mods = .{ .shift = true } }));
    try expect(isPlainEscape(.{ .codepoint = vaxis.Key.escape }));

    // Shift+Esc in MENU must not dismiss menu:
    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(.{ .codepoint = vaxis.Key.escape, .mods = .{ .shift = true } }));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    // Also via Kitty modifyOtherKeys raw bytes CSI 27;2;27~:
    _ = try r.feedHostBytes("\x1b[27;2;27~");
    try expectEqual(focus.Focus.menu, r.currentFocus());

    // Shift+Esc in DIALOG root must not close dialog:
    _ = try r.handleKey(charByteKey('s'));
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    _ = try r.handleKey(.{ .codepoint = vaxis.Key.escape, .mods = .{ .shift = true } });
    try expectEqual(focus.Focus.dialog, r.currentFocus());

    // Plain Esc in MENU still closes menu:
    _ = try r.handleKey(charByteKey(vaxis.Key.escape)); // close dialog
    _ = try r.handleKey(altChar('m'));
    try expectEqual(focus.Focus.menu, r.currentFocus());
    _ = try r.handleKey(.{ .codepoint = vaxis.Key.escape });
    try expectEqual(focus.Focus.agent, r.currentFocus());
}

fn makeAdversarialOversizedPayload(allocator: std.mem.Allocator) ![]u8 {
    const pat = "\x1b" ++ "s\x1bqa\x1bf\r\nrm -rf /secret --force\nTOKEN=ghp_supersecretvalue0123456789\x1b]52;c;SGl0\x07\x1b[31m\x1b[201x\x1b[20\x1b\x1b[199~";
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    while (out.items.len < max_pending_bytes + 8192) {
        try out.appendSlice(allocator, pat);
    }
    // Non-degenerate fixture proof: payload itself contains NO real paste end marker,
    // but DOES contain Esc and multiple menu/exit command characters and exceeds 64 KiB:
    std.debug.assert(std.mem.indexOf(u8, out.items, "\x1b[201~") == null);
    return out.toOwnedSlice(allocator);
}

test "TUI-NAV-002 oversized bracketed pastes in MENU and Secrets DIALOG never leak bytes or break overlays" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-002.S3#91daac4e)
    // @test(TUI-NAV-002.S2#bce8b03b)
    // @test(TUI-NAV-001.I3#d6169625)
    const allocator = std.testing.allocator;
    const payload = try makeAdversarialOversizedPayload(allocator);
    defer allocator.free(payload);
    try expect(payload.len > parser_paste_limit);
    try expect(payload.len > max_pending_bytes);

    var framed: std.ArrayList(u8) = .empty;
    defer framed.deinit(allocator);
    try framed.appendSlice(allocator, "\x1b[200~");
    try framed.appendSlice(allocator, payload);
    try framed.appendSlice(allocator, "\x1b[201~");

    // 1) MENU: oversized terminated paste one-shot -> zero events, zero PTY, zero overlay paste, stays MENU:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));
        try expectEqual(focus.Focus.menu, r.currentFocus());

        const sum = try r.feedHostBytes(framed.items);
        try expectEqual(@as(usize, 0), sum.events_handled);
        try expect(sum.pending_bytes <= max_pending_bytes);
        try expect(r.pending.items.len <= max_pending_bytes);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.vm_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expectEqual(@as(usize, 0), fo.paste_calls);
        try expectEqual(@as(usize, 0), fo.key_calls);
        try expectEqual(focus.Focus.menu, r.currentFocus());

        // Overlay state not broken: single key still dispatches its dialog:
        _ = try r.feedHostBytes("s");
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
    }

    // 2) MENU: unterminated oversized paste fed in irregular tiny chunks (splitting headers/markers),
    //    then terminated later -> zero events throughout, then clean recovery:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));

        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(allocator);
        try stream.appendSlice(allocator, "\x1b[200~");
        try stream.appendSlice(allocator, payload);

        // Start chunk at 2 bytes ("\x1b[") so we exercise split bp_start without a standalone 1-byte Esc read
        // (a lone "\x1b" feed is contractually a plain Escape keypress per TUI-NAV-001.S2 tests).
        const step_sizes = [_]usize{ 2, 1, 5, 3, 1021, 7, 4093, 11, 2, 2049 };
        var pos: usize = 0;
        var idx: usize = 0;
        while (pos < stream.items.len) {
            const n = @min(step_sizes[idx % step_sizes.len], stream.items.len - pos);
            const s = try r.feedHostBytes(stream.items[pos..][0..n]);
            try expectEqual(@as(usize, 0), s.events_handled);
            try expect(s.pending_bytes <= max_pending_bytes);
            try expect(r.pending.items.len <= max_pending_bytes);
            try expectEqual(focus.Focus.menu, r.currentFocus());
            pos += n;
            idx += 1;
        }
        // Close paste marker split across calls:
        const e1 = try r.feedHostBytes("\x1b[20");
        try expectEqual(@as(usize, 0), e1.events_handled);
        const e2 = try r.feedHostBytes("1~");
        try expectEqual(@as(usize, 0), e2.events_handled);
        try expectEqual(focus.Focus.menu, r.currentFocus());
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expectEqual(@as(usize, 0), fo.paste_calls);
        try expectEqual(@as(usize, 0), fo.key_calls);

        // Subsequent real menu key 'n' works and opens Network dialog:
        _ = try r.feedHostBytes("n");
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(focus.DialogKind.network, r.focus.dialog.?.kind);
    }

    // 3) DIALOG (Secrets root and sub_form): oversized paste delivers zero bytes to dialog and PTYs,
    //    and Esc inside paste never pops sub_form or closes dialog:
    for ([_]bool{ false, true }) |with_subform| {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));
        _ = try r.handleKey(charByteKey('s'));
        try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
        if (with_subform) try r.enterSubForm();
        const expected_layer = r.focus.dialog.?.layer;

        const sum = try r.feedHostBytes(framed.items);
        try expectEqual(@as(usize, 0), sum.events_handled);
        try expectEqual(@as(usize, 0), fo.paste_calls);
        try expectEqual(@as(usize, 0), fo.dialogPasteSlice().len);
        try expectEqual(@as(usize, 0), fo.key_calls);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.vm_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(expected_layer, r.focus.dialog.?.layer);

        // Normal masked-input token paste still works right after oversized discard:
        const s2 = try r.feedHostBytes("\x1b[200~ghp_RealToken99\x1b[201~");
        try expectEqual(@as(usize, 1), s2.events_handled);
        try expectEqualStrings("ghp_RealToken99", fo.dialogPasteSlice());
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(focus.Focus.dialog, r.currentFocus());
    }
}

test "TUI-NAV-002 oversized OSC CSI DCS drain to real terminator and >64KiB valid streams preserve framing" {
    // @test(TUI-NAV-002.I1#032452be)
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.I5#9bac963a)
    const allocator = std.testing.allocator;

    // Oversized unterminated OSC in MENU with bare ESC inside: never emits keystrokes, menu stays open:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));

        var osc: std.ArrayList(u8) = .empty;
        defer osc.deinit(allocator);
        try osc.appendSlice(allocator, "\x1b]999;");
        try osc.appendNTimes(allocator, 'A', max_pending_bytes + 256);
        // Bare ESC inside oversized OSC followed by shell command bytes (not ST!):
        try osc.appendSlice(allocator, "\x1b]s\touch /tmp/pwned\nq");
        const s = try r.feedHostBytes(osc.items);
        try expectEqual(@as(usize, 0), s.events_handled);
        try expect(s.pending_bytes <= max_pending_bytes);
        try expect(r.pending.items.len <= max_pending_bytes);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), fo.key_calls);
        try expectEqual(focus.Focus.menu, r.currentFocus());

        // BEL terminates OSC discard -> subsequent menu key works:
        const s2 = try r.feedHostBytes("\x07n");
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(focus.DialogKind.network, r.focus.dialog.?.kind);
        try expect(s2.events_handled >= 1);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
    }

    // Oversized OSC in AGENT terminated by ST and split ST across chunks -> resumes at exact byte after ST:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        var osc: std.ArrayList(u8) = .empty;
        defer osc.deinit(allocator);
        try osc.appendSlice(allocator, "\x1b]0;");
        try osc.appendNTimes(allocator, 'B', max_pending_bytes + 300);
        const s1 = try r.feedHostBytes(osc.items);
        try expectEqual(@as(usize, 0), s1.events_handled);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        const s2 = try r.feedHostBytes("\x1b");
        try expectEqual(@as(usize, 0), s2.events_handled);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        const s3 = try r.feedHostBytes("\\xy");
        try expectEqual(@as(usize, 2), s3.events_handled);
        try expectEqualStrings("xy", ft.agent_buf[0..ft.agent_len]);
        try expectEqual(@as(usize, 0), ft.paste_calls);
    }

    // Oversized CSI (never a final byte for 64 KiB+) in AGENT drains until CSI final byte only:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        var csi: std.ArrayList(u8) = .empty;
        defer csi.deinit(allocator);
        try csi.appendSlice(allocator, "\x1b[");
        try csi.appendNTimes(allocator, '1', max_pending_bytes + 512);
        const s1 = try r.feedHostBytes(csi.items);
        try expectEqual(@as(usize, 0), s1.events_handled);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expect(s1.pending_bytes <= max_pending_bytes);
        try expect(r.pending.items.len <= max_pending_bytes);

        // First CSI final byte ('~') completes discard; trailing 'k' reaches PTY, no '1's leaked:
        const s2 = try r.feedHostBytes("~k");
        try expectEqual(@as(usize, 1), s2.events_handled);
        try expectEqualStrings("k", ft.agent_buf[0..ft.agent_len]);
        try expectEqual(@as(usize, 0), ft.paste_calls);
    }

    // Oversized DCS in AGENT drains until ST:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        var dcs: std.ArrayList(u8) = .empty;
        defer dcs.deinit(allocator);
        try dcs.appendSlice(allocator, "\x1bP");
        try dcs.appendNTimes(allocator, 'q', max_pending_bytes + 256);
        const s1 = try r.feedHostBytes(dcs.items);
        try expectEqual(@as(usize, 0), s1.events_handled);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expect(s1.pending_bytes <= max_pending_bytes);
        const s2 = try r.feedHostBytes("\x1b\\Z");
        try expectEqual(@as(usize, 1), s2.events_handled);
        try expectEqualStrings("Z", ft.agent_buf[0..ft.agent_len]);
    }

    // Oversized paste in AGENT: zero PTY keystrokes AND zero partial paste writes; clean paste after:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        const payload = try makeAdversarialOversizedPayload(allocator);
        defer allocator.free(payload);
        var framed: std.ArrayList(u8) = .empty;
        defer framed.deinit(allocator);
        try framed.appendSlice(allocator, "\x1b[200~");
        try framed.appendSlice(allocator, payload);
        try framed.appendSlice(allocator, "\x1b[201~");
        const s = try r.feedHostBytes(framed.items);
        try expectEqual(@as(usize, 0), s.events_handled);
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expectEqual(focus.Focus.agent, r.currentFocus());

        const s2 = try r.feedHostBytes("\x1b[200~normal-paste\x1b[201~");
        try expectEqual(@as(usize, 1), s2.events_handled);
        try expectEqualStrings("normal-paste", ft.last_paste[0..ft.last_paste_len]);
    }

    // Valid > 64 KiB ground keystream is streamed incrementally with zero dropped bytes
    // AND pending backing capacity stays bounded DURING the loop (not merely shrunk in defer):
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        const total: usize = 3 * max_pending_bytes + 1234;
        var big: std.ArrayList(u8) = .empty;
        defer big.deinit(allocator);
        try big.appendNTimes(allocator, 'k', total);
        const s = try r.feedHostBytes(big.items);
        try expectEqual(total, s.events_handled);
        try expectEqual(@as(usize, 0), s.dropped_bytes);
        try expectEqual(@as(usize, 0), s.pending_bytes);
        try expectEqual(total, ft.agent_write_calls);
        try expect(r.pending.capacity <= max_paste_collect_bytes * 2);
        try expect(r.pending.items.len <= max_paste_collect_bytes);

        // Multi-megabyte single feedHostBytes call with interleaved CSI/OSC/paste sequences also
        // keeps pending.items.len and pending.capacity bounded to O(max_paste_collect_bytes):
        var mb: std.ArrayList(u8) = .empty;
        defer mb.deinit(allocator);
        while (mb.items.len < 3 * 1024 * 1024) {
            try mb.appendNTimes(allocator, 'z', 997);
            try mb.appendSlice(allocator, "\x1b[A\x1b]0;t\x07\x1b[200~ok\x1b[201~");
        }
        ft.agent_len = 0;
        ft.agent_write_calls = 0;
        ft.paste_calls = 0;
        const s_mb = try r.feedHostBytes(mb.items);
        try expect(s_mb.events_handled > 0);
        try expectEqual(@as(usize, 0), s_mb.dropped_bytes);
        try expectEqual(@as(usize, 0), s_mb.pending_bytes);
        try expect(r.pending.items.len <= max_paste_collect_bytes);
        try expect(r.pending.capacity <= max_paste_collect_bytes * 2);
        try expect(ft.paste_calls > 1000);
        try expect(ft.last_paste_len >= 2);
        for (ft.last_paste[0..ft.last_paste_len]) |b| {
            try expect(b == 'o' or b == 'k'); // every paste delivery carried only clean "ok" payload bytes
        }
    }

    // Bracketed paste with payload of exactly parser_paste_limit preserves single-paste framing
    // even when bp_start and bp_end are split across separate feedHostBytes calls:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));
        var sum_events: usize = 0;
        const chunks = [_][]const u8{ "\x1b[", "20", "0~" };
        for (chunks) |c| sum_events += (try r.feedHostBytes(c)).events_handled;

        const body = try allocator.alloc(u8, parser_paste_limit);
        defer allocator.free(body);
        @memset(body, 'p');
        var off: usize = 0;
        while (off < body.len) {
            const n = @min(@as(usize, 4093), body.len - off);
            sum_events += (try r.feedHostBytes(body[off..][0..n])).events_handled;
            off += n;
        }
        sum_events += (try r.feedHostBytes("\x1b[20")).events_handled;
        sum_events += (try r.feedHostBytes("1~")).events_handled;
        try expectEqual(@as(usize, 1), sum_events);
        try expectEqual(focus.Focus.menu, r.currentFocus());
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expectEqual(@as(usize, 0), fo.paste_calls);

        // Same 64 KiB paste in DIALOG is delivered as ONE paste event of full size:
        _ = try r.handleKey(charByteKey('s'));
        fo.paste_len = 0;
        var framed: std.ArrayList(u8) = .empty;
        defer framed.deinit(allocator);
        try framed.appendSlice(allocator, "\x1b[200~");
        try framed.appendSlice(allocator, body);
        try framed.appendSlice(allocator, "\x1b[201~");
        const s2 = try r.feedHostBytes(framed.items);
        try expectEqual(@as(usize, 1), s2.events_handled);
        try expectEqual(@as(usize, 1), fo.paste_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
    }
}

test "TUI-NAV-002 property: oversized adversarial paste chunks and near-miss markers never inject across 2000 runs" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.I5#9bac963a)
    const testutil = @import("testutil");
    const Runner = struct {
        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            var ft = FakeTerminal{};
            var fo = FakeOverlay{};
            var r = try Router.init(allocator, .{
                .terminal = ft.termPort(),
                .overlay = fo.sink(),
            });
            defer r.deinit();

            const mode_choice = rng.uintLessThan(u8, 3);
            const expected_focus: focus.Focus = switch (mode_choice) {
                0 => .menu,
                1 => .dialog,
                else => .agent,
            };
            switch (mode_choice) {
                0 => _ = try r.handleKey(altChar('m')),
                1 => {
                    _ = try r.handleKey(altChar('m'));
                    _ = try r.handleKey(charByteKey('s'));
                    if (rng.uintLessThan(u8, 2) == 0) try r.enterSubForm();
                },
                else => {},
            }
            const expected_layer: ?focus.DialogLayer = if (r.focus.dialog) |d| d.layer else null;

            var stream: std.ArrayList(u8) = .empty;
            defer stream.deinit(allocator);
            try stream.appendSlice(allocator, "\x1b[200~");
            // Build > 64 KiB adversarial body with random near-miss end markers and ESC sequences:
            const safe_frags = [_][]const u8{
                "\x1b[201",       "\x1b[201x", "\x1b\x1b", "\x1b",       "sqafr", "rm -rf /\n",
                "\x1b]0;pwn\x07", "\x1b[200~", "q\r",      "secret=xyz",
            };
            while (stream.items.len < max_pending_bytes + 1024) {
                const f = safe_frags[rng.uintLessThan(usize, safe_frags.len)];
                try stream.appendSlice(allocator, f);
            }
            // Ensure genuine bp_end occurs nowhere inside body (safe_frags never form it across concat?
            // "\x1b[201" + "~..." isn't in safe_frags so '~' never directly follows "\x1b[201"):
            std.debug.assert(std.mem.indexOf(u8, stream.items[6..], "\x1b[201~") == null);
            try stream.appendSlice(allocator, "\x1b[201~");

            // Random chunk boundaries across the entire stream:
            var pos: usize = 0;
            var total_events: usize = 0;
            while (pos < stream.items.len) {
                const n = @min(rng.intRangeAtMost(usize, 1, 6000), stream.items.len - pos);
                const s = try r.feedHostBytes(stream.items[pos..][0..n]);
                total_events += s.events_handled;
                try expect(s.pending_bytes <= max_pending_bytes + 16);
                try expect(r.pending.items.len <= max_pending_bytes + 16);
                pos += n;
            }
            try expectEqual(@as(usize, 0), total_events);
            try expectEqual(expected_focus, r.currentFocus());
            if (expected_layer) |l| try expectEqual(l, r.focus.dialog.?.layer);
            try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
            try expectEqual(@as(usize, 0), ft.paste_calls);
            try expectEqual(@as(usize, 0), fo.paste_calls);
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);
}

test "TUI-NAV-002 paste limit exact boundary and normal OSC framing remain faithful" {
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-002.S2#bce8b03b)
    // @test(TUI-NAV-002.I4#2a2a8183)
    const allocator = std.testing.allocator;

    // Exactly parser_paste_limit bytes delivered whole (1 event, 1 paste delivery, no splitting);
    // parser_paste_limit + 1 payload bytes discarded whole (0 events, 0 paste deliveries):
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));
        _ = try r.handleKey(charByteKey('s'));
        try expectEqual(focus.Focus.dialog, r.currentFocus());

        var framed: std.ArrayList(u8) = .empty;
        defer framed.deinit(allocator);
        try framed.appendSlice(allocator, "\x1b[200~");
        try framed.appendNTimes(allocator, 'x', parser_paste_limit);
        try framed.appendSlice(allocator, "\x1b[201~");
        const s1 = try r.feedHostBytes(framed.items);
        try expectEqual(@as(usize, 1), s1.events_handled);
        try expectEqual(@as(usize, 1), fo.paste_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());

        fo.paste_calls = 0;
        fo.paste_len = 0;
        framed.clearRetainingCapacity();
        try framed.appendSlice(allocator, "\x1b[200~");
        try framed.appendNTimes(allocator, 'y', parser_paste_limit + 1);
        try framed.appendSlice(allocator, "\x1b[201~");
        const s2 = try r.feedHostBytes(framed.items);
        try expectEqual(@as(usize, 0), s2.events_handled);
        try expectEqual(@as(usize, 0), fo.paste_calls);
        try expectEqual(@as(usize, 0), fo.dialogPasteSlice().len);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(focus.Focus.dialog, r.currentFocus());
    }

    // Small OSC sequences (BEL, ST, bare-ESC resync, and OSC 52 clipboard reply) framed identically to vaxis:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();

        const s1 = try r.feedHostBytes("\x1b]0;window-title\x07z");
        try expectEqual(@as(usize, 1), s1.events_handled);
        try expectEqualStrings("z", ft.agent_buf[0..ft.agent_len]);

        ft.agent_len = 0;
        const s2 = try r.feedHostBytes("\x1b]2;other-title\x1b\\q");
        try expectEqual(@as(usize, 1), s2.events_handled);
        try expectEqualStrings("q", ft.agent_buf[0..ft.agent_len]);

        // Bare ESC inside small OSC aborts OSC body and lets ESC + next byte parse as normal sequence:
        ft.agent_len = 0;
        const s3 = try r.feedHostBytes("\x1b]0;broken\x1b[m");
        try expect(s3.events_handled <= 1);
        try expect(r.pending.items.len <= max_pending_bytes);

        // OSC 52 clipboard reply freed cleanly without touching PTY:
        ft.agent_len = 0;
        const s4 = try r.feedHostBytes("\x1b]52;c;aGVsbG8=\x07");
        try expectEqual(@as(usize, 0), s4.events_handled);
        try expectEqual(@as(usize, 0), ft.agent_len);
        try expectEqual(@as(usize, 0), ft.paste_calls);
    }
}

test "TUI-NAV-002 64KiB refill boundary never splits ESC paste, Alt+H, or Alt+Left sequences" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-002.I1#032452be)
    // @test(TUI-NAV-002.S2#bce8b03b)
    // @test(TUI-NAV-002.S3#91daac4e)
    // @test(TUI-NAV-001.I1#8b86f976)
    // @test(TUI-NAV-001.I2#45fa698d)
    const allocator = std.testing.allocator;

    // 1) 65535 bytes + "\x1b[200~SECRET_TOKEN\x1b[201~" in MENU (single feedHostBytes call):
    //    ESC is at exact index max_pending_bytes - 1 (65535). Overlay must stay open, zero PTY bytes.
    {
        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(allocator);
        try stream.appendNTimes(allocator, 'x', max_pending_bytes - 1);
        try stream.appendSlice(allocator, "\x1b[200~SECRET_TOKEN\x1b[201~");
        try expectEqual(max_pending_bytes - 1 + "\x1b[200~SECRET_TOKEN\x1b[201~".len, stream.items.len);
        try expectEqual(@as(usize, 0x1b), stream.items[max_pending_bytes - 1]);

        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));
        try expectEqual(focus.Focus.menu, r.currentFocus());

        _ = try r.feedHostBytes(stream.items);
        try expect(r.parser.paste == null);
        try expectEqual(focus.Focus.menu, r.currentFocus());
        try expectEqual(@as(usize, 0), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.vm_write_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expectEqual(@as(usize, 0), fo.paste_calls);
        try expectEqual(@as(usize, 0), fo.key_calls);
        try expectEqual(@as(usize, 0), r.pending.items.len);
        try expect(r.pending.capacity <= max_paste_collect_bytes * 2);

        // Menu still dispatches normally afterwards:
        _ = try r.feedHostBytes("s");
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
    }

    // 2) Same 65535 + paste stream in Secrets DIALOG (root and sub_form):
    //    overlay stays open at the same layer and SECRET_TOKEN arrives cleanly as ONE dialogPaste:
    for ([_]bool{ false, true }) |with_subform| {
        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(allocator);
        try stream.appendNTimes(allocator, 'x', max_pending_bytes - 1);
        try stream.appendSlice(allocator, "\x1b[200~SECRET_TOKEN\x1b[201~");

        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));
        _ = try r.handleKey(charByteKey('s'));
        if (with_subform) try r.enterSubForm();
        const expected_layer = r.focus.dialog.?.layer;

        _ = try r.feedHostBytes(stream.items);
        try expect(r.parser.paste == null);
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(expected_layer, r.focus.dialog.?.layer);
        try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
        try expectEqual(@as(usize, 1), fo.paste_calls);
        try expectEqualStrings("SECRET_TOKEN", fo.dialogPasteSlice());
        try expectEqual(@as(u21, 'x'), fo.last_key_code); // no framing bytes leaked as dialog keys
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expect(r.pending.capacity <= max_paste_collect_bytes * 2);
    }

    // 3) 65535 bytes + "\x1bm" in AGENT: menu opens and 'h' (or split Esc) is NOT leaked to PTY:
    {
        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(allocator);
        try stream.appendNTimes(allocator, 'k', max_pending_bytes - 1);
        try stream.appendSlice(allocator, "\x1bm");
        try expectEqual(@as(usize, 0x1b), stream.items[max_pending_bytes - 1]);

        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();

        const s = try r.feedHostBytes(stream.items);
        try expect(r.parser.paste == null);
        try expectEqual(focus.Focus.menu, r.currentFocus());
        try expectEqual(@as(usize, 65535), ft.agent_write_calls);
        try expectEqual(@as(usize, 0), ft.vm_write_calls);
        try expectEqual(@as(usize, 0), ft.paste_calls);
        try expectEqual(@as(usize, 0), ft.agent_len - 16384); // buffer saturated with 'k' only
        for (ft.agent_buf) |b| try expectEqual(@as(u8, 'k'), b);
        try expectEqual(max_pending_bytes - 1 + 1, s.events_handled);
        try expect(r.pending.capacity <= max_paste_collect_bytes * 2);
    }

    // 4) 65534 bytes + "\x1b\x1b[D" (rxvt Alt+Left) in AGENT -> single Alt+Left key event,
    //    never Alt+Esc + '[' + 'D':
    {
        // (a) Non-key OSC prefix of exact length 65534 -> ONLY Alt+Left event in the whole stream:
        var osc_prefix: std.ArrayList(u8) = .empty;
        defer osc_prefix.deinit(allocator);
        try osc_prefix.appendSlice(allocator, "\x1b]0;");
        try osc_prefix.appendNTimes(allocator, 'A', max_pending_bytes - 2 - "\x1b]0;".len - 1);
        try osc_prefix.append(allocator, 0x07);
        try expectEqual(max_pending_bytes - 2, osc_prefix.items.len);
        try osc_prefix.appendSlice(allocator, "\x1b\x1b[D");
        try expectEqual(@as(usize, 0x1b), osc_prefix.items[max_pending_bytes - 2]);
        try expectEqual(@as(usize, 0x1b), osc_prefix.items[max_pending_bytes - 1]);

        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        const s = try r.feedHostBytes(osc_prefix.items);
        try expect(r.parser.paste == null);
        try expectEqual(@as(usize, 1), s.events_handled);
        try expectEqual(@as(usize, 0), s.dropped_bytes);
        try expectEqual(@as(usize, 1), ft.agent_write_calls);
        try expectEqualStrings("\x1b[1;3D", ft.agent_buf[0..ft.agent_len]);
        try expectEqual(focus.Focus.agent, r.currentFocus());

        // (b) Ground 'k' prefix of exact length 65534 -> 65534 'k' events + exactly ONE Alt+Left:
        var kstream: std.ArrayList(u8) = .empty;
        defer kstream.deinit(allocator);
        try kstream.appendNTimes(allocator, 'k', max_pending_bytes - 2);
        try kstream.appendSlice(allocator, "\x1b\x1b[D");

        var ft2 = FakeTerminal{};
        var fo2 = FakeOverlay{};
        var r2 = try makeRouter(&ft2, &fo2);
        defer r2.deinit();
        const s2 = try r2.feedHostBytes(kstream.items);
        try expect(r2.parser.paste == null);
        try expectEqual(max_pending_bytes - 2 + 1, s2.events_handled);
        try expectEqual(@as(usize, 0), s2.dropped_bytes);
        try expectEqual(max_pending_bytes - 2 + 1, ft2.agent_write_calls);
        try expectEqual(focus.Focus.agent, r2.currentFocus());
    }

    // 5) Multi-byte UTF-8 grapheme straddling the 65536-byte refill edge is never split into bad bytes:
    {
        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(allocator);
        try stream.appendNTimes(allocator, 'k', max_pending_bytes - 1);
        try stream.appendSlice(allocator, "é!"); // 2-byte UTF-8 at index 65535..65537

        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        const s = try r.feedHostBytes(stream.items);
        try expectEqual(@as(usize, 0), s.dropped_bytes);
        try expectEqual((max_pending_bytes - 1) + 2, s.events_handled); // 65535 'k' + 'é' + '!'
        try expectEqual((max_pending_bytes - 1) + 2, ft.agent_write_calls);
        try expectEqual(focus.Focus.agent, r.currentFocus());
        try expect(r.parser.paste == null);
    }
}

test "TUI-NAV-002 double-ESC bracketed paste never activates vaxis parser.paste or injects into overlays" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-002.I1#032452be)
    // @test(TUI-NAV-002.S2#bce8b03b)
    // @test(TUI-NAV-002.S3#91daac4e)
    // @test(TUI-NAV-001.I3#d6169625)
    const allocator = std.testing.allocator;
    const payload = try makeAdversarialOversizedPayload(allocator);
    defer allocator.free(payload);
    try expect(payload.len > parser_paste_limit);

    var framed: std.ArrayList(u8) = .empty;
    defer framed.deinit(allocator);
    try framed.appendSlice(allocator, "\x1b\x1b[200~");
    try framed.appendSlice(allocator, payload);
    try framed.appendSlice(allocator, "\x1b[201~");
    try expect(std.mem.indexOf(u8, framed.items, "\x1b\x1b[200~") == 0);

    const ModeCase = enum { menu, dialog_root, dialog_sub, agent };
    for ([_]ModeCase{ .menu, .dialog_root, .dialog_sub, .agent }) |mc| {
        // Run both one-shot and header-split (proper prefixes of "\x1b\x1b[200~") deliveries:
        for ([_]bool{ false, true }) |split_header| {
            var ft = FakeTerminal{};
            var fo = FakeOverlay{};
            var r = try makeRouter(&ft, &fo);
            defer r.deinit();

            switch (mc) {
                .menu => {
                    _ = try r.handleKey(altChar('m'));
                    try expectEqual(focus.Focus.menu, r.currentFocus());
                },
                .dialog_root, .dialog_sub => {
                    _ = try r.handleKey(altChar('m'));
                    _ = try r.handleKey(charByteKey('s'));
                    if (mc == .dialog_sub) try r.enterSubForm();
                    try expectEqual(focus.Focus.dialog, r.currentFocus());
                },
                .agent => try expectEqual(focus.Focus.agent, r.currentFocus()),
            }
            const expected_layer: ?focus.DialogLayer = if (r.focus.dialog) |d| d.layer else null;

            var sum_events: usize = 0;
            if (split_header) {
                // Feed proper prefixes "\x1b\x1b", "\x1b\x1b[", "\x1b\x1b[2", ... of double bp_start:
                const prefixes = [_][]const u8{ "\x1b\x1b", "[", "2", "0", "0", "~" };
                for (prefixes) |p| {
                    const sp = try r.feedHostBytes(p);
                    sum_events += sp.events_handled;
                    try expect(r.parser.paste == null);
                    switch (mc) {
                        .menu => try expectEqual(focus.Focus.menu, r.currentFocus()),
                        .dialog_root, .dialog_sub => try expectEqual(focus.Focus.dialog, r.currentFocus()),
                        .agent => try expectEqual(focus.Focus.agent, r.currentFocus()),
                    }
                }
                const rest = try r.feedHostBytes(framed.items[7..]);
                sum_events += rest.events_handled;
            } else {
                // Also verify bare "\x1b\x1b[200~" alone never activates vaxis parser.paste:
                var probe_ft = FakeTerminal{};
                var probe_fo = FakeOverlay{};
                var probe_r = try makeRouter(&probe_ft, &probe_fo);
                defer probe_r.deinit();
                _ = try probe_r.feedHostBytes("\x1b\x1b[200~");
                try expect(probe_r.parser.paste == null);

                const s = try r.feedHostBytes(framed.items);
                sum_events += s.events_handled;
            }

            try expect(r.parser.paste == null);
            try expectEqual(@as(usize, 0), sum_events);
            try expectEqual(@as(usize, 0), fo.paste_calls);
            try expectEqual(@as(usize, 0), fo.dialogPasteSlice().len);
            try expectEqual(@as(usize, 0), ft.paste_calls);
            try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
            try expectEqual(@as(usize, 0), ft.agent_write_calls);
            try expectEqual(@as(usize, 0), ft.vm_write_calls);
            try expect(r.pending.items.len <= max_paste_collect_bytes);
            try expect(r.pending.capacity <= max_paste_collect_bytes * 2);

            switch (mc) {
                .menu => {
                    try expectEqual(focus.Focus.menu, r.currentFocus());
                    // Subsequent Alt+H closes menu cleanly (not wedged); typing then reaches PTY:
                    _ = try r.feedHostBytes("\x1bm");
                    try expectEqual(focus.Focus.agent, r.currentFocus());
                    _ = try r.feedHostBytes("a");
                    try expectEqualStrings("a", ft.agent_buf[0..ft.agent_len]);
                    try expectEqual(@as(usize, 0), ft.paste_calls);
                    try expect(r.parser.paste == null);
                },
                .dialog_root, .dialog_sub => {
                    try expectEqual(focus.Focus.dialog, r.currentFocus());
                    try expectEqual(expected_layer.?, r.focus.dialog.?.layer);
                    // 'a' goes to dialog; Alt+H is consumed/ignored and never closes dialog or hits PTY:
                    _ = try r.feedHostBytes("a");
                    try expectEqual(@as(usize, 1), fo.key_calls);
                    try expectEqual(@as(u21, 'a'), fo.last_key_code);
                    _ = try r.feedHostBytes("\x1bm");
                    try expectEqual(@as(usize, 1), fo.key_calls);
                    try expectEqual(focus.Focus.dialog, r.currentFocus());
                    try expectEqual(expected_layer.?, r.focus.dialog.?.layer);
                    // Subsequent normal small paste still delivered cleanly to dialog only:
                    const sp = try r.feedHostBytes("\x1b[200~tok\x1b[201~");
                    try expectEqual(@as(usize, 1), sp.events_handled);
                    try expectEqual(@as(usize, 1), fo.paste_calls);
                    try expectEqualStrings("tok", fo.dialogPasteSlice());
                    try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
                    try expect(r.parser.paste == null);
                },
                .agent => {
                    try expectEqual(focus.Focus.agent, r.currentFocus());
                    // Typing works verbatim; Alt+H still opens menu:
                    _ = try r.feedHostBytes("ok");
                    try expectEqualStrings("ok", ft.agent_buf[0..ft.agent_len]);
                    try expectEqual(@as(usize, 2), ft.agent_write_calls);
                    try expectEqual(@as(usize, 0), ft.paste_calls);
                    _ = try r.feedHostBytes("\x1bm");
                    try expectEqual(focus.Focus.menu, r.currentFocus());
                    try expect(r.parser.paste == null);
                },
            }
        }
    }
}

test "TUI-NAV-002 double-ESC nested paste start followed by ok parses cleanly and never wedges" {
    // @test(TUI-NAV-002.I4#2a2a8183)
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-002.I1#032452be)
    const adversarial = "\x1b\x1b[200~\x1b[200~nested\x1b[201~";
    const expected_inner_payload = "\x1b[200~nested";

    // 1) AGENT: inner bracketed paste framed once as a bounded paste; "ok" arrives as normal keys:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();

        // Split across proper prefix of "\x1b\x1b[200~" to verify incremental disambiguation:
        const first_part = "\x1b\x1b[20";
        std.debug.assert(std.mem.eql(u8, adversarial[0..first_part.len], first_part));
        _ = try r.feedHostBytes(first_part);
        try expect(r.parser.paste == null);
        try expectEqual(focus.Focus.agent, r.currentFocus());

        _ = try r.feedHostBytes(adversarial[first_part.len..]);
        try expect(r.parser.paste == null);
        try expectEqual(@as(usize, 1), ft.paste_calls);
        try expectEqualStrings(expected_inner_payload, ft.last_paste[0..ft.last_paste_len]);
        try expectEqual(@as(usize, 0), ft.agent_len); // zero raw paste-body bytes typed as keystrokes

        const s_ok = try r.feedHostBytes("ok");
        try expectEqual(@as(usize, 2), s_ok.events_handled);
        try expectEqualStrings("ok", ft.agent_buf[0..ft.agent_len]);
        try expectEqual(@as(usize, 2), ft.agent_write_calls);
        try expect(r.parser.paste == null);

        // Also verify exact single-call concatenation from a fresh router:
        var ft2 = FakeTerminal{};
        var fo2 = FakeOverlay{};
        var r2 = try makeRouter(&ft2, &fo2);
        defer r2.deinit();
        const s_all = try r2.feedHostBytes(adversarial ++ "ok");
        try expectEqual(@as(usize, 3), s_all.events_handled); // 1 paste + 'o' + 'k'
        try expectEqual(@as(usize, 1), ft2.paste_calls);
        try expectEqualStrings(expected_inner_payload, ft2.last_paste[0..ft2.last_paste_len]);
        try expectEqualStrings("ok", ft2.agent_buf[0..ft2.agent_len]);
        try expect(r2.parser.paste == null);
    }

    // 2) DIALOG (Secrets): paste goes only to dialogPaste, "ok" goes only to dialogKey, no PTY bytes:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));
        _ = try r.handleKey(charByteKey('s'));

        _ = try r.feedHostBytes(adversarial ++ "ok");
        try expect(r.parser.paste == null);
        try expectEqual(@as(usize, 1), fo.paste_calls);
        try expectEqualStrings(expected_inner_payload, fo.dialogPasteSlice());
        try expectEqual(@as(usize, 2), fo.key_calls);
        try expectEqual(@as(u21, 'k'), fo.last_key_code);
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);
    }

    // 3) MENU: paste discarded, "ok" ignored as unassigned menu chars, next menu key still dispatches:
    {
        var ft = FakeTerminal{};
        var fo = FakeOverlay{};
        var r = try makeRouter(&ft, &fo);
        defer r.deinit();
        _ = try r.handleKey(altChar('m'));

        _ = try r.feedHostBytes(adversarial ++ "ox");
        try expect(r.parser.paste == null);
        try expectEqual(focus.Focus.menu, r.currentFocus());
        try expectEqual(@as(usize, 0), fo.paste_calls);
        try expectEqual(@as(usize, 0), fo.key_calls);
        try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
        try expectEqual(@as(usize, 0), ft.paste_calls);

        _ = try r.feedHostBytes("s");
        try expectEqual(focus.Focus.dialog, r.currentFocus());
        try expectEqual(focus.DialogKind.secrets, r.focus.dialog.?.kind);
        try expect(r.parser.paste == null);
    }
}

test "TUI-NAV-002 arrow chord matching and Router live settings update validation" {
    // @test(TUI-NAV-002.I2#cd081616)
    // @test(TUI-NAV-002.I3#e3286364)
    // @test(TUI-NAV-002.I1#032452be)
    const chords = [_]struct { text: []const u8, cp: u21, mods: vaxis.Key.Modifiers }{
        .{ .text = "Alt+Up", .cp = vaxis.Key.up, .mods = .{ .alt = true } },
        .{ .text = "Alt+Down", .cp = vaxis.Key.down, .mods = .{ .alt = true } },
        .{ .text = "Alt+Left", .cp = vaxis.Key.left, .mods = .{ .alt = true } },
        .{ .text = "Alt+Right", .cp = vaxis.Key.right, .mods = .{ .alt = true } },
        .{ .text = "Ctrl+Left", .cp = vaxis.Key.left, .mods = .{ .ctrl = true } },
        .{ .text = "Shift+Right", .cp = vaxis.Key.right, .mods = .{ .shift = true } },
    };
    for (chords) |case| {
        const chord = try Chord.parse(case.text);
        try expect(matchChord(.{ .codepoint = case.cp, .mods = case.mods }, chord));
        try expect(!matchChord(.{ .codepoint = case.cp, .mods = .{} }, chord));
    }
    const alt_up = try Chord.parse("Alt+Up");
    try expect(!matchChord(.{ .codepoint = vaxis.Key.up, .mods = .{ .alt = true, .ctrl = true } }, alt_up));
    try expect(!matchChord(.{ .codepoint = vaxis.Key.down, .mods = .{ .alt = true } }, alt_up));

    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();
    const defaults = r.shortcuts();
    try expect(defaults.host_shortcut.eql(try Chord.parse("Alt+M")));
    try expect(defaults.guest_shortcut.eql(try Chord.parse("Alt+I")));
    try expect(defaults.split_shortcut.eql(try Chord.parse("Alt+H")));
    try expect(defaults.focus_up_shortcut.eql(try Chord.parse("Alt+Up")));
    try expect(defaults.focus_down_shortcut.eql(try Chord.parse("Alt+Down")));
    try expect(defaults.focus_left_shortcut.eql(try Chord.parse("Alt+Left")));
    try expect(defaults.focus_right_shortcut.eql(try Chord.parse("Alt+Right")));
    try expectEqual(config.SplitPosition.bottom, r.splitPosition());

    var updated = defaults;
    updated.host_shortcut = try Chord.parse("Alt+Z");
    updated.guest_shortcut = try Chord.parse("Alt+J");
    updated.split_shortcut = try Chord.parse("Alt+K");
    updated.focus_up_shortcut = try Chord.parse("Alt+W");
    updated.focus_down_shortcut = try Chord.parse("Alt+S");
    updated.focus_left_shortcut = try Chord.parse("Alt+A");
    updated.focus_right_shortcut = try Chord.parse("Alt+D");
    try r.updateSettings(updated, .right);
    try expect(r.shortcuts().host_shortcut.eql(updated.host_shortcut));
    try expectEqual(config.SplitPosition.right, r.splitPosition());
    try expectEqual(config.SplitPosition.right, r.focus.split_position);

    // New host shortcut opens the menu; the old default chord now passes to the PTY.
    try expectEqual(Outcome.host_menu_opened, try r.handleKey(altChar('z')));
    try expectEqual(Outcome.host_menu_closed, try r.handleKey(altChar('z')));
    _ = try r.handleKey(altChar('m'));
    try expectEqualStrings("\x1bm", ft.agent_buf[0..ft.agent_len]);

    // Duplicate bindings are rejected without mutating live settings.
    const before_dup = r.shortcuts();
    var dup = before_dup;
    dup.focus_left_shortcut = dup.focus_right_shortcut;
    try expectError(error.DuplicateShortcut, r.updateSettings(dup, .top));
    try expect(r.shortcuts().host_shortcut.eql(before_dup.host_shortcut));
    try expectEqual(config.SplitPosition.right, r.splitPosition());
}

test "TUI-NAV-002 split shortcut, directional focus edges, zero PTY passthrough" {
    // @test(TUI-NAV-002.I2#cd081616)
    // @test(TUI-NAV-002.I3#e3286364)
    // @test(TUI-NAV-002.S4#7413b8ac)
    // @test(TUI-NAV-002.I1#032452be)
    const allocator = std.testing.allocator;
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Default Alt+H opens the lazy split console, focuses SPLIT, forwards zero bytes.
    try expectEqual(Outcome.split_opened, try r.handleKey(altChar('h')));
    try expectEqual(focus.Focus.split, r.currentFocus());
    try expectEqual(@as(usize, 1), ft.toggle_split_calls);
    try expect(ft.split_present);
    try expectEqual(FocusStateView{ .mode = .split, .return_target = .agent }, ft.last_sync);
    try expectEqual(@as(usize, 0), ft.agent_write_attempts);

    // Input in SPLIT goes to the split PTY only.
    try expectEqual(Outcome.forwarded_key, try r.handleKey(charByteKey('s')));
    try expectEqualStrings("s", ft.split_buf[0..ft.split_len]);
    try expectEqual(@as(usize, 0), ft.agent_len);
    ft.split_len = 0;
    ft.split_write_attempts = 0;

    // SPLIT focus mouse: interior events forward to PTY, host hitboxes open approvals (return to SPLIT).
    fo.host_hit = false;
    try expectEqual(Outcome.mouse_forwarded, try r.handleMouse(.{
        .col = 10,
        .row = 5,
        .button = .left,
        .action = .press,
        .mods = .{},
    }));
    try expectEqual(@as(usize, 1), ft.mouse_calls);
    fo.host_hit = true;
    try expectEqual(Outcome.dialog_opened, try r.handleMouse(.{
        .col = 100,
        .row = 23,
        .button = .left,
        .action = .press,
        .mods = .{},
    }));
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expectEqual(focus.PtyTarget.split, r.returnTarget());
    try expectEqual(Outcome.dialog_closed, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(focus.Focus.split, r.currentFocus());
    fo.host_hit = false;

    // Bottom split: Alt+Down -> SPLIT, Alt+Up -> AGENT, orthogonal directions consumed.
    try expectEqual(Outcome.focus_switched_agent, try r.handleKey(.{ .codepoint = vaxis.Key.up, .mods = .{ .alt = true } }));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(Outcome.focus_switched_split, try r.handleKey(.{ .codepoint = vaxis.Key.down, .mods = .{ .alt = true } }));
    try expectEqual(focus.Focus.split, r.currentFocus());
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(.{ .codepoint = vaxis.Key.left, .mods = .{ .alt = true } }));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(.{ .codepoint = vaxis.Key.right, .mods = .{ .alt = true } }));
    try expectEqual(focus.Focus.split, r.currentFocus());
    try expectEqual(@as(usize, 0), ft.agent_write_attempts);
    try expectEqual(@as(usize, 0), ft.split_write_attempts);

    // S4 sequence: split bottom focused, Alt+Down then Alt+Up with zero bytes forwarded.
    // Already on SPLIT; verify two-step toggle from AGENT back to SPLIT and AGENT.
    try expectEqual(Outcome.focus_switched_agent, try r.handleKey(.{ .codepoint = vaxis.Key.up, .mods = .{ .alt = true } }));
    try expectEqual(Outcome.focus_switched_split, try r.handleKey(.{ .codepoint = vaxis.Key.down, .mods = .{ .alt = true } }));
    try expectEqual(Outcome.focus_switched_agent, try r.handleKey(.{ .codepoint = vaxis.Key.up, .mods = .{ .alt = true } }));
    try expectEqual(focus.Focus.agent, r.currentFocus());

    // Docked split hides again on Alt+H and returns focus to AGENT.
    try expectEqual(Outcome.split_closed, try r.handleKey(altChar('h')));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expect(!ft.split_present);
    try expectEqual(@as(usize, 2), ft.toggle_split_calls);

    // With split hidden, directional shortcuts are ordinary PTY input.
    try expectEqual(Outcome.forwarded_key, try r.handleKey(.{ .codepoint = vaxis.Key.down, .mods = .{ .alt = true } }));
    try expectEqualStrings("\x1b[1;3B", ft.agent_buf[0..ft.agent_len]);
    try expectEqual(@as(usize, 0), ft.split_write_attempts);

    // Every split edge routes toward/away and consumes orthogonal directions.
    const edges = [_]struct {
        pos: config.SplitPosition,
        toward: u21,
        away: u21,
        ortho: [2]u21,
    }{
        .{ .pos = .bottom, .toward = vaxis.Key.down, .away = vaxis.Key.up, .ortho = .{ vaxis.Key.left, vaxis.Key.right } },
        .{ .pos = .top, .toward = vaxis.Key.up, .away = vaxis.Key.down, .ortho = .{ vaxis.Key.left, vaxis.Key.right } },
        .{ .pos = .left, .toward = vaxis.Key.left, .away = vaxis.Key.right, .ortho = .{ vaxis.Key.up, vaxis.Key.down } },
        .{ .pos = .right, .toward = vaxis.Key.right, .away = vaxis.Key.left, .ortho = .{ vaxis.Key.up, vaxis.Key.down } },
    };
    for (edges) |edge| {
        var eft = FakeTerminal{ .split_present = true };
        var efo = FakeOverlay{};
        var er = try Router.init(allocator, .{
            .split_position = edge.pos,
            .terminal = eft.termPort(),
            .overlay = efo.sink(),
        });
        defer er.deinit();
        try expectEqual(Outcome.focus_switched_split, try er.handleKey(.{ .codepoint = edge.toward, .mods = .{ .alt = true } }));
        try expectEqual(focus.Focus.split, er.currentFocus());
        try expectEqual(Outcome.focus_switched_agent, try er.handleKey(.{ .codepoint = edge.away, .mods = .{ .alt = true } }));
        try expectEqual(focus.Focus.agent, er.currentFocus());
        for (edge.ortho) |cp| {
            try expectEqual(Outcome.overlay_key_ignored, try er.handleKey(.{ .codepoint = cp, .mods = .{ .alt = true } }));
            try expectEqual(focus.Focus.agent, er.currentFocus());
        }
        try expectEqual(@as(usize, 0), eft.totalPtyWriteAttempts());
    }

    // Split spawn failure restores focus and maps to explicit error.
    var fail_t = FakeTerminal{ .fail_toggle_split = true };
    var fail_o = FakeOverlay{};
    var fail_r = try makeRouter(&fail_t, &fail_o);
    defer fail_r.deinit();
    try expectError(error.SplitSpawnFailed, fail_r.handleKey(altChar('h')));
    try expectEqual(focus.Focus.agent, fail_r.currentFocus());
}

test "TUI-NAV-002 Settings recording passes configured chords to the dialog instead of navigating" {
    // @test(TUI-NAV-002.I5#9bac963a)
    // @test(TUI-NAV-002.I3#e3286364)
    // @test(TUI-NAV-001.I2#45fa698d)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    try r.openDialogForHost(.settings);
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    const sync_before_recording = ft.sync_calls;
    fo.dialog_layer_kind = .settings;
    fo.dialog_layer = .sub_form;

    // Host shortcut during recording reaches dialogKey, never opens menu or PTY.
    try expectEqual(Outcome.dialog_key_consumed, try r.handleKey(altChar('m')));
    try expectEqual(@as(usize, 1), fo.key_calls);
    try expectEqual(@as(u21, 'm'), fo.last_key_code);
    try expectEqual(focus.Focus.dialog, r.currentFocus());

    // Split shortcut during recording reaches dialogKey, never toggles split.
    try expectEqual(Outcome.dialog_key_consumed, try r.handleKey(altChar('h')));
    try expectEqual(@as(usize, 2), fo.key_calls);
    try expectEqual(@as(usize, 0), ft.toggle_split_calls);

    // Directional shortcut during recording reaches dialogKey, never switches focus.
    try expectEqual(Outcome.dialog_key_consumed, try r.handleKey(.{ .codepoint = vaxis.Key.down, .mods = .{ .alt = true } }));
    try expectEqual(@as(usize, 3), fo.key_calls);
    try expectEqual(@as(u21, vaxis.Key.down), fo.last_key_code);
    try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
    try expectEqual(sync_before_recording, ft.sync_calls);

    // Escape while recording also reaches the dialog to cancel recording.
    try expectEqual(Outcome.dialog_key_consumed, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(@as(usize, 4), fo.key_calls);
    try expectEqual(focus.Focus.dialog, r.currentFocus());

    // At root layer, configured navigation shortcuts are consumed without reaching PTY/dialog text.
    fo.dialog_layer = .root;
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(.{ .codepoint = vaxis.Key.down, .mods = .{ .alt = true } }));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('m')));
    try expectEqual(Outcome.overlay_key_ignored, try r.handleKey(altChar('h')));
    try expectEqual(@as(usize, 4), fo.key_calls);
    try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
    try expectEqual(@as(usize, 0), ft.toggle_split_calls);

    // Esc at root closes DIALOG and returns focus to AGENT without PTY bytes.
    try expectEqual(Outcome.dialog_closed, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());
}

test "TUI-NAV-002 split shell lifecycle retargets overlays and returns focus to AGENT" {
    // @test(TUI-NAV-002.I2#cd081616)
    // @test(TUI-NAV-001.I3#d6169625)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    // Exit of active split returns focus to AGENT.
    try expectEqual(Outcome.split_opened, try r.handleKey(altChar('h')));
    try expectEqual(focus.Focus.split, r.currentFocus());
    ft.script[0] = .{ .kind = .split_vm_exited, .exit_code = 0 };
    ft.script_len = 1;
    try r.pollTick();
    try expectEqual(focus.Focus.agent, r.currentFocus());
    try expect(!ft.split_present);
    try expectEqual(focus.Focus.agent, ft.last_sync.mode);

    // Exit of split while MENU is open preserves MENU and retargets return target to AGENT.
    try expectEqual(Outcome.split_opened, try r.handleKey(altChar('h')));
    try expectEqual(Outcome.host_menu_opened, try r.handleKey(altChar('m')));
    try expectEqual(focus.PtyTarget.split, r.returnTarget());
    ft.script[1] = .{ .kind = .split_vm_failed, .exit_code = 125 };
    ft.script_len = 2;
    try r.pollTick();
    try expectEqual(focus.Focus.menu, r.currentFocus());
    try expectEqual(focus.PtyTarget.agent, r.returnTarget());
    try expectEqual(Outcome.host_menu_closed, try r.handleKey(charByteKey(vaxis.Key.escape)));
    try expectEqual(focus.Focus.agent, r.currentFocus());
}

test "TUI-NAV-001.I8 router forwards CSI Z and vaxis Shift+Tab to open modals unless configured shortcut" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();

    _ = try r.feedHostBytes("\x1bm");
    _ = try r.feedHostBytes("a");
    try expectEqual(focus.Focus.dialog, r.currentFocus());
    try expectEqual(@as(usize, 0), fo.key_calls);

    _ = try r.feedHostBytes("\x1b[Z");
    try expectEqual(@as(usize, 1), fo.key_calls);
    try expectEqual(@as(u21, vaxis.Key.tab), fo.last_key_code);
    try expect(fo.last_key_mods.shift);
    try expectEqual(@as(usize, 0), ft.totalPtyWriteAttempts());

    try expectEqual(
        Outcome.dialog_key_consumed,
        try r.handleKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }),
    );
    try expectEqual(@as(usize, 2), fo.key_calls);
    try expectEqual(@as(u21, vaxis.Key.tab), fo.last_key_code);
    try expect(fo.last_key_mods.shift);

    // When Shift+Tab is configured as a custom host shortcut, it opens the menu instead of passing through.
    const sh_tab = try Chord.parse("Shift+Tab");
    var ft2 = FakeTerminal{};
    var fo2 = FakeOverlay{};
    var r2 = try Router.init(std.testing.allocator, .{
        .host_shortcut = sh_tab,
        .terminal = ft2.termPort(),
        .overlay = fo2.sink(),
    });
    defer r2.deinit();
    try expectEqual(
        Outcome.host_menu_opened,
        try r2.handleKey(.{ .codepoint = vaxis.Key.tab, .mods = .{ .shift = true } }),
    );
    try expectEqual(focus.Focus.menu, r2.currentFocus());
    try expectEqual(@as(usize, 0), fo2.key_calls);
    try expectEqual(@as(usize, 0), ft2.totalPtyWriteAttempts());
}

test "REVIEW-BUG tui router multi-ESC bracketed paste emits Alt+Esc before paste" {
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();
    _ = try r.feedHostBytes("\x1b\x1b\x1b[200~tok\x1b[201~");
    try std.testing.expectEqual(@as(usize, 0), ft.agent_write_calls);
    try std.testing.expectEqual(@as(usize, 1), ft.paste_calls);
}

test "REVIEW-BUG tui router right-button motion extends and releases left selection" {
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();
    _ = try r.handleMouse(.{ .col = 2, .row = 1, .button = .left, .action = .press });
    try std.testing.expect(r.selectionRange() == null);
    _ = try r.handleMouse(.{ .col = 6, .row = 2, .button = .right, .action = .motion });
    try std.testing.expect(r.selectionRange() == null);
}

test "REVIEW-BUG tui raw key bytes do not clear active text selection" {
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();
    _ = try r.handleMouse(.{ .col = 1, .row = 1, .button = .left, .action = .press });
    _ = try r.handleMouse(.{ .col = 4, .row = 1, .button = .left, .action = .motion });
    _ = try r.handleMouse(.{ .col = 4, .row = 1, .button = .left, .action = .release });
    try std.testing.expect(r.selectionRange() != null);
    _ = try r.handleRawKeyBytes("a");
    try std.testing.expect(r.selectionRange() == null);
}

test "REVIEW-BUG tui router encodeKey ignores shifted codepoint" {
    var buf: [32]u8 = undefined;
    const out = try encodeKey(.{ .codepoint = 0xE9, .mods = .{ .shift = true }, .shifted_codepoint = 0xC9 }, &buf);
    try std.testing.expectEqualStrings("\xC3\x89", out);
}

test "REVIEW-BUG tui router dialog layer does not transition confirm to sub_form" {
    var ft = FakeTerminal{};
    var fo = FakeOverlay{};
    var r = try makeRouter(&ft, &fo);
    defer r.deinit();
    try r.openDialogForHost(.network);
    r.applyDesiredDialogLayer(.confirm);
    try std.testing.expectEqual(focus.DialogLayer.confirm, r.focus.dialog.?.layer);
    r.applyDesiredDialogLayer(.sub_form);
    try std.testing.expectEqual(focus.DialogLayer.sub_form, r.focus.dialog.?.layer);
}
