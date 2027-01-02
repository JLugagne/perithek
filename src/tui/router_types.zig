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
pub const bp_start = "\x1b[200~";
pub const bp_end = "\x1b[201~";
/// Double-ESC paste marker that would otherwise trigger `vaxis.Parser`'s alt-prefix recursion into paste mode.
pub const double_bp_start = "\x1b" ++ bp_start;
/// Upper bound on retained paste-collection bytes in `pending` (payload <= `parser_paste_limit`).
pub const max_paste_collect_bytes: usize = parser_paste_limit + bp_start.len + bp_end.len;

/// Active discard mode for an oversized/unterminated sequence until its real terminator arrives.
pub const DiscardMode = enum {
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

pub fn mapManagerError(err: terminal.manager.Error) PortError {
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

pub fn mgrFromCtx(ctx: ?*anyopaque) *Manager {
    return @ptrCast(@alignCast(ctx.?));
}

pub fn mgrWriteInput(ctx: ?*anyopaque, bytes: []const u8) PortError!void {
    mgrFromCtx(ctx).sendInput(bytes) catch |err| return mapManagerError(err);
}

pub fn mgrWritePaste(ctx: ?*anyopaque, text: []const u8) PortError!void {
    mgrFromCtx(ctx).sendPaste(text) catch |err| return mapManagerError(err);
}

pub fn mgrMouse(ctx: ?*anyopaque, event: PtyMouseEvent) PortError!MouseResult {
    return mgrFromCtx(ctx).handleMouse(event) catch |err| return mapManagerError(err);
}

pub fn mgrScrollShortcut(ctx: ?*anyopaque, key: ScrollKey, shift: bool) bool {
    return mgrFromCtx(ctx).handleScrollShortcut(key, shift);
}

pub fn mgrToggleGuest(ctx: ?*anyopaque) PortError!void {
    mgrFromCtx(ctx).guestShortcut() catch |err| return mapManagerError(err);
}

pub fn mgrToggleSplit(ctx: ?*anyopaque) PortError!void {
    mgrFromCtx(ctx).toggleSplitVm() catch |err| return mapManagerError(err);
}

pub fn mgrSplitVisible(ctx: ?*anyopaque) bool {
    return mgrFromCtx(ctx).isSplitVisible();
}

pub fn mgrSyncFocus(ctx: ?*anyopaque, view: FocusStateView) PortError!void {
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

pub fn tickManagerLifecycle(mgr: *Manager) LifecycleResult {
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

pub fn mgrPollLifecycle(ctx: ?*anyopaque) PortError!LifecycleResult {
    return tickManagerLifecycle(mgrFromCtx(ctx));
}

pub fn mgrHasVm(ctx: ?*anyopaque) bool {
    return mgrFromCtx(ctx).hasVm();
}

pub fn mgrHasAgent(ctx: ?*anyopaque) bool {
    return mgrFromCtx(ctx).hasAgent();
}

pub const manager_vtable = TerminalPort.VTable{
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

pub fn defaultToggleSplit(_: ?*anyopaque) PortError!void {}
pub fn defaultSplitVisible(_: ?*anyopaque) bool {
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

pub fn noopVoidKey(_: ?*anyopaque, _: vaxis.Key) void {}
pub fn noopVoidText(_: ?*anyopaque, _: []const u8) void {}
pub fn noopVoidMouse(_: ?*anyopaque, _: focus.Focus, _: PtyMouseEvent) void {}
pub fn noopVoidNotice(_: ?*anyopaque, _: Notice) void {}

pub const noop_overlay_vtable = OverlaySink.VTable{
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

pub const ByteBufWriter = struct {
    buf: []u8,
    pos: usize = 0,

    pub fn byte(w: *ByteBufWriter, b: u8) EncodeError!void {
        if (w.pos >= w.buf.len) return error.BufferTooSmall;
        w.buf[w.pos] = b;
        w.pos += 1;
    }

    pub fn all(w: *ByteBufWriter, s: []const u8) EncodeError!void {
        if (s.len > w.buf.len - w.pos) return error.BufferTooSmall;
        @memcpy(w.buf[w.pos..][0..s.len], s);
        w.pos += s.len;
    }

    pub fn csiModTilde(w: *ByteBufWriter, prefix_num: u8, mod: u8) EncodeError!void {
        var tmp: [24]u8 = undefined;
        const s = std.fmt.bufPrint(&tmp, "\x1b[{d};{d}~", .{ prefix_num, mod }) catch return error.BufferTooSmall;
        try w.all(s);
    }
};

pub fn xtermModParam(mods: vaxis.Key.Modifiers) u8 {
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

pub fn isPlainEscape(key: vaxis.Key) bool {
    return key.codepoint == vaxis.Key.escape and
        !key.mods.shift and !key.mods.ctrl and !key.mods.alt and
        !key.mods.super and !key.mods.hyper and !key.mods.meta;
}

pub fn isPlainChar(key: vaxis.Key) bool {
    return !key.mods.ctrl and !key.mods.alt and !key.mods.shift and
        !key.mods.super and !key.mods.hyper and !key.mods.meta and
        key.codepoint >= 0x20 and key.codepoint < 0x7f;
}

pub fn isLocalScrollKey(key: vaxis.Key) bool {
    if (key.codepoint != vaxis.Key.page_up and key.codepoint != vaxis.Key.page_down) return false;
    return key.mods.shift and !key.mods.ctrl and !key.mods.alt and
        !key.mods.super and !key.mods.hyper and !key.mods.meta;
}

pub fn isWriteLifecycleError(err: PortError) bool {
    return switch (err) {
        error.WriteFailed, error.NotRunning, error.AlreadyClosed, error.NoActivePty => true,
        else => false,
    };
}

pub fn convertMouse(m: vaxis.Mouse) ?PtyMouseEvent {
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
