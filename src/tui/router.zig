const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const terminal = @import("terminal");
const focus = @import("focus.zig");
const menu = @import("menu.zig");
const selection_mod = @import("selection.zig");
const types = @import("router_types.zig");
pub const Chord = types.Chord;
pub const HostConfig = types.HostConfig;
pub const Manager = types.Manager;
pub const PtyMouseEvent = types.PtyMouseEvent;
pub const MouseResult = types.MouseResult;
pub const ScrollKey = types.ScrollKey;
pub const PortError = types.PortError;
pub const Error = types.Error;
pub const max_pending_bytes = types.max_pending_bytes;
pub const parser_paste_limit = types.parser_paste_limit;
const bp_start = types.bp_start;
const bp_end = types.bp_end;
const double_bp_start = types.double_bp_start;
const max_paste_collect_bytes = types.max_paste_collect_bytes;
const DiscardMode = types.DiscardMode;
pub const LifecycleKind = types.LifecycleKind;
pub const LifecycleResult = types.LifecycleResult;
pub const FocusStateView = types.FocusStateView;
pub const TerminalPort = types.TerminalPort;
const mapManagerError = types.mapManagerError;
const mgrFromCtx = types.mgrFromCtx;
const mgrWriteInput = types.mgrWriteInput;
const mgrWritePaste = types.mgrWritePaste;
const mgrMouse = types.mgrMouse;
const mgrScrollShortcut = types.mgrScrollShortcut;
const mgrToggleGuest = types.mgrToggleGuest;
const mgrToggleSplit = types.mgrToggleSplit;
const mgrSplitVisible = types.mgrSplitVisible;
const mgrSyncFocus = types.mgrSyncFocus;
const tickManagerLifecycle = types.tickManagerLifecycle;
const mgrPollLifecycle = types.mgrPollLifecycle;
const mgrHasVm = types.mgrHasVm;
const mgrHasAgent = types.mgrHasAgent;
const manager_vtable = types.manager_vtable;
const defaultToggleSplit = types.defaultToggleSplit;
const defaultSplitVisible = types.defaultSplitVisible;
pub const NoticeKind = types.NoticeKind;
pub const Notice = types.Notice;
pub const OverlaySink = types.OverlaySink;
const noopVoidKey = types.noopVoidKey;
const noopVoidText = types.noopVoidText;
const noopVoidMouse = types.noopVoidMouse;
const noopVoidNotice = types.noopVoidNotice;
const noop_overlay_vtable = types.noop_overlay_vtable;
pub const Options = types.Options;
pub const Event = types.Event;
pub const Outcome = types.Outcome;
pub const FeedSummary = types.FeedSummary;
pub const BackgroundUpdate = types.BackgroundUpdate;
pub const EncodeError = types.EncodeError;
const ByteBufWriter = types.ByteBufWriter;
const xtermModParam = types.xtermModParam;
pub const encodeKey = types.encodeKey;
pub const matchChord = types.matchChord;
const isPlainEscape = types.isPlainEscape;
const isPlainChar = types.isPlainChar;
const isLocalScrollKey = types.isLocalScrollKey;
const isWriteLifecycleError = types.isWriteLifecycleError;
const convertMouse = types.convertMouse;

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

    pub fn applyDesiredDialogLayer(self: *Router, desired: focus.DialogLayer) void {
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

    pub fn syncPorts(self: *Router) Error!void {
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
