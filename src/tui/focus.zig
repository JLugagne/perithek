const std = @import("std");
const security = @import("security");
const config = @import("config");

/// Focus modes for keyboard destination (TUI-NAV-001, TUI-NAV-002).
pub const Focus = enum { agent, vm, split, menu, dialog };

/// Directional focus shortcut direction (`focus_{up,down,left,right}_shortcut`).
pub const FocusDirection = enum { up, down, left, right };

/// A real PTY focus destination (never an overlay).
pub const PtyTarget = enum {
    agent,
    vm,
    split,

    /// Convert a PTY target into its corresponding focus mode.
    pub fn toFocus(self: PtyTarget) Focus {
        return switch (self) {
            .agent => .agent,
            .vm => .vm,
            .split => .split,
        };
    }

    /// Extract a PTY target from focus mode, or null when mode is an overlay.
    pub fn fromFocus(mode: Focus) ?PtyTarget {
        return switch (mode) {
            .agent => .agent,
            .vm => .vm,
            .split => .split,
            .menu, .dialog => null,
        };
    }
};

/// Modal dialogs reachable from the host action menu (`a`, `n`, `s`, `f`, `e`, `k`, `t`, `c`).
pub const DialogKind = enum {
    approvals,
    network,
    secrets,
    folders,
    editor,
    skills,
    theme,
    settings,

    /// Map single-key menu dispatch chars (`a`, `n`, `s`, `f`, `e`, `k`, `t`, `c`) to their dialog kind.
    pub fn fromMenuChar(ch: u8) ?DialogKind {
        return switch (ch) {
            'a' => .approvals,
            'n' => .network,
            's' => .secrets,
            'f' => .folders,
            'e' => .editor,
            'k' => .skills,
            't' => .theme,
            'c' => .settings,
            else => null,
        };
    }

    /// Return the menu shortcut character that opens this dialog kind.
    pub fn menuChar(self: DialogKind) u8 {
        return switch (self) {
            .approvals => 'a',
            .network => 'n',
            .secrets => 's',
            .folders => 'f',
            .editor => 'e',
            .skills => 'k',
            .theme => 't',
            .settings => 'c',
        };
    }
};

/// Active layer inside a modal dialog: root view, nested sub-form, confirmation, or recreation states.
pub const DialogLayer = enum {
    root,
    sub_form,
    confirm,
    /// Nested dirty-editor layer that must cancel to an internal guard on Esc.
    nested,
    recreating,
    recovery_error,
};

/// Modal dialog kind and current nested layer.
pub const DialogState = struct {
    kind: DialogKind,
    layer: DialogLayer = .root,
};

/// Outcome of hot sandbox recreation steps 1..6 (`FLD-REC-001`).
pub const RecreationOutcome = enum {
    succeeded,
    failed,
};

/// Explicit domain error set for `FocusMachine` public operations.
pub const Error = error{
    InvalidOverlayFocus,
    ExplicitHostUserActionRequired,
};

/// Key classification relative to configured shortcuts and unmodified characters.
pub const KeyClass = enum {
    host_shortcut,
    guest_shortcut,
    split_shortcut,
    focus_up,
    focus_down,
    focus_left,
    focus_right,
    escape,
    char,
    other,
};

/// Pre-classified key input for the pure focus transition machine.
/// Shortcut and escape classification happens in `router.zig` from configured chords.
pub const KeyInput = struct {
    class: KeyClass,
    ch: u8 = 0,
};

/// Result of a focus key transition, consumed by the router adapter.
pub const Decision = enum {
    forward_to_pty,
    open_menu,
    close_menu,
    open_dialog,
    close_dialog,
    cancel_sublayer,
    guest_to_vm,
    guest_to_agent,
    guest_to_split,
    split_to_split,
    split_to_agent,
    focus_to_agent,
    focus_to_split,
    retry_recreation,
    exit_nonzero,
    pass_to_dialog,
    ignore,
};

/// Pure, allocation-free focus state machine for TUI-NAV-001 and TUI-NAV-002.
/// @implements(TUI-NAV-001#06ba5175)
pub const FocusMachine = struct {
    mode: Focus = .agent,
    return_target: PtyTarget = .agent,
    last_pty: PtyTarget = .agent,
    /// Background PTY to restore when toggling off the floating VM console.
    vm_return_target: PtyTarget = .agent,
    /// Configured docked split edge used by directional focus shortcuts.
    split_position: config.SplitPosition = .bottom,
    dialog: ?DialogState = null,
    exit_requested: bool = false,
    exit_code: u8 = 0,
    session_ended: bool = false,

    /// Initialize focus on AGENT with AGENT return target and no overlay open.
    pub fn init() FocusMachine {
        return .{};
    }

    /// Current keyboard focus mode (`agent`, `vm`, `menu`, `dialog`).
    pub fn currentFocus(self: *const FocusMachine) Focus {
        return self.mode;
    }

    /// Remembered PTY target that overlays return to on close.
    pub fn returnTarget(self: *const FocusMachine) PtyTarget {
        return self.return_target;
    }

    /// Active PTY target when mode is AGENT or VM; null in overlays.
    pub fn activePty(self: *const FocusMachine) ?PtyTarget {
        return PtyTarget.fromFocus(self.mode);
    }

    /// @implements(TUI-NAV-001.I1#8b86f976)
    /// @implements(TUI-NAV-002.I3#e3286364)
    pub fn hostShortcut(self: *FocusMachine) Decision {
        if (self.exit_requested or self.session_ended) return .ignore;
        switch (self.mode) {
            .agent, .vm, .split => {
                self.return_target = PtyTarget.fromFocus(self.mode).?;
                self.last_pty = self.return_target;
                self.mode = .menu;
                self.dialog = null;
                return .open_menu;
            },
            .menu => {
                self.mode = self.return_target.toFocus();
                self.last_pty = self.return_target;
                return .close_menu;
            },
            .dialog => return .ignore,
        }
    }

    /// @implements(TUI-NAV-002.I2#cd081616)
    pub fn guestShortcut(self: *FocusMachine) Decision {
        if (self.exit_requested or self.session_ended) return .ignore;
        return switch (self.mode) {
            .agent, .split => blk: {
                self.vm_return_target = PtyTarget.fromFocus(self.mode).?;
                self.mode = .vm;
                self.last_pty = .vm;
                break :blk .guest_to_vm;
            },
            .vm => blk: {
                const target = self.vm_return_target;
                self.mode = target.toFocus();
                self.last_pty = target;
                self.vm_return_target = .agent;
                break :blk if (target == .split) .guest_to_split else .guest_to_agent;
            },
            .menu, .dialog => .ignore,
        };
    }

    /// Toggle the docked split console focus (`Alt+H` by default):
    /// AGENT/VM -> SPLIT, SPLIT -> AGENT; ignored inside overlays/latches.
    /// @implements(TUI-NAV-002.I2#cd081616)
    pub fn toggleSplit(self: *FocusMachine) Decision {
        if (self.exit_requested or self.session_ended) return .ignore;
        return switch (self.mode) {
            .agent, .vm => blk: {
                self.mode = .split;
                self.last_pty = .split;
                break :blk .split_to_split;
            },
            .split => blk: {
                self.mode = .agent;
                self.last_pty = .agent;
                if (self.vm_return_target == .split) self.vm_return_target = .agent;
                break :blk .split_to_agent;
            },
            .menu, .dialog => .ignore,
        };
    }

    /// Directional focus routing between AGENT and SPLIT according to the
    /// configured split edge (`bottom`/`top`/`left`/`right`).
    /// @implements(TUI-NAV-002.I3#e3286364)
    pub fn focusDirection(
        self: *FocusMachine,
        direction: FocusDirection,
        split_position: config.SplitPosition,
    ) Decision {
        if (self.exit_requested or self.session_ended) return .ignore;
        if (self.mode != .agent and self.mode != .split) return .ignore;
        const wants_split = switch (split_position) {
            .bottom => switch (direction) {
                .down => true,
                .up => false,
                .left, .right => return .ignore,
            },
            .top => switch (direction) {
                .up => true,
                .down => false,
                .left, .right => return .ignore,
            },
            .left => switch (direction) {
                .left => true,
                .right => false,
                .up, .down => return .ignore,
            },
            .right => switch (direction) {
                .right => true,
                .left => false,
                .up, .down => return .ignore,
            },
        };
        const target: PtyTarget = if (wants_split) .split else .agent;
        if (self.mode == target.toFocus()) return .ignore;
        self.mode = target.toFocus();
        self.last_pty = target;
        return if (target == .split) .focus_to_split else .focus_to_agent;
    }

    /// @implements(TUI-NAV-001.I3#d6169625)
    pub fn escape(self: *FocusMachine) Decision {
        if (self.exit_requested or self.session_ended) return .ignore;
        switch (self.mode) {
            .agent, .vm, .split => return .forward_to_pty,
            .menu => {
                self.mode = self.return_target.toFocus();
                self.last_pty = self.return_target;
                return .close_menu;
            },
            .dialog => {
                const layer = self.dialog.?.layer;
                switch (layer) {
                    .sub_form, .confirm, .nested => {
                        self.dialog.?.layer = .root;
                        return .cancel_sublayer;
                    },
                    .root => {
                        self.mode = self.return_target.toFocus();
                        self.last_pty = self.return_target;
                        self.dialog = null;
                        return .close_dialog;
                    },
                    .recreating, .recovery_error => return .ignore,
                }
            },
        }
    }

    /// @implements(TUI-NAV-001.I2#45fa698d)
    /// @implements(TUI-NAV-002.I5#9bac963a)
    pub fn handleKey(self: *FocusMachine, input: KeyInput) Decision {
        switch (input.class) {
            .host_shortcut => return self.hostShortcut(),
            .guest_shortcut => return self.guestShortcut(),
            .split_shortcut => return self.toggleSplit(),
            .focus_up => return self.focusDirection(.up, self.split_position),
            .focus_down => return self.focusDirection(.down, self.split_position),
            .focus_left => return self.focusDirection(.left, self.split_position),
            .focus_right => return self.focusDirection(.right, self.split_position),
            .escape => return self.escape(),
            .char => return self.handleChar(input.ch),
            .other => return self.handleOther(),
        }
    }

    fn handleChar(self: *FocusMachine, ch: u8) Decision {
        if (self.exit_requested or self.session_ended) return .ignore;
        switch (self.mode) {
            .agent, .vm, .split => return .forward_to_pty,
            .menu => {
                if (DialogKind.fromMenuChar(ch)) |kind| {
                    self.mode = .dialog;
                    self.dialog = .{ .kind = kind, .layer = .root };
                    return .open_dialog;
                }
                return .ignore;
            },
            .dialog => switch (self.dialog.?.layer) {
                .recreating => return .ignore,
                .recovery_error => {
                    if (ch == 'r') {
                        self.dialog.?.layer = .recreating;
                        return .retry_recreation;
                    }
                    if (ch == 'q') {
                        self.exit_requested = true;
                        self.exit_code = 1;
                        return .exit_nonzero;
                    }
                    return .ignore;
                },
                .root, .sub_form, .confirm, .nested => return .pass_to_dialog,
            },
        }
    }

    /// @implements(TUI-NAV-001.I8#020bb9bb)
    fn handleOther(self: *FocusMachine) Decision {
        if (self.exit_requested or self.session_ended) return .ignore;
        switch (self.mode) {
            .agent, .vm, .split => return .forward_to_pty,
            .menu => return .ignore,
            .dialog => switch (self.dialog.?.layer) {
                .recreating, .recovery_error => return .ignore,
                .root, .sub_form, .confirm, .nested => return .pass_to_dialog,
            },
        }
    }

    /// Explicit host-user dialog open (used for direct host bindings). Never called from background events.
    pub fn openDialog(self: *FocusMachine, kind: DialogKind) Error!void {
        if (self.exit_requested or self.session_ended) return error.InvalidOverlayFocus;
        switch (self.mode) {
            .agent => self.return_target = .agent,
            .vm => self.return_target = .vm,
            .split => self.return_target = .split,
            .menu => {},
            .dialog => return error.InvalidOverlayFocus,
        }
        self.mode = .dialog;
        self.dialog = .{ .kind = kind, .layer = .root };
    }

    /// Programmatically close an unlocked top-level or nested dialog; locked recreation layers refuse.
    pub fn closeDialog(self: *FocusMachine) Error!void {
        if (self.exit_requested or self.session_ended) return error.InvalidOverlayFocus;
        if (self.mode != .dialog or self.dialog == null) return error.InvalidOverlayFocus;
        switch (self.dialog.?.layer) {
            .recreating, .recovery_error => return error.InvalidOverlayFocus,
            else => {},
        }
        self.mode = self.return_target.toFocus();
        self.last_pty = self.return_target;
        self.dialog = null;
    }

    /// Enter a nested sub-form layer inside the current root dialog.
    pub fn pushSubForm(self: *FocusMachine) Error!void {
        if (self.exit_requested or self.session_ended) return error.InvalidOverlayFocus;
        if (self.mode != .dialog or self.dialog == null or self.dialog.?.layer != .root) {
            return error.InvalidOverlayFocus;
        }
        self.dialog.?.layer = .sub_form;
    }

    /// Enter a confirmation layer inside the current root or sub-form dialog.
    pub fn pushConfirm(self: *FocusMachine) Error!void {
        if (self.exit_requested or self.session_ended) return error.InvalidOverlayFocus;
        if (self.mode != .dialog or self.dialog == null) return error.InvalidOverlayFocus;
        switch (self.dialog.?.layer) {
            .root, .sub_form => self.dialog.?.layer = .confirm,
            else => return error.InvalidOverlayFocus,
        }
    }

    /// @implements(TUI-NAV-001.I3#d6169625)
    pub fn beginRecreation(self: *FocusMachine, origin: security.authz.Origin) Error!void {
        _ = security.authz.authorize(origin, .sandbox_recreation) catch {
            return error.ExplicitHostUserActionRequired;
        };
        if (self.exit_requested or self.session_ended) return error.InvalidOverlayFocus;
        if (self.mode != .dialog or self.dialog == null) return error.InvalidOverlayFocus;
        if (self.dialog.?.layer == .recreating) return error.InvalidOverlayFocus;
        self.dialog.?.layer = .recreating;
        self.return_target = .agent;
    }

    /// Finish recreation: success returns focus to AGENT; failure opens the recovery error modal.
    pub fn finishRecreation(self: *FocusMachine, outcome: RecreationOutcome) Error!void {
        if (self.mode != .dialog or self.dialog == null or self.dialog.?.layer != .recreating) {
            return error.InvalidOverlayFocus;
        }
        switch (outcome) {
            .succeeded => {
                self.mode = .agent;
                self.dialog = null;
                self.return_target = .agent;
                self.last_pty = .agent;
            },
            .failed => {
                self.dialog.?.layer = .recovery_error;
            },
        }
    }

    /// VM shell exit (`TRM-PTY-002.I5`): return to AGENT from VM, or update overlay return target.
    pub fn onVmExited(self: *FocusMachine) void {
        self.vm_return_target = .agent;
        switch (self.mode) {
            .vm => {
                self.mode = .agent;
                self.last_pty = .agent;
                self.return_target = .agent;
            },
            .menu, .dialog => {
                if (self.return_target == .vm) {
                    self.return_target = .agent;
                    self.last_pty = .agent;
                }
            },
            .agent, .split => {},
        }
    }

    /// Docked split shell exit (`TRM-PTY-002.I5`): return to AGENT from SPLIT,
    /// preserve overlays and only retarget overlays previously opened from SPLIT.
    pub fn onSplitExited(self: *FocusMachine) void {
        if (self.vm_return_target == .split) self.vm_return_target = .agent;
        switch (self.mode) {
            .split => {
                self.mode = .agent;
                self.last_pty = .agent;
                self.return_target = .agent;
            },
            .menu, .dialog => {
                if (self.return_target == .split) {
                    self.return_target = .agent;
                    self.last_pty = .agent;
                }
            },
            .agent, .vm => {},
        }
    }

    /// Agent PTY exit: session lifecycle ends; no further PTY input should be written.
    pub fn onAgentExited(self: *FocusMachine) void {
        self.session_ended = true;
        self.exit_requested = true;
    }

    /// Background daemon/agent/timer events never mutate focus or dialog state (SEC-AUT-001).
    /// Returns false if `origin` is not a background origin.
    /// @implements(TUI-NAV-001.I4#eb9a6627)
    pub fn onBackgroundEvent(self: *FocusMachine, origin: security.authz.Origin) bool {
        _ = self;
        return origin != .host_user_key;
    }
};

// ============================================================================
// Tests (stubs must fail these)
// ============================================================================

const expectEqual = std.testing.expectEqual;
const expect = std.testing.expect;
const expectError = std.testing.expectError;

fn makeDialogState(kind: DialogKind, layer: DialogLayer, ret: PtyTarget) FocusMachine {
    return .{
        .mode = .dialog,
        .return_target = ret,
        .last_pty = ret,
        .dialog = .{ .kind = kind, .layer = layer },
    };
}

fn expectSameState(a: FocusMachine, b: FocusMachine) !void {
    try expect(std.meta.eql(a, b));
}

test "FocusMachine menu char mapping round-trips a/n/s/f/e/k/t/c" {
    // @test(TUI-NAV-001.I2#45fa698d)
    try expectEqual(DialogKind.approvals, DialogKind.fromMenuChar('a').?);
    try expectEqual(DialogKind.network, DialogKind.fromMenuChar('n').?);
    try expectEqual(DialogKind.secrets, DialogKind.fromMenuChar('s').?);
    try expectEqual(DialogKind.folders, DialogKind.fromMenuChar('f').?);
    try expectEqual(DialogKind.editor, DialogKind.fromMenuChar('e').?);
    try expectEqual(DialogKind.skills, DialogKind.fromMenuChar('k').?);
    try expectEqual(DialogKind.theme, DialogKind.fromMenuChar('t').?);
    try expectEqual(DialogKind.settings, DialogKind.fromMenuChar('c').?);
    try expect(DialogKind.fromMenuChar('A') == null);
    try expect(DialogKind.fromMenuChar('x') == null);
    try expect(DialogKind.fromMenuChar('r') == null);
    try expect(DialogKind.fromMenuChar('q') == null);
    try expect(DialogKind.fromMenuChar(0) == null);

    inline for (.{
        .{ DialogKind.approvals, @as(u8, 'a') },
        .{ DialogKind.network, @as(u8, 'n') },
        .{ DialogKind.secrets, @as(u8, 's') },
        .{ DialogKind.folders, @as(u8, 'f') },
        .{ DialogKind.editor, @as(u8, 'e') },
        .{ DialogKind.skills, @as(u8, 'k') },
        .{ DialogKind.theme, @as(u8, 't') },
        .{ DialogKind.settings, @as(u8, 'c') },
    }) |pair| {
        try expectEqual(pair[1], pair[0].menuChar());
        try expectEqual(pair[0], DialogKind.fromMenuChar(pair[1]).?);
    }
}

test "TUI-NAV-001 exhaustive focus transition matrix across 44 states and 13 inputs" {
    // @test(TUI-NAV-001.I1#8b86f976)
    // @test(TUI-NAV-001.I2#45fa698d)
    // @test(TUI-NAV-001.I3#d6169625)
    // @test(TUI-NAV-001.E1#6f41801f)
    // @test(TUI-NAV-002.I5#9bac963a)
    const Group = enum {
        agent,
        vm,
        menu_from_agent,
        menu_from_vm,
        dialog_root_agent,
        dialog_root_vm,
        dialog_sub_agent,
        dialog_sub_vm,
        dialog_confirm_agent,
        dialog_confirm_vm,
        dialog_recreating,
        dialog_recovery_error,
    };
    const Base = struct {
        fm: FocusMachine,
        group: Group,
    };
    const InputCase = struct {
        label: []const u8,
        input: KeyInput,
    };
    const inputs = [_]InputCase{
        .{ .label = "host_shortcut", .input = .{ .class = .host_shortcut } },
        .{ .label = "guest_shortcut", .input = .{ .class = .guest_shortcut } },
        .{ .label = "escape", .input = .{ .class = .escape } },
        .{ .label = "a", .input = .{ .class = .char, .ch = 'a' } },
        .{ .label = "n", .input = .{ .class = .char, .ch = 'n' } },
        .{ .label = "s", .input = .{ .class = .char, .ch = 's' } },
        .{ .label = "f", .input = .{ .class = .char, .ch = 'f' } },
        .{ .label = "e", .input = .{ .class = .char, .ch = 'e' } },
        .{ .label = "k", .input = .{ .class = .char, .ch = 'k' } },
        .{ .label = "t", .input = .{ .class = .char, .ch = 't' } },
        .{ .label = "r", .input = .{ .class = .char, .ch = 'r' } },
        .{ .label = "q", .input = .{ .class = .char, .ch = 'q' } },
        .{ .label = "x", .input = .{ .class = .char, .ch = 'x' } },
        .{ .label = "upper_A", .input = .{ .class = .char, .ch = 'A' } },
        .{ .label = "other_tab", .input = .{ .class = .other } },
    };

    const kinds = [_]DialogKind{ .approvals, .network, .secrets, .folders, .editor, .skills, .theme, .settings };

    var bases: std.ArrayList(Base) = .empty;
    defer bases.deinit(std.testing.allocator);
    try bases.append(std.testing.allocator, .{ .fm = .{ .mode = .agent }, .group = .agent });
    try bases.append(std.testing.allocator, .{ .fm = .{ .mode = .vm, .return_target = .vm, .last_pty = .vm }, .group = .vm });
    try bases.append(std.testing.allocator, .{ .fm = .{ .mode = .menu, .return_target = .agent }, .group = .menu_from_agent });
    try bases.append(std.testing.allocator, .{ .fm = .{ .mode = .menu, .return_target = .vm, .last_pty = .vm }, .group = .menu_from_vm });

    for (kinds) |kind| {
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .root, .agent), .group = .dialog_root_agent });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .root, .vm), .group = .dialog_root_vm });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .sub_form, .agent), .group = .dialog_sub_agent });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .sub_form, .vm), .group = .dialog_sub_vm });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .confirm, .agent), .group = .dialog_confirm_agent });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .confirm, .vm), .group = .dialog_confirm_vm });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .recreating, .agent), .group = .dialog_recreating });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .recreating, .vm), .group = .dialog_recreating });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .recovery_error, .agent), .group = .dialog_recovery_error });
        try bases.append(std.testing.allocator, .{ .fm = makeDialogState(kind, .recovery_error, .vm), .group = .dialog_recovery_error });
    }

    try expectEqual(@as(usize, 4 + kinds.len * 10), bases.items.len);

    for (bases.items) |base| {
        for (inputs) |ic| {
            var fm = base.fm;
            const got = fm.handleKey(ic.input);
            errdefer std.debug.print("matrix mismatch group={s} input={s}\n", .{ @tagName(base.group), ic.label });

            const Expected = struct {
                decision: Decision,
                mode: Focus,
                ret: PtyTarget,
                layer: ?DialogLayer,
                exit_req: bool = false,
            };
            const exp: Expected = switch (base.group) {
                .agent => switch (ic.input.class) {
                    .host_shortcut => .{ .decision = .open_menu, .mode = .menu, .ret = .agent, .layer = null },
                    .guest_shortcut => .{ .decision = .guest_to_vm, .mode = .vm, .ret = .agent, .layer = null },
                    else => .{ .decision = .forward_to_pty, .mode = .agent, .ret = .agent, .layer = null },
                },
                .vm => switch (ic.input.class) {
                    .host_shortcut => .{ .decision = .open_menu, .mode = .menu, .ret = .vm, .layer = null },
                    .guest_shortcut => .{ .decision = .guest_to_agent, .mode = .agent, .ret = .vm, .layer = null },
                    else => .{ .decision = .forward_to_pty, .mode = .vm, .ret = .vm, .layer = null },
                },
                .menu_from_agent, .menu_from_vm => blk: {
                    const ret = base.fm.return_target;
                    const ret_focus: Focus = ret.toFocus();
                    if (ic.input.class == .host_shortcut or ic.input.class == .escape) {
                        break :blk .{ .decision = .close_menu, .mode = ret_focus, .ret = ret, .layer = null };
                    }
                    if (ic.input.class == .char) {
                        const dk: ?DialogKind = switch (ic.input.ch) {
                            'a' => .approvals,
                            'n' => .network,
                            's' => .secrets,
                            'f' => .folders,
                            'e' => .editor,
                            'k' => .skills,
                            't' => .theme,
                            'c' => .settings,
                            else => null,
                        };
                        if (dk) |kind| {
                            const layer: ?DialogLayer = .root;
                            try expectEqual(.open_dialog, got);
                            try expectEqual(Focus.dialog, fm.mode);
                            try expectEqual(ret, fm.return_target);
                            try expect(fm.dialog != null);
                            try expectEqual(kind, fm.dialog.?.kind);
                            try expectEqual(layer, fm.dialog.?.layer);
                            continue;
                        }
                    }
                    break :blk .{ .decision = .ignore, .mode = .menu, .ret = ret, .layer = null };
                },
                .dialog_root_agent, .dialog_root_vm => blk: {
                    const ret = base.fm.return_target;
                    if (ic.input.class == .escape) {
                        break :blk .{ .decision = .close_dialog, .mode = ret.toFocus(), .ret = ret, .layer = null };
                    }
                    if (ic.input.class == .host_shortcut or ic.input.class == .guest_shortcut) {
                        break :blk .{ .decision = .ignore, .mode = .dialog, .ret = ret, .layer = .root };
                    }
                    break :blk .{ .decision = .pass_to_dialog, .mode = .dialog, .ret = ret, .layer = .root };
                },
                .dialog_sub_agent, .dialog_sub_vm, .dialog_confirm_agent, .dialog_confirm_vm => blk: {
                    const ret = base.fm.return_target;
                    if (ic.input.class == .escape) {
                        break :blk .{ .decision = .cancel_sublayer, .mode = .dialog, .ret = ret, .layer = .root };
                    }
                    if (ic.input.class == .host_shortcut or ic.input.class == .guest_shortcut) {
                        const cur_layer: DialogLayer = if (base.group == .dialog_sub_agent or base.group == .dialog_sub_vm) .sub_form else .confirm;
                        break :blk .{ .decision = .ignore, .mode = .dialog, .ret = ret, .layer = cur_layer };
                    }
                    const cur_layer: DialogLayer = if (base.group == .dialog_sub_agent or base.group == .dialog_sub_vm) .sub_form else .confirm;
                    break :blk .{ .decision = .pass_to_dialog, .mode = .dialog, .ret = ret, .layer = cur_layer };
                },
                .dialog_recreating => .{ .decision = .ignore, .mode = .dialog, .ret = base.fm.return_target, .layer = .recreating },
                .dialog_recovery_error => blk: {
                    const ret = base.fm.return_target;
                    if (ic.input.class == .char and ic.input.ch == 'r') {
                        break :blk .{ .decision = .retry_recreation, .mode = .dialog, .ret = ret, .layer = .recreating };
                    }
                    if (ic.input.class == .char and ic.input.ch == 'q') {
                        break :blk .{ .decision = .exit_nonzero, .mode = .dialog, .ret = ret, .layer = .recovery_error, .exit_req = true };
                    }
                    break :blk .{ .decision = .ignore, .mode = .dialog, .ret = ret, .layer = .recovery_error };
                },
            };

            try expectEqual(exp.decision, got);
            try expectEqual(exp.mode, fm.mode);
            try expectEqual(exp.ret, fm.return_target);
            try expectEqual(exp.exit_req, fm.exit_requested);
            if (exp.layer) |layer| {
                try expect(fm.dialog != null);
                try expectEqual(layer, fm.dialog.?.layer);
                try expectEqual(base.fm.dialog.?.kind, fm.dialog.?.kind);
            } else {
                try expect(fm.dialog == null);
            }
            if (exp.mode != .dialog) try expect(fm.dialog == null);
            // Never steal PTY bytes from overlays:
            if (base.fm.mode == .menu or base.fm.mode == .dialog) {
                try expect(got != .forward_to_pty);
            }
        }
    }
}

test "TUI-NAV-001 S1 S2 S3 S4 and I4 background events never steal focus" {
    // @test(TUI-NAV-001.S1#eddd4bb7)
    // @test(TUI-NAV-001.S2#8f3d718e)
    // @test(TUI-NAV-001.S3#921a7cc2)
    // @test(TUI-NAV-001.S4#67768b88)
    // @test(TUI-NAV-001.I4#eb9a6627)
    // S1: AGENT + Alt+H -> MENU, then n -> DIALOG (Network).
    var fm = FocusMachine.init();
    try expectEqual(Decision.open_menu, fm.handleKey(.{ .class = .host_shortcut }));
    try expectEqual(Focus.menu, fm.currentFocus());
    try expectEqual(Decision.open_dialog, fm.handleKey(.{ .class = .char, .ch = 'n' }));
    try expectEqual(Focus.dialog, fm.currentFocus());
    try expectEqual(DialogKind.network, fm.dialog.?.kind);

    // S2: MENU opened from AGENT + Esc -> AGENT, close_menu decision (router never forwards).
    var s2 = FocusMachine.init();
    _ = s2.handleKey(.{ .class = .host_shortcut });
    try expectEqual(Decision.close_menu, s2.handleKey(.{ .class = .escape }));
    try expectEqual(Focus.agent, s2.currentFocus());

    // S3: MENU opened from VM + Esc -> VM.
    var s3 = FocusMachine.init();
    _ = s3.handleKey(.{ .class = .guest_shortcut });
    try expectEqual(Focus.vm, s3.currentFocus());
    _ = s3.handleKey(.{ .class = .host_shortcut });
    try expectEqual(Focus.menu, s3.currentFocus());
    try expectEqual(PtyTarget.vm, s3.returnTarget());
    try expectEqual(Decision.close_menu, s3.handleKey(.{ .class = .escape }));
    try expectEqual(Focus.vm, s3.currentFocus());

    // S4 + I4: AGENT typing + approval background event -> stays AGENT, no dialog.
    var s4 = FocusMachine.init();
    const before = s4;
    const accepted = s4.onBackgroundEvent(.daemon_event);
    try expect(accepted);
    try expectSameState(before, s4);
    try expect(!s4.onBackgroundEvent(.host_user_key));

    // Background events across ALL states never mutate any field:
    const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
    for (origins) |origin| {
        for (0..4) |mode_idx| {
            var m = FocusMachine.init();
            switch (mode_idx) {
                0 => {},
                1 => {
                    m.mode = .vm;
                    m.last_pty = .vm;
                },
                2 => {
                    m.mode = .menu;
                    m.return_target = .vm;
                },
                else => {
                    m.mode = .dialog;
                    m.dialog = .{ .kind = .secrets, .layer = .sub_form };
                    m.return_target = .vm;
                },
            }
            const snap = m;
            try expect(m.onBackgroundEvent(origin));
            try expectSameState(snap, m);
        }
    }
}

test "TUI-NAV-001 recreation locks Esc and shortcuts, recovery-error only r/q, VM exit return target" {
    // @test(TUI-NAV-001.I3#d6169625)
    var fm = makeDialogState(.folders, .root, .vm);
    try fm.pushConfirm();
    try expectEqual(DialogLayer.confirm, fm.dialog.?.layer);
    try expectEqual(Decision.cancel_sublayer, fm.escape());
    try expectEqual(DialogLayer.root, fm.dialog.?.layer);

    try expectError(error.ExplicitHostUserActionRequired, fm.beginRecreation(.daemon_event));
    try expectError(error.ExplicitHostUserActionRequired, fm.beginRecreation(.agent_pty_output));
    try expectEqual(DialogLayer.root, fm.dialog.?.layer);

    try fm.beginRecreation(.host_user_key);
    try expectEqual(DialogLayer.recreating, fm.dialog.?.layer);
    try expectEqual(Decision.ignore, fm.escape());
    try expectEqual(Decision.ignore, fm.handleKey(.{ .class = .host_shortcut }));
    try expectEqual(Decision.ignore, fm.handleKey(.{ .class = .guest_shortcut }));
    try expectEqual(Decision.ignore, fm.handleKey(.{ .class = .char, .ch = 'q' }));
    try expectError(error.InvalidOverlayFocus, fm.closeDialog());
    try expect(!fm.exit_requested);

    try fm.finishRecreation(.failed);
    try expectEqual(DialogLayer.recovery_error, fm.dialog.?.layer);
    try expectEqual(Focus.dialog, fm.mode);
    try expectEqual(Decision.ignore, fm.escape());
    try expectEqual(Decision.ignore, fm.handleKey(.{ .class = .char, .ch = 'x' }));
    try expect(!fm.exit_requested);

    // Background VM exit during recovery-error must not close or unlock modal:
    fm.onVmExited();
    try expectEqual(DialogLayer.recovery_error, fm.dialog.?.layer);
    try expectEqual(Focus.dialog, fm.mode);
    try expectEqual(PtyTarget.agent, fm.returnTarget());

    // Retry r -> recreating -> failed -> recovery_error -> r -> recreating -> succeeded -> AGENT.
    try expectEqual(Decision.retry_recreation, fm.handleKey(.{ .class = .char, .ch = 'r' }));
    try expectEqual(DialogLayer.recreating, fm.dialog.?.layer);
    try fm.finishRecreation(.failed);
    try expectEqual(Decision.retry_recreation, fm.handleKey(.{ .class = .char, .ch = 'r' }));
    try fm.finishRecreation(.succeeded);
    try expectEqual(Focus.agent, fm.mode);
    try expect(fm.dialog == null);

    // Exit q from recovery_error -> exit_nonzero, non-zero code, never returns to PTY.
    var qfm = makeDialogState(.secrets, .recovery_error, .vm);
    try expectEqual(Decision.exit_nonzero, qfm.handleKey(.{ .class = .char, .ch = 'q' }));
    try expect(qfm.exit_requested);
    try expect(qfm.exit_code != 0);
    try expectEqual(Focus.dialog, qfm.mode);
}

test "TUI-NAV-001 VM exit return-target updates across modes and property random walks" {
    // @test(TUI-NAV-001.I3#d6169625)
    // @test(TUI-NAV-001.I4#eb9a6627)
    const testutil = @import("testutil");

    // Deterministic spot checks for VM exit:
    var v1 = FocusMachine{ .mode = .vm, .last_pty = .vm };
    v1.onVmExited();
    try expectEqual(Focus.agent, v1.mode);

    var v2 = FocusMachine{ .mode = .menu, .return_target = .vm, .last_pty = .vm };
    v2.onVmExited();
    try expectEqual(Focus.menu, v2.mode);
    try expectEqual(PtyTarget.agent, v2.returnTarget());
    try expectEqual(Decision.close_menu, v2.escape());
    try expectEqual(Focus.agent, v2.mode);

    var v3 = makeDialogState(.secrets, .sub_form, .vm);
    v3.onVmExited();
    try expectEqual(Focus.dialog, v3.mode);
    try expectEqual(DialogLayer.sub_form, v3.dialog.?.layer);
    try expectEqual(PtyTarget.agent, v3.returnTarget());
    // Sub-form Esc -> root, then root Esc -> AGENT (not dead VM).
    _ = v3.escape();
    try expectEqual(Decision.close_dialog, v3.escape());
    try expectEqual(Focus.agent, v3.mode);

    const Runner = struct {
        // Accumulated ONLY inside the unconstrained random walk below (never from the guided prefix),
        // then asserted after testutil.forAll completes across all iterations:
        var walk_visits: [6]usize = @splat(0);

        fn recordVisit(fm: FocusMachine, visits: *[6]usize) void {
            if (fm.mode == .dialog and fm.dialog != null) {
                visits[@backingInt(fm.dialog.?.layer)] += 1;
            }
        }

        fn expectGlobalInvariants(snap: FocusMachine, fm: FocusMachine, is_vm_exit: bool) !void {
            try expectEqual(fm.mode == .dialog, fm.dialog != null);
            if (snap.exit_requested and !is_vm_exit) {
                try expectSameState(snap, fm);
            }
            if (fm.exit_requested and !fm.session_ended) {
                try expect(fm.exit_code != 0);
                try expect(fm.mode == .dialog);
            }
        }

        fn check(allocator: std.mem.Allocator, rng: std.Random, _: u32) !void {
            const RunnerT = @This();
            _ = allocator;
            var fm = FocusMachine.init();
            const origins = [_]security.authz.Origin{ .daemon_event, .agent_pty_output, .automatic_timer };
            const chars = [_]u8{ 'a', 'n', 's', 'f', 'r', 'q', 'x', 'z', '1' };
            var guided_visits: [6]usize = @splat(0);

            // Guided coverage prefix with randomized dialog kind, return target, layer path and outcome
            // so pushSubForm, pushConfirm, beginRecreation (from .root and .confirm without escape closing
            // .root) and finishRecreation(.succeeded / .failed) are genuinely exercised every run:
            if (rng.uintLessThan(u8, 2) == 0) {
                try expectEqual(Decision.guest_to_vm, fm.handleKey(.{ .class = .guest_shortcut }));
            }
            try expectEqual(Decision.open_menu, fm.handleKey(.{ .class = .host_shortcut }));
            const menu_chars = [_]u8{ 'a', 'n', 's', 'f' };
            const dk_char = menu_chars[rng.uintLessThan(usize, menu_chars.len)];
            try expectEqual(Decision.open_dialog, fm.handleKey(.{ .class = .char, .ch = dk_char }));
            recordVisit(fm, &guided_visits);

            try fm.pushSubForm();
            try expectEqual(DialogLayer.sub_form, fm.dialog.?.layer);
            recordVisit(fm, &guided_visits);

            const pre_steps = rng.uintLessThan(u8, 3);
            for (0..pre_steps) |_| {
                const origin = origins[rng.uintLessThan(usize, origins.len)];
                const s0 = fm;
                try expect(fm.onBackgroundEvent(origin));
                try expectSameState(s0, fm);
                try expectEqual(Decision.pass_to_dialog, fm.handleKey(.{ .class = .other }));
            }

            try fm.pushConfirm();
            try expectEqual(DialogLayer.confirm, fm.dialog.?.layer);
            recordVisit(fm, &guided_visits);

            // Randomly start recreation directly from .confirm or from .root after escaping .confirm:
            const from_confirm = rng.uintLessThan(u8, 2) == 0;
            if (!from_confirm) {
                try expectEqual(Decision.cancel_sublayer, fm.handleKey(.{ .class = .escape }));
                try expectEqual(DialogLayer.root, fm.dialog.?.layer);
            }
            try fm.beginRecreation(.host_user_key);
            try expectEqual(DialogLayer.recreating, fm.dialog.?.layer);
            try expectEqual(PtyTarget.agent, fm.returnTarget());
            recordVisit(fm, &guided_visits);

            const rec_snap = fm;
            try expectEqual(Decision.ignore, fm.handleKey(.{ .class = .escape }));
            try expectSameState(rec_snap, fm);

            try fm.finishRecreation(.failed);
            try expectEqual(DialogLayer.recovery_error, fm.dialog.?.layer);
            recordVisit(fm, &guided_visits);

            const re_snap = fm;
            try expectEqual(Decision.ignore, fm.handleKey(.{ .class = .escape }));
            try expectSameState(re_snap, fm);
            try expectEqual(Decision.retry_recreation, fm.handleKey(.{ .class = .char, .ch = 'r' }));
            try expectEqual(DialogLayer.recreating, fm.dialog.?.layer);
            recordVisit(fm, &guided_visits);

            try fm.finishRecreation(.succeeded);
            try expectEqual(Focus.agent, fm.mode);
            try expect(fm.dialog == null);

            // Also exercise beginRecreation(.host_user_key) directly from a fresh .root dialog:
            try expectEqual(Decision.open_menu, fm.handleKey(.{ .class = .host_shortcut }));
            try expectEqual(Decision.open_dialog, fm.handleKey(.{ .class = .char, .ch = dk_char }));
            try fm.beginRecreation(.host_user_key);
            try expectEqual(DialogLayer.recreating, fm.dialog.?.layer);
            recordVisit(fm, &guided_visits);
            const out2: RecreationOutcome = if (rng.uintLessThan(u8, 2) == 0) .succeeded else .failed;
            try fm.finishRecreation(out2);
            recordVisit(fm, &guided_visits);
            if (out2 == .failed) {
                try expectEqual(DialogLayer.recovery_error, fm.dialog.?.layer);
                try expectEqual(Decision.retry_recreation, fm.handleKey(.{ .class = .char, .ch = 'r' }));
                try fm.finishRecreation(.succeeded);
            }
            try expectEqual(Focus.agent, fm.mode);
            try expect(fm.dialog == null);
            try expectEqual(PtyTarget.agent, fm.return_target);
            try expect(!fm.exit_requested);
            try expect(!fm.session_ended);

            // Guided-prefix checks only inspect guided_visits (never walk_visits):
            try expect(guided_visits[@backingInt(DialogLayer.sub_form)] > 0);
            try expect(guided_visits[@backingInt(DialogLayer.confirm)] > 0);
            try expect(guided_visits[@backingInt(DialogLayer.recreating)] > 0);
            try expect(guided_visits[@backingInt(DialogLayer.recovery_error)] > 0);

            // Unconstrained random walk across keys, layer pushes, recreation, close, VM exit and background:
            for (0..96) |_| {
                const snap = fm;
                const choice = rng.uintLessThan(u32, 26);
                switch (choice) {
                    0, 1 => _ = fm.handleKey(.{ .class = .host_shortcut }),
                    2, 3 => _ = fm.handleKey(.{ .class = .guest_shortcut }),
                    4, 5, 6 => {
                        const d = fm.handleKey(.{ .class = .escape });
                        if (snap.mode == .dialog and snap.dialog != null and !snap.exit_requested and !snap.session_ended) {
                            switch (snap.dialog.?.layer) {
                                .recreating, .recovery_error => {
                                    try expectEqual(Decision.ignore, d);
                                    try expectSameState(snap, fm);
                                },
                                .sub_form, .confirm, .nested => {
                                    try expectEqual(Decision.cancel_sublayer, d);
                                    try expectEqual(DialogLayer.root, fm.dialog.?.layer);
                                },
                                .root => {
                                    try expectEqual(Decision.close_dialog, d);
                                    try expectEqual(snap.return_target.toFocus(), fm.mode);
                                },
                            }
                        }
                    },
                    7...10 => {
                        const ch = chars[rng.uintLessThan(usize, chars.len)];
                        const d = fm.handleKey(.{ .class = .char, .ch = ch });
                        if (snap.mode == .menu or snap.mode == .dialog) {
                            try expect(d != .forward_to_pty);
                        }
                    },
                    11 => {
                        const d = fm.handleKey(.{ .class = .other });
                        if (snap.mode == .menu or snap.mode == .dialog) {
                            try expect(d != .forward_to_pty);
                        }
                    },
                    12 => {
                        fm.onVmExited();
                        if (snap.mode == .menu or snap.mode == .dialog) {
                            try expectEqual(snap.mode, fm.mode);
                            try expectEqual(PtyTarget.agent, fm.returnTarget());
                            try expect(std.meta.eql(snap.dialog, fm.dialog));
                        } else if (snap.mode == .vm) {
                            try expectEqual(Focus.agent, fm.mode);
                        }
                    },
                    13...14 => {
                        const origin = origins[rng.uintLessThan(usize, origins.len)];
                        try expect(fm.onBackgroundEvent(origin));
                        try expectSameState(snap, fm);
                    },
                    15 => {
                        fm.pushSubForm() catch |err| try expect(err == error.InvalidOverlayFocus);
                    },
                    16 => {
                        fm.pushConfirm() catch |err| try expect(err == error.InvalidOverlayFocus);
                    },
                    17 => {
                        // Direct beginRecreation from current layer (never escape .root beforehand):
                        fm.beginRecreation(.host_user_key) catch |err| try expect(err == error.InvalidOverlayFocus);
                    },
                    18 => {
                        const origin = origins[rng.uintLessThan(usize, origins.len)];
                        fm.beginRecreation(origin) catch |err| try expect(err == error.ExplicitHostUserActionRequired);
                    },
                    19 => {
                        const outcome: RecreationOutcome = if (rng.uintLessThan(u8, 2) == 0) .succeeded else .failed;
                        fm.finishRecreation(outcome) catch |err| try expect(err == error.InvalidOverlayFocus);
                    },
                    20 => {
                        if (snap.exit_requested or snap.session_ended) {
                            try expectError(error.InvalidOverlayFocus, fm.closeDialog());
                            try expectSameState(snap, fm);
                        } else {
                            fm.closeDialog() catch |err| try expect(err == error.InvalidOverlayFocus);
                        }
                    },
                    else => {
                        const origin = origins[rng.uintLessThan(usize, origins.len)];
                        try expect(fm.onBackgroundEvent(origin));
                        try expectSameState(snap, fm);
                    },
                }

                recordVisit(fm, &RunnerT.walk_visits);
                if (choice == 12) try expectEqual(snap.exit_requested, fm.exit_requested);
                try expectGlobalInvariants(snap, fm, choice == 12);
            }
        }
    };
    try testutil.forAll(testutil.default_seed, Runner.check);

    // Unconstrained random-walk coverage aggregated across ALL forAll iterations, with ZERO
    // contribution from the scripted guided prefix above:
    try expect(Runner.walk_visits[@backingInt(DialogLayer.sub_form)] > 0);
    try expect(Runner.walk_visits[@backingInt(DialogLayer.confirm)] > 0);
    try expect(Runner.walk_visits[@backingInt(DialogLayer.recreating)] > 0);
    try expect(Runner.walk_visits[@backingInt(DialogLayer.recovery_error)] > 0);
}

test "FocusMachine exit-requested and session-ended latches independently block input and programmatic opens" {
    // @test(TUI-NAV-001.I3#d6169625)
    // exit_requested without session_ended (recovery-error `q` path):
    var qfm = makeDialogState(.folders, .recovery_error, .agent);
    try expectEqual(Decision.exit_nonzero, qfm.handleKey(.{ .class = .char, .ch = 'q' }));
    try expect(qfm.exit_requested);
    try expect(!qfm.session_ended);
    const q_snap = qfm;
    try expectEqual(Decision.ignore, qfm.handleKey(.{ .class = .host_shortcut }));
    try expectEqual(Decision.ignore, qfm.handleKey(.{ .class = .guest_shortcut }));
    try expectEqual(Decision.ignore, qfm.handleKey(.{ .class = .escape }));
    try expectEqual(Decision.ignore, qfm.handleKey(.{ .class = .char, .ch = 'r' }));
    try expectEqual(Decision.ignore, qfm.handleKey(.{ .class = .other }));
    try expectSameState(q_snap, qfm);
    try expectError(error.InvalidOverlayFocus, qfm.openDialog(.network));
    try expectError(error.InvalidOverlayFocus, qfm.pushSubForm());
    try expectError(error.InvalidOverlayFocus, qfm.pushConfirm());
    try expectError(error.InvalidOverlayFocus, qfm.beginRecreation(.host_user_key));
    try expectError(error.InvalidOverlayFocus, qfm.closeDialog());

    // session_ended without exit_requested:
    var se = FocusMachine{ .session_ended = true, .exit_requested = false };
    const se_snap = se;
    try expectEqual(Decision.ignore, se.handleKey(.{ .class = .host_shortcut }));
    try expectEqual(Decision.ignore, se.handleKey(.{ .class = .guest_shortcut }));
    try expectEqual(Decision.ignore, se.handleKey(.{ .class = .escape }));
    try expectEqual(Decision.ignore, se.handleKey(.{ .class = .char, .ch = 'a' }));
    try expectEqual(Decision.ignore, se.handleKey(.{ .class = .other }));
    try expectSameState(se_snap, se);
    try expectError(error.InvalidOverlayFocus, se.openDialog(.network));

    // Direct agent exit sets both flags and blocks input:
    var aex = FocusMachine{ .mode = .vm };
    aex.onAgentExited();
    try expect(aex.session_ended and aex.exit_requested);
    try expectEqual(Decision.ignore, aex.handleKey(.{ .class = .char, .ch = 'x' }));

    // openDialog from AGENT, VM, MENU preserves proper return_target; refuses from DIALOG:
    var a = FocusMachine.init();
    try a.openDialog(.approvals);
    try expectEqual(Focus.dialog, a.mode);
    try expectEqual(PtyTarget.agent, a.returnTarget());
    try expectError(error.InvalidOverlayFocus, a.openDialog(.network));

    var v = FocusMachine{ .mode = .vm, .last_pty = .vm };
    try v.openDialog(.secrets);
    try expectEqual(PtyTarget.vm, v.return_target);
    // Programmatic closeDialog from confirm layer closes dialog to return_target:
    try v.pushSubForm();
    try v.pushConfirm();
    try v.closeDialog();
    try expectEqual(Focus.vm, v.mode);
    try expect(v.dialog == null);
    try expectError(error.InvalidOverlayFocus, v.closeDialog());

    var m = FocusMachine{ .mode = .menu, .return_target = .vm };
    try m.openDialog(.folders);
    try expectEqual(PtyTarget.vm, m.return_target);
    try m.pushSubForm();
    try expectEqual(DialogLayer.sub_form, m.dialog.?.layer);
}

test "FocusMachine closeDialog refuses unlocked dialogs when exit or session latches are set" {
    // @test(TUI-NAV-001.I3#d6169625)
    // Agent exit while a .root dialog is still open must refuse programmatic closeDialog:
    var aex = FocusMachine.init();
    try aex.openDialog(.secrets);
    try expectEqual(DialogLayer.root, aex.dialog.?.layer);
    aex.onAgentExited();
    try expect(aex.exit_requested and aex.session_ended);
    try expectEqual(Focus.dialog, aex.mode);
    const aex_snap = aex;
    try expectError(error.InvalidOverlayFocus, aex.closeDialog());
    try expectSameState(aex_snap, aex);

    // Agent exit while a sub_form dialog is open:
    var aex_sub = makeDialogState(.folders, .sub_form, .vm);
    aex_sub.onAgentExited();
    const aex_sub_snap = aex_sub;
    try expectError(error.InvalidOverlayFocus, aex_sub.closeDialog());
    try expectSameState(aex_sub_snap, aex_sub);

    // exit_requested without session_ended on an otherwise-unlocked .root layer:
    var qroot = makeDialogState(.network, .root, .vm);
    qroot.exit_requested = true;
    qroot.exit_code = 1;
    const q_snap = qroot;
    try expectError(error.InvalidOverlayFocus, qroot.closeDialog());
    try expectSameState(q_snap, qroot);

    // session_ended without exit_requested on an otherwise-unlocked .sub_form layer:
    var se_root = makeDialogState(.approvals, .sub_form, .agent);
    se_root.session_ended = true;
    se_root.exit_requested = false;
    const se_snap = se_root;
    try expectError(error.InvalidOverlayFocus, se_root.closeDialog());
    try expectSameState(se_snap, se_root);

    // Sanity: identical unlocked dialog without latches closes normally to return_target:
    var ok_fm = makeDialogState(.network, .root, .vm);
    try ok_fm.closeDialog();
    try expectEqual(Focus.vm, ok_fm.mode);
    try expect(ok_fm.dialog == null);
}

test "FocusMachine invalid layer operations are refused with typed errors" {
    // @test(TUI-NAV-001.I3#d6169625)
    var m = FocusMachine.init();
    try expectError(error.InvalidOverlayFocus, m.pushSubForm());
    try expectError(error.InvalidOverlayFocus, m.pushConfirm());
    try expectError(error.InvalidOverlayFocus, m.finishRecreation(.succeeded));
    try expectError(error.InvalidOverlayFocus, m.beginRecreation(.host_user_key));

    var d = makeDialogState(.network, .sub_form, .agent);
    try expectError(error.InvalidOverlayFocus, d.pushSubForm());
    try expectError(error.InvalidOverlayFocus, d.finishRecreation(.failed));

    var rec = makeDialogState(.folders, .recreating, .agent);
    try expectError(error.InvalidOverlayFocus, rec.pushConfirm());
    try expectError(error.InvalidOverlayFocus, rec.beginRecreation(.host_user_key));
}

test "PtyTarget conversions never map overlays to PTYs" {
    // @test(TUI-NAV-001.I3#d6169625)
    std.testing.refAllDecls(FocusMachine);
    try expectEqual(Focus.agent, PtyTarget.agent.toFocus());
    try expectEqual(Focus.vm, PtyTarget.vm.toFocus());
    try expectEqual(Focus.split, PtyTarget.split.toFocus());
    try expectEqual(PtyTarget.agent, PtyTarget.fromFocus(.agent).?);
    try expectEqual(PtyTarget.vm, PtyTarget.fromFocus(.vm).?);
    try expectEqual(PtyTarget.split, PtyTarget.fromFocus(.split).?);
    try expect(PtyTarget.fromFocus(.menu) == null);
    try expect(PtyTarget.fromFocus(.dialog) == null);
}

test "TUI-NAV-002 split toggle, directional focus edges, overlay return targets and guest round-trip" {
    // @test(TUI-NAV-001.I1#8b86f976)
    // @test(TUI-NAV-001.I3#d6169625)
    // @test(TUI-NAV-002.I2#cd081616)
    // @test(TUI-NAV-002.I3#e3286364)
    // @test(TUI-NAV-002.S4#7413b8ac)
    var fm = FocusMachine.init();
    try expectEqual(Decision.split_to_split, fm.toggleSplit());
    try expectEqual(Focus.split, fm.mode);
    try expectEqual(PtyTarget.split, fm.last_pty);

    // Overlay opened from SPLIT returns to SPLIT on Esc and host shortcut close.
    try expectEqual(Decision.open_menu, fm.hostShortcut());
    try expectEqual(PtyTarget.split, fm.returnTarget());
    try expectEqual(Decision.open_dialog, fm.handleKey(.{ .class = .char, .ch = 'c' }));
    try expectEqual(DialogKind.settings, fm.dialog.?.kind);
    try expectEqual(Decision.close_dialog, fm.escape());
    try expectEqual(Focus.split, fm.mode);
    _ = fm.hostShortcut();
    try expectEqual(Decision.close_menu, fm.escape());
    try expectEqual(Focus.split, fm.mode);

    // Split shortcut closes back to AGENT.
    try expectEqual(Decision.split_to_agent, fm.toggleSplit());
    try expectEqual(Focus.agent, fm.mode);
    try expectEqual(Focus.agent, fm.last_pty.toFocus());

    // Guest VM round-trips back to SPLIT when opened from SPLIT.
    var g = FocusMachine{ .mode = .split, .last_pty = .split };
    try expectEqual(Decision.guest_to_vm, g.guestShortcut());
    try expectEqual(Focus.vm, g.mode);
    try expectEqual(Decision.guest_to_split, g.guestShortcut());
    try expectEqual(Focus.split, g.mode);

    // Directional focus for every split edge:
    const cases = [_]struct {
        edge: config.SplitPosition,
        toward: FocusDirection,
        away: FocusDirection,
        ortho: [2]FocusDirection,
    }{
        .{ .edge = .bottom, .toward = .down, .away = .up, .ortho = .{ .left, .right } },
        .{ .edge = .top, .toward = .up, .away = .down, .ortho = .{ .left, .right } },
        .{ .edge = .left, .toward = .left, .away = .right, .ortho = .{ .up, .down } },
        .{ .edge = .right, .toward = .right, .away = .left, .ortho = .{ .up, .down } },
    };
    for (cases) |case| {
        var f = FocusMachine{ .split_position = case.edge };
        try expectEqual(Decision.focus_to_split, f.focusDirection(case.toward, case.edge));
        try expectEqual(Focus.split, f.mode);
        // Already on split edge: pressing toward split is a no-op.
        try expectEqual(Decision.ignore, f.focusDirection(case.toward, case.edge));
        try expectEqual(Focus.split, f.mode);
        try expectEqual(Decision.focus_to_agent, f.focusDirection(case.away, case.edge));
        try expectEqual(Focus.agent, f.mode);
        // Already on agent: pressing away from split is a no-op.
        try expectEqual(Decision.ignore, f.focusDirection(case.away, case.edge));
        for (case.ortho) |dir| {
            try expectEqual(Decision.ignore, f.focusDirection(dir, case.edge));
            try expectEqual(Focus.agent, f.mode);
        }
        // handleKey uses the stored split_position field.
        try expectEqual(Decision.focus_to_split, f.handleKey(.{ .class = switch (case.toward) {
            .up => .focus_up,
            .down => .focus_down,
            .left => .focus_left,
            .right => .focus_right,
        } }));
        try expectEqual(Focus.split, f.mode);
    }

    // Split shell exit preserves overlays opened from VM, retargets SPLIT overlays, resets VM return to AGENT.
    var sx = FocusMachine{ .mode = .menu, .return_target = .split, .vm_return_target = .split };
    sx.onSplitExited();
    try expectEqual(PtyTarget.agent, sx.returnTarget());
    try expectEqual(PtyTarget.agent, sx.vm_return_target);
    try expectEqual(Focus.menu, sx.mode);

    var sv = FocusMachine{ .mode = .menu, .return_target = .vm, .vm_return_target = .vm };
    sv.onSplitExited();
    try expectEqual(PtyTarget.vm, sv.returnTarget());

    var s_focus = FocusMachine{ .mode = .split, .last_pty = .split };
    s_focus.onSplitExited();
    try expectEqual(Focus.agent, s_focus.mode);

    // Latches block split/directional transitions.
    var locked = FocusMachine{ .exit_requested = true };
    try expectEqual(Decision.ignore, locked.toggleSplit());
    try expectEqual(Decision.ignore, locked.focusDirection(.down, .bottom));
    try expectEqual(Focus.agent, locked.mode);
}

test "TUI-NAV-001.I8 non-shortcut Shift+Tab (KeyClass.other) passes to open dialog in every layer" {
    // @test(TUI-NAV-001.I8#020bb9bb)
    const layers = [_]DialogLayer{ .root, .sub_form, .confirm, .nested };
    for (layers) |layer| {
        var f = FocusMachine{
            .mode = .dialog,
            .return_target = .agent,
            .dialog = .{ .kind = .network, .layer = layer },
        };
        try expectEqual(Decision.pass_to_dialog, f.handleKey(.{ .class = .other }));
        try expectEqual(Focus.dialog, f.mode);
        try expectEqual(layer, f.dialog.?.layer);
    }
}
