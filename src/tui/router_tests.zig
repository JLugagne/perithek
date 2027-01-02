const std = @import("std");
const vaxis = @import("vaxis");
const security = @import("security");
const config = @import("config");
const terminal = @import("terminal");
const focus = @import("focus.zig");
const menu = @import("menu.zig");
const selection_mod = @import("selection.zig");
const router_mod = @import("router.zig");
const Router = router_mod.Router;
const types = @import("router_types.zig");
const support = @import("router_test_support.zig");
pub const Chord = router_mod.Chord;
pub const HostConfig = router_mod.HostConfig;
pub const Manager = router_mod.Manager;
pub const PtyMouseEvent = router_mod.PtyMouseEvent;
pub const MouseResult = router_mod.MouseResult;
pub const ScrollKey = router_mod.ScrollKey;
pub const PortError = router_mod.PortError;
pub const Error = router_mod.Error;
const bp_end = types.bp_end;
pub const LifecycleResult = router_mod.LifecycleResult;
pub const FocusStateView = router_mod.FocusStateView;
pub const TerminalPort = router_mod.TerminalPort;
const tickManagerLifecycle = types.tickManagerLifecycle;
pub const Outcome = router_mod.Outcome;
pub const BackgroundUpdate = router_mod.BackgroundUpdate;
pub const encodeKey = router_mod.encodeKey;
pub const matchChord = router_mod.matchChord;
const FakeManagerSpawner = support.FakeManagerSpawner;
const FakeOverlay = support.FakeOverlay;
const FakeTerminal = support.FakeTerminal;
const altChar = support.altChar;
const charByteKey = support.charByteKey;
const expect = support.expect;
const expectEqual = support.expectEqual;
const expectEqualStrings = support.expectEqualStrings;
const expectError = support.expectError;
const initRealManager = support.initRealManager;
const makeRouter = support.makeRouter;
const test_mgr_context = support.test_mgr_context;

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
