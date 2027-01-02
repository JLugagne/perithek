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
pub const Error = router_mod.Error;
pub const max_pending_bytes = router_mod.max_pending_bytes;
pub const parser_paste_limit = router_mod.parser_paste_limit;
const bp_start = types.bp_start;
const bp_end = types.bp_end;
const max_paste_collect_bytes = types.max_paste_collect_bytes;
pub const FocusStateView = router_mod.FocusStateView;
pub const Outcome = router_mod.Outcome;
pub const encodeKey = router_mod.encodeKey;
pub const matchChord = router_mod.matchChord;
const isPlainEscape = types.isPlainEscape;
const convertMouse = types.convertMouse;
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
