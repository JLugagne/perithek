const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");

/// Terminal domain module (TRM-PTY-001, TRM-PTY-002, TRM-RND-001, TRM-CLI-001, TRM-CLI-002).
pub const domain_name = "terminal";

pub const pty = @import("pty.zig");
pub const manager = @import("manager.zig");
pub const vt = @import("vt.zig");
pub const viewport = @import("viewport.zig");
pub const splash = @import("splash.zig");
/// Cross-module split layout/renderer helpers (`TRM-RND-001`, `TRM-PTY-002`).
pub const SplitPosition = viewport.SplitPosition;
pub const SplitFocus = viewport.SplitFocus;
pub const SplitLayout = viewport.SplitLayout;
pub const PaneRect = viewport.PaneRect;
pub const computeSplitLayout = viewport.computeSplitLayout;
pub const hitTestSplit = viewport.hitTestSplit;
pub const hitTestSplitLayout = viewport.hitTestSplitLayout;
pub const translateSplitMouse = viewport.translateSplitMouse;
pub const translateSplitAgentMouse = viewport.translateSplitAgentMouse;
pub const SplitEvent = manager.SplitEvent;
pub const shell_init = @import("shell_init.zig");
pub const cli = @import("cli.zig");
pub const upgrade = @import("upgrade.zig");

test {
    _ = pty;
    _ = manager;
    _ = vt;
    _ = viewport;
    _ = splash;
    _ = shell_init;
    _ = cli;
    _ = @import("cli_parse_tests.zig");
    _ = @import("cli_runtime_tests.zig");
    _ = upgrade;
}

test "terminal: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("terminal", domain_name);
    try std.testing.expectEqualStrings("sandbox", sandbox.domain_name);
}
