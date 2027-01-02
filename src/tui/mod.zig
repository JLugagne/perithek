const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");
pub const terminal = @import("terminal");

/// TUI domain module (TUI-NAV-001, TUI-NAV-002, TUI-BAR-001, TUI-OSC-001).
pub const domain_name = "tui";

/// Unified themeable palette tokens (layout-and-tokens.md §4, TUI-THM-001).
pub const tokens = @import("tokens.zig");
/// Interactive `[t]` Theme picker modal.
pub const theme_dialog = @import("theme_dialog.zig");
/// Interactive `[c]` Settings modal (split edge/size and all seven shortcuts).
pub const settings_dialog = @import("settings_dialog.zig");
/// Focus state machine, menu dock, and input router.
pub const focus = @import("focus.zig");
/// Host action menu dock and chrome layout.
pub const menu = @import("menu.zig");
/// Host-terminal input ingress router.
pub const router = @import("router.zig");
/// Mouse-drag text selection state and rendered-screen clipboard extraction.
pub const selection = @import("selection.zig");
/// Bottom status bar renderer.
pub const status_bar = @import("status_bar.zig");
/// Bottom-right notification toast card overlay (`TUI-NTF-001`).
pub const toast = @import("toast.zig");
/// OSC 2 window title and optional BEL controller.
pub const osc2 = @import("osc2.zig");
/// Animated modal loader spinner and thread-safe progress channel.
pub const loader = @import("loader.zig");
/// Live interactive TUI session loop.
pub const session = @import("session.zig");

test {
    _ = tokens;
    _ = theme_dialog;
    _ = settings_dialog;
    _ = focus;
    _ = menu;
    _ = router;
    _ = @import("router_tests.zig");
    _ = @import("router_tests_oversized.zig");
    _ = selection;
    _ = status_bar;
    _ = toast;
    _ = osc2;
    _ = loader;
    _ = session;
}

test "tui: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("tui", domain_name);
    try std.testing.expectEqualStrings("terminal", terminal.domain_name);
}
