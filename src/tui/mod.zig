const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");
pub const terminal = @import("terminal");

/// TUI domain module (TUI-NAV-001, TUI-NAV-002, TUI-BAR-001, TUI-OSC-001).
pub const domain_name = "tui";

pub const focus = @import("focus.zig");
pub const menu = @import("menu.zig");
pub const router = @import("router.zig");

test {
    _ = focus;
    _ = menu;
    _ = router;
}

test "tui: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("tui", domain_name);
    try std.testing.expectEqualStrings("terminal", terminal.domain_name);
}
