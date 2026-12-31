const std = @import("std");
pub const security = @import("security");
pub const sandbox = @import("sandbox");
pub const tui = @import("tui");

/// Skills domain module (SKL-MGT-001, SKL-IN-001).
pub const domain_name = "skills";

/// Shared skills store manager facade (`SKL-MGT-001`).
pub const manager = @import("manager.zig");
/// Skills modal dialog state machine, renderer and session provider.
pub const dialog = @import("dialog.zig");
/// Session-scoped skills dialog controller alias.
pub const SessionSkillsDialog = dialog.SessionSkillsDialog;

test {
    _ = manager;
    _ = dialog;
}

test "skills: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("skills", domain_name);
    try std.testing.expectEqualStrings("sandbox", sandbox.domain_name);
    try std.testing.expectEqualStrings("tui", tui.domain_name);
}
