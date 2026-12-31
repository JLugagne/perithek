const std = @import("std");
pub const security = @import("security");
pub const sandbox = @import("sandbox");
pub const folders = @import("folders");
pub const tui = @import("tui");

/// Secrets domain module (CRT-MGT-001).
pub const domain_name = "secrets";

/// Sandbox-scoped secret manager facade (`CRT-MGT-001`).
pub const manager = @import("manager.zig");
/// Secrets modal dialog state machine, renderer and session provider.
pub const dialog = @import("dialog.zig");
/// Session-scoped secrets dialog controller alias.
pub const SessionSecretsDialog = dialog.SessionSecretsDialog;

test {
    _ = manager;
    _ = dialog;
}

test "secrets: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("secrets", domain_name);
    try std.testing.expectEqualStrings("folders", folders.domain_name);
}
