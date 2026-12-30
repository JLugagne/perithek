const std = @import("std");
pub const security = @import("security");
pub const sandbox = @import("sandbox");
pub const folders = @import("folders");
pub const tui = @import("tui");

/// Secrets domain module (CRT-MGT-001).
pub const domain_name = "secrets";

test "secrets: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("secrets", domain_name);
    try std.testing.expectEqualStrings("folders", folders.domain_name);
}
