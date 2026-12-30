const std = @import("std");
pub const security = @import("security");

/// Config domain module (CFG-HST-001).
pub const domain_name = "config";

test "config: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("config", domain_name);
    try std.testing.expectEqualStrings("security", security.domain_name);
}
