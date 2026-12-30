const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");

/// Sandbox domain module (SBX-NAM-001, SBX-BCK-001, SBX-EVT-001).
pub const domain_name = "sandbox";

test "sandbox: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("sandbox", domain_name);
    try std.testing.expectEqualStrings("security", security.domain_name);
}
