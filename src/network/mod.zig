const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");
pub const tui = @import("tui");

/// Network domain module (NET-APR-001, NET-NTF-001, NET-POL-001).
pub const domain_name = "network";

test "network: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("network", domain_name);
    try std.testing.expectEqualStrings("tui", tui.domain_name);
}
