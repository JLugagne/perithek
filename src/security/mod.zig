const std = @import("std");

/// Security domain module (SEC-INP-001, SEC-DSP-001, SEC-MEM-001, SEC-AUT-001).
/// Zero internal project imports — enforced by build.zig.
pub const domain_name = "security";

test "security: module bootstrap smoke test" {
    const buf = try std.testing.allocator.alloc(u8, 4);
    defer std.testing.allocator.free(buf);
    @memset(buf, 0);
    try std.testing.expectEqualStrings("security", domain_name);
}
