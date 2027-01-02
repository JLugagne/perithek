const std = @import("std");

/// Security domain module (SEC-INP-001, SEC-DSP-001, SEC-MEM-001, SEC-AUT-001).
/// Zero internal project imports — enforced by build.zig.
pub const domain_name = "security";

pub const input = @import("input.zig");
pub const display = @import("display.zig");
pub const secret_buf = @import("secret_buf.zig");
pub const authz = @import("authz.zig");
pub const log = @import("log.zig");

test {
    _ = input;
    _ = display;
    _ = secret_buf;
    _ = authz;
    _ = log;
}

test "security: module bootstrap smoke test" {
    const buf = try std.testing.allocator.alloc(u8, 4);
    defer std.testing.allocator.free(buf);
    @memset(buf, 0);
    try std.testing.expectEqualStrings("security", domain_name);
}
