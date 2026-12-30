const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");

/// Terminal domain module (TRM-PTY-001, TRM-PTY-002, TRM-RND-001, TRM-CLI-001, TRM-CLI-002).
pub const domain_name = "terminal";

pub const pty = @import("pty.zig");
pub const manager = @import("manager.zig");
pub const vt = @import("vt.zig");
pub const viewport = @import("viewport.zig");

test {
    _ = pty;
    _ = manager;
    _ = vt;
    _ = viewport;
}

test "terminal: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("terminal", domain_name);
    try std.testing.expectEqualStrings("sandbox", sandbox.domain_name);
}
