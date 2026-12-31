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
pub const splash = @import("splash.zig");
pub const shell_init = @import("shell_init.zig");
pub const cli = @import("cli.zig");
pub const upgrade = @import("upgrade.zig");

test {
    _ = pty;
    _ = manager;
    _ = vt;
    _ = viewport;
    _ = splash;
    _ = shell_init;
    _ = cli;
    _ = upgrade;
}

test "terminal: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("terminal", domain_name);
    try std.testing.expectEqualStrings("sandbox", sandbox.domain_name);
}
