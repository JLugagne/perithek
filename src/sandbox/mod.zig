const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const naming = @import("naming.zig");

/// Sandbox domain module (SBX-NAM-001, SBX-BCK-001, SBX-EVT-001).
pub const domain_name = "sandbox";

pub const backend = @import("backend.zig");
pub const json_parsers = @import("json_parsers.zig");
pub const cli_adapter = @import("cli_adapter.zig");
pub const fake_backend = @import("fake_backend.zig");
pub const ring_queue = @import("ring_queue.zig");
pub const resync = @import("resync.zig");
pub const events = @import("events.zig");

test {
    _ = backend;
    _ = json_parsers;
    _ = cli_adapter;
    _ = fake_backend;
    _ = ring_queue;
    _ = resync;
    _ = events;
}

test "sandbox: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("sandbox", domain_name);
    try std.testing.expectEqualStrings("security", security.domain_name);
    try std.testing.expectEqualStrings("config", config.domain_name);
}

test {
    _ = naming;
}
