const std = @import("std");
const security = @import("security");
const config = @import("config");
const sandbox = @import("sandbox");
const terminal = @import("terminal");
const tui = @import("tui");
const folders = @import("folders");
const network = @import("network");
const secrets = @import("secrets");

test "integration: all domain modules wire cleanly" {
    try std.testing.expectEqualStrings("security", security.domain_name);
    try std.testing.expectEqualStrings("config", config.domain_name);
    try std.testing.expectEqualStrings("sandbox", sandbox.domain_name);
    try std.testing.expectEqualStrings("terminal", terminal.domain_name);
    try std.testing.expectEqualStrings("tui", tui.domain_name);
    try std.testing.expectEqualStrings("folders", folders.domain_name);
    try std.testing.expectEqualStrings("network", network.domain_name);
    try std.testing.expectEqualStrings("secrets", secrets.domain_name);
}
