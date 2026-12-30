const std = @import("std");
pub const build_options = @import("build_options");

pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");
pub const terminal = @import("terminal");
pub const tui = @import("tui");
pub const folders = @import("folders");
pub const network = @import("network");
pub const secrets = @import("secrets");

pub fn main() !void {
    // Entrypoint wired in S-02/SL-03 & S-02/SL-04 (TRM-IN-001, TRM-IN-002, TRM-IN-003).
    _ = build_options.version;
    _ = security.domain_name;
    _ = config.domain_name;
    _ = sandbox.domain_name;
    _ = terminal.domain_name;
    _ = tui.domain_name;
    _ = folders.domain_name;
    _ = network.domain_name;
    _ = secrets.domain_name;
}
