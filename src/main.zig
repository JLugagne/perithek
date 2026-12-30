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

/// Composition root. Dispatches TRM-IN-001 (agent invocation) and TRM-IN-002
/// (`init` / `completion` and help/version) via `terminal.cli`.
/// @implements(TRM-IN-001#f26bec6d)
/// @implements(TRM-IN-002#9157cd1b)
pub fn main(init: std.process.Init) u8 {
    return terminal.cli.runFromInitWithHooks(init, build_options.version, .{
        .env_store = folders.store.envStore(),
        .template_picker = folders.template_dialog.picker(),
        .session_runner = tui.session.runner(),
    });
}
