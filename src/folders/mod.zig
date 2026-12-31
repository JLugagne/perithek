const std = @import("std");
pub const security = @import("security");
pub const config = @import("config");
pub const sandbox = @import("sandbox");
pub const terminal = @import("terminal");
pub const tui = @import("tui");
pub const yaml_codec = @import("yaml_codec.zig");
pub const store = @import("store.zig");
pub const sidecar = @import("sidecar.zig");
pub const templates = @import("templates.zig");
pub const template_dialog = @import("template_dialog.zig");
pub const recreate = @import("recreate.zig");
pub const folders_dialog = @import("folders_dialog.zig");
pub const editor_model = @import("editor_model.zig");
pub const editor_dialog = @import("editor_dialog.zig");

/// Folders domain module (FLD-STR-001, FLD-TPL-001, FLD-REC-001).
pub const domain_name = "folders";

test "folders: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("folders", domain_name);
    try std.testing.expectEqualStrings("tui", tui.domain_name);
}

test {
    _ = yaml_codec;
    _ = store;
    _ = templates;
    _ = template_dialog;
    _ = recreate;
    _ = folders_dialog;
    _ = editor_model;
    _ = editor_dialog;
}
