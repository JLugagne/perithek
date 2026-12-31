const std = @import("std");
pub const security = @import("security");
pub const shortcut = @import("shortcut.zig");
pub const config = @import("config.zig");
pub const HostConfig = config.HostConfig;
pub const Config = config.Config;
pub const SplitPosition = config.SplitPosition;
pub const SettingsUpdate = config.SettingsUpdate;
pub const saveTheme = config.saveTheme;
pub const saveSettings = config.saveSettings;
pub const isValidThemeName = config.isValidThemeName;
pub const builtin_theme_names = config.builtin_theme_names;

/// Config domain module (CFG-HST-001).
pub const domain_name = "config";

test "config: module bootstrap smoke test" {
    try std.testing.expectEqualStrings("config", domain_name);
    try std.testing.expectEqualStrings("security", security.domain_name);
}

test {
    _ = shortcut;
    _ = config;
}
